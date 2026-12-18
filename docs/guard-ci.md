# Caelo Guard in CI

Status: implemented locally. Confirm the published CLI and payment activation before setting up a customer repository.

`caelo guard ci` runs Caelo Guard inside the subscriber's own GitHub Actions. The scan runs on the CI machine, so
Caelo never receives the code. caelo.sh is asked one question per run: is Guard on for this token and repository.

## Setup (what the subscriber does)

1. On caelo.sh, open Caelo Guard (account page, or `caelo guard` in a signed-in terminal). The setup page makes one
   token per repository. Guard costs US$249/month for one repository. Each additional repository costs US$99/month.
2. Add the token as the repository secret `CAELO_GUARD_TOKEN`. Optional: `CAELO_SLACK_WEBHOOK`, `CAELO_ALERT_URL`.
3. Add [`caelo-guard.yml`](caelo-guard.yml) as `.github/workflows/caelo-guard.yml` and push.

## What a run does

- Always: scans the checkout and prints the normal local report.
- With Guard on: scans the comparison point too (the pull request base, or the commit before a push, checked out by
  the workflow with `git worktree`), and lists only findings that are new. Each gets a fix prompt built from Caelo's
  fixed rule text and, where there is one, the drafted change from the fix plan (`npx caelo --fix .`).
  The list goes to the job summary and, for a pull request, to a comment file that the workflow posts with `gh`.
- Alerts (only when something is new): Slack text and an HTTPS JSON post with counts, repository, branch, commit
  and run link. Never paths, rule text, values or code.
- A confirmed comparison requires completed scans of both checkouts. With a missing or partial baseline the report
  labels findings for review, exports unknown regression counts and sends no new-finding alerts.
- The job summary groups current findings, confirmed new findings and matched existing findings into credential
  exposure, database access, AI cost and reliability, and other checks. These categories describe the active rule
  results. They do not enable optional rules or imply coverage of every issue in a category. With an incomplete
  comparison, new and existing counts are unknown.
- Coverage lists examined files, skipped files and coverage gaps for both checkouts. A complete scan finished
  within its configured scope. Dependency and build directories are excluded from that scope. The skipped count
  covers unread files such as binary or oversized files. Check the local report for the gap reasons.
- Disappearing findings are not reported as repairs. Deletion, renaming, exclusions or changed project
  classification can make a pattern disappear. Review the repair with Caelo verification and application tests.
- `--fail-on-new-critical` exits 1 when Guard is on and a confirmed new critical finding appears. It exits 2
  (indeterminate) when Guard access is unavailable or the comparison cannot establish whether findings are new.
  Missing or malformed tokens, missing or invalid repository identity, inactive subscriptions, service errors and
  unexpected service responses cannot pass this strict gate. Exit 0 requires Guard access and a completed comparison
  with no new critical findings. Without this flag incomplete coverage remains visible in the local report.
- With Guard off (no token, a fork pull request, an ended subscription, caelo.sh unreachable): the local report
  prints and one line says why Guard features are off. Advisory mode exits 0; strict mode exits 2. Requested local
  evidence records unavailable comparison and null regression counts. Service error details are withheld because
  responses could contain credentials.

## Choose a release policy

Use `--fail-on-new` to choose the lowest severity that should block a release. It accepts `critical`, `high`,
`medium` or `low` and includes more severe findings. Add `--category credentials`, `database`, `ai` or `other`
to limit the gate to that group. The default category is `all`.

```sh
caelo guard ci ./app --base ./base --fail-on-new high --category ai --summary ./reports/review.md
```

This policy blocks confirmed new high or critical AI cost and reliability findings. Existing findings remain
visible without failing the gate. The report and alerts retain every category, so selecting an AI policy does
not hide credential or database findings. Categories group active rules and do not enable additional detectors.
Experimental candidate findings stay visible in the local scan and are labeled separately in the summary. They
are excluded from confirmed counts, release gates and alerts.

The job summary records the selected policy, matching count and outcome. Exit 0 requires confirmed Guard access,
complete scans of both checkouts and no new finding matching the policy. Exit 1 means a confirmed new finding
matched. Exit 2 means the decision is indeterminate, including a missing baseline or partial coverage in any
category. Review those coverage gaps before releasing. Invalid options exit 64 before scanning or service access.

`--fail-on-new-critical` retains its existing behavior and can also be narrowed with `--category`. Supply either
gate option once. A category without a gate, invalid severity or category, repeated option, or both gate options
is rejected. With no gate option the run remains advisory.

## Compare AI spend

Use a trusted runner with your Guard token and registered repository. In a private working directory,
put the provider costs in `provider.jsonl` and the costs your app recorded in `app.jsonl`. Run
`caelo guard spend` there. To check a $200 budget for the exported period, run `caelo guard spend --budget 200`.
You can pass two explicit filenames in provider, app order.

Both exports must cover the same requests, dates, timezone and USD cost basis. Normalize provider
and application data yourself first. Use the same opaque ID for each request on both sides.
Use the app's recorded provider cost before any markup. Exclude taxes and credits from both.
One million USD micros equals one dollar. For example, these two rows total $0.015.

```jsonl
{"id":"req-1","costMicros":12500}
{"id":"req-2","costMicros":2500}
```

Each file must be a distinct, nonempty UTF-8 file up to 8 MiB. Use one object per line
(up to 1,024 characters), exactly two fields, IDs of 1 to 160 ASCII letters, digits or `._:-`,
and nonnegative whole micros up to 9,007,199,254,740,991 per request. Omit prompts, keys and customer details.

Guard checks access before reading the files. Only the repository name and token go to Caelo.
The local report shows aggregate amounts and example line numbers. Keep CI logs private.
Repeated IDs are flagged and excluded from per-request differences on both sides. The raw provider
total, including repeats, is used for the budget. Check duplicates first. A missing entry and an
overcount can cancel each other out in the totals and still trigger review.

Exit 0 means the supplied rows match and the optional budget was met. Exit 1 requests review.
Exit 2 means access or comparison was unavailable. Exit 64 indicates invalid arguments.
This check cannot establish export completeness, retrieve invoices, detect expenses absent from
both inputs, or stop a provider from spending money. Schedule it after your exports finish.

## Fork pull requests and strict checks

The example workflow uses `pull_request` and advisory mode. Fork pull requests do not receive repository secrets,
so Caelo prints the local report without contacting the Guard service or sending alerts. Do not supply a token to
untrusted fork code or switch to `pull_request_target` to bypass this restriction.

Add `--fail-on-new-critical` to the command when an indeterminate result should fail the job. On a fork pull request
without a token that command exits 2, even if the local scan finds nothing. Keep the fork job advisory if it must
run without secrets; a passing advisory job does not prove that Guard completed its comparison. A required strict
check must run in a trusted context with Guard access and a completed baseline comparison.

## Review ownership and local evidence

Add an owner and a new evidence filename to the CI command. The output folder must already exist and sit outside
both compared checkouts. An existing file is refused before the scan or server request.

```sh
caelo guard ci ./app --base ./base --owner @example/security --evidence ./reports/guard.json --summary ./reports/review.md --fail-on-new-critical
```

The local review lists the new findings, fix prompts and pending review owner. An owner is a user or team supplied
by the caller. Caelo does not authenticate that identity or mark the issue resolved. A human still reviews the change.
The evidence export uses `caelo-guard/v1` and contains counts, timestamp, comparison coverage and the supplied owner.
It excludes code, file paths, secret values and repository identity. Unknown counts are null. Import it locally with
`caelo passport <path> --guard ./reports/guard.json`. Evidence is written only when explicitly requested.

## Server side (caelo/site, `workers/fixes`)

- `POST /api/fixes/guard/setup/start` `{grant}`: checks the Ed25519 grant (signature, `v`, `iss`, `aud`, `kid`,
  `exp`, `iat`), accepts each `jti` once, confirms Guard with Polar, and returns a 30 minute setup session.
- `POST /api/fixes/guard/repos`, `/guard/repos/add`, `/guard/repos/remove`: list, add (or rotate the token of) and
  remove repositories. Cookie or setup session, caelo.sh Origin only. At most 5 per account, enforced in one SQL
  statement. A new token is made only while Guard is active.
- `POST /api/fixes/guard/ci` `{repository}`: bearer CI token only, refused with any Origin. The token must belong to
  that repository, and Guard must be active by the same Polar check as the account page (a confirmed answer is
  reused for at most 10 minutes; unknown means off).
- Only keyed hashes of CI tokens and setup sessions are stored (migration `0007_guard_service.sql`).

## Tests

- CLI: `npm test` (`test/guard-ci.test.js` runs a copy of the CLI against a local stand-in server).
- Worker: `node --test workers/fixes/*.test.mjs`. With `CAELO_CLI_DIR` set to this checkout, one more test runs the
  real `caelo guard ci` against the real worker code.
