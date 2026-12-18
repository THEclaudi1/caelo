# Guard for one production application

Start with one business promise. For example, every settled renewal should give the paying account access through the correct date. Reconcile at the end of each reporting window, then add browser checks for the checkout page and login. Guard includes one GitHub repository for US$249/month. Each additional repository costs US$99/month and needs its own token and private home.

## First run

Use an installed build containing `caelo guard watch` on a trusted runner. Its checkout is input data. Keep the runner, executable, policies, credentials, browser tests, schedule and exports under operator control. Never let a pull request define them. Do not install or run code from a proposed change on this machine.

1. Register the repository in Guard. Supply `CAELO_GUARD_TOKEN` through the runner's secret store and set `GITHUB_REPOSITORY` to the registered owner/name. The service checks a bearer token and name. It does not independently attest the runner or GitHub repository ID.
2. Set `CAELO_GUARD_HOME` to a new absolute directory outside both checkouts. From the current checkout run `caelo guard init`. Use an account with private home and temporary directories. Keep the new folder across runs.
3. Open `policy.json` in that directory. The initial file specifies a daily code review. Edit and review its checks. To start from conversation, ask your editor to use `guard_policy` with "Check renewals and keep AI costs below $500 a month." The tool drafts groups and a USD limit, lists unrecognized conditions and activates nothing. Review each original clause, supply the actual repository and approve the file yourself.
4. Put fresh, trusted exports in the private `inputs` directory. For the following policy use [the revenue and spend formats](guard-business.md) and [the journey format](guard-journeys.md). Use a month-to-date export for a monthly budget. The budget covers exactly the supplied window.
5. Run `caelo guard watch`. Set an actual scheduler with the same cadence as the policy. Changing `intervalHours` only changes the expected cadence. The CLI runs once.

```json
{
  "version": 1,
  "repository": "example/app",
  "intervalHours": 1,
  "checks": {
    "revenue": { "graceSeconds": 3600 },
    "spend": { "budgetUSD": "500", "trendPercent": 20 },
    "journeys": {
      "expectedSteps": { "purchase": ["sign-in", "checkout-ready", "test-access"] }
    }
  }
}
```

The checks have separate inputs. Enabling a check without providing its required data produces incomplete coverage. Use an opaque reference per product and account. Exports contain no passwords, customer contact details, prompts or card details. Capture fresh snapshots atomically. A complete flag is a claim made by the operator. A matching export cannot establish whether the upstream source left out events.

## Add checks as needed

| Policy key | What to provide | What to look for |
|---|---|---|
| revenue | revenue.json, optionally via [CSV conversion](guard-revenue-import.mjs) | Missing paid access, repeat settlements, expiry differences, revoked coverage, missed renewals |
| spend | spend.json, comparable nonoverlapping windows for trends | Missing or repeated requests, model changes, cost per request, increases and budget breaches |
| journeys | journeys.json or approved public HTTPS targets | Required ordered steps, expected responses, latency and certificate expiry |
| performance | performance.json with stable metric names, profile and limits | Absolute breaches and regressions since the last comparable run |
| configuration | Approved environment variable names, then an explicit baseline | Missing settings and drift from approved values |
| backups | Pinned backups.json file bundle | Isolated temporary restoration and digest readback |
| dependencies | npm lock v2/v3 and fresh dependencies.json | Exact advisory matches, unmaintained packages, updates and major changes |
| migrations | Trusted CAELO_GUARD_BASE_SHA and matching migrations.json when changed | Potentially destructive or unsupported SQL and gaps in recovery evidence |
| review | An earlier checkout via --base, plus optional commit-bound repair-tests.json | New code findings, repair proposals and recurring patterns |
| incidents | incidents.json | Categorized errors near earlier releases and concurrent settings drift |

See [integrity checks](guard-integrity.md) for backup and migration limits, and [the inventory producer](guard-inventory.mjs) for processing local npm reports. The runner caps each input at 8 MiB. The local bundle drill restores files only. External database restore claims are incomplete. A knowledgeable operator still needs to confirm an actual database restore and application compatibility.

### Browser journeys

The [browser helper](guard-browser.mjs) runs in a separate trusted synthetic suite you control. Use dedicated test users, test billing and assertions that explicitly return true. Export only the resulting summary to `inputs/journeys.json`. Store the ordered list independently in the approved policy. The runner never executes a script from an export. Live HTTPS mode only performs GET checks. It cannot complete a multi-step checkout.

```js
const snapshot = await measureJourneys([{id: "purchase", steps: [
  {id: "sign-in", run: signInTestAccount},
  {id: "checkout-ready", run: expectSandboxCheckout},
  {id: "test-access", run: expectTestEntitlement}
]}]);
```

### Drift and incident review

Set `"configuration":{"keys":["BILLING_MODE","API_REGION"]}`. Supply these values through your trusted environment and run `caelo guard baseline` after reviewing them. Approval replaces the baseline. Normal monitoring never accepts drift automatically. The private state contains keyed fingerprints. Reports use the positions of settings in policy order. Reserve the CAELO_, RUNNER_ and GITHUB_ prefixes for the runner.

Set `"incidents":{"windowMinutes":60,"maxAgeHours":24}`. Supply a recent complete incidents.json. The example uses synthetic timestamps and a placeholder release identifier. Export UTC timestamps ending in Z. Allowed categories are checkout, auth, access, database, api, jobs, timeout and other. Use positive counts and actual release SHAs. Do not submit raw logs.

```json
{"complete":true,"generatedAt":"2026-12-17T10:00:00Z","deployments":[{"at":"2026-12-17T09:15:00Z","commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"errors":[{"at":"2026-12-17T09:20:00Z","category":"checkout","count":2}]}
```

An error is grouped with the closest preceding deployment in the specified window. Check the release and settings separately before attributing cause.

### Review, repair and recurrence

Set `"review":{}`, stage a separate earlier checkout and run `caelo guard watch --base /srv/guard/base`. Set GITHUB_SHA from the checked-out release. The comparison covers scanner rules in code from any author. It cannot determine whether an AI wrote a line. For new findings, the report explains the rule and which steps require human attention. Use [the pull request gate](guard-ci.md) for severity policies and per-finding prompts.

To record a repair, immediately compare the repaired version to the affected checkout. Provide `repair-tests.json` with `{"commit":"<40 lowercase hex characters>","passed":true}` from trusted tests for exactly that release. Caelo also checks whether the earlier pattern disappeared in a still-scannable file. It remembers the rule and file as a hash. A later match is a recurrence signal. Renames, file deletion and incomplete verification cannot establish a repair. An operator attestation cannot prove test quality or credential rotation.

Review proposed edits via `caelo fix`. Applying supported changes requires a signed Quick Fix grant and approval. Use `caelo undo` to restore the last apply. See [local draft proposals](guard-draft.md) to check a paid preview against the current project. For an already pushed and reviewed branch the optional [manual draft workflow](guard-draft.yml) creates a draft PR. Restrict the workflow to a protected default branch and require human environment approval. It verifies the requested branch head before opening the draft. The branch could change afterwards. Inspect the actual diff and current checks before merging. It never pushes code or merges.

## Automation, notifications and evidence

- [Hourly example](guard-schedule.yml) assumes a protected automation repository, a private persistent Linux runner, a separately installed executable and an operator staging the current and earlier trees and fresh inputs. Use a full Git history for migration comparisons. Configure the target environment explicitly. Give the job no production write privileges.
- Set CAELO_SLACK_WEBHOOK or CAELO_ALERT_URL only for trusted notification destinations. Each watch run with concerns sends counts, including repeat runs. A failure to confirm access or complete the run triggers a coverage warning. Keep the independent heartbeat for a stopped runner or network outage.
- The first fully passing run after a review or incomplete receipt sends caelo.guard.recovered only for an unchanged policy. A failed delivery returns exit 2 and retries on the next passing run under that policy. Destinations can receive duplicates if only one accepts delivery. Starting a new policy or recording a new issue retires the old pending recovery. An access error without a signed receipt cannot establish a recovery transition.
- Alerts exclude request IDs, source and file paths. Subscription validation requires caelo.sh. Configured journey probes and notifications contact the destinations you chose.
- Run `caelo guard weekly` or `caelo guard weekly --html` to render the rolling seven-day report from private history. The scheduled example refreshes an offline report at week.html. The HTML contains statuses, timestamps and short commit identifiers. Review it before sharing.
- Run `caelo guard weekly --send` to deliver a summary to configured alert destinations. The [weekly example](guard-digest.yml) runs on Monday UTC. The webhook receives caelo.guard.weekly with counts, check categories, current statuses, estimated missed intervals and a stale flag. Slack receives a text summary. No HTML or commit identifiers leave the runner. Exit 2 indicates missing destinations, failed delivery or stale coverage. A 2xx response proves acceptance by the receiver only. Check delivery at the final destination.
- The local signing key in history/signer.pem must remain private. Independently pin the printed signer fingerprint. Share only latest.json when appropriate. It contains repository and commit identifiers, check statuses, run time, schedule, chain and evidence digests. `caelo guard verify FILE PIN` checks a signature offline. Read the statuses as well. A signed failed check is still a failed check.
- [Independent heartbeat](guard-heartbeat.yml) runs elsewhere, with read-only access to a copy of latest.json, GITHUB_REPOSITORY and a separately provisioned signer pin. It needs no private key or subscription token. Missing, invalid, incomplete or older-than-1.5-interval evidence triggers a coverage alert. An outage affecting both schedulers needs separate external monitoring.
- The log verifies signatures, sequence, metrics and links between receipts before reporting. The local key cannot establish external truth or prevent a rollback of all local copies together. Keep independent checkpoints. Restrict private files and CI log retention. History remains local until an operator archives it. Retain the entire chain together. After a crash verify no other runner is active before investigating a stale history/watch.lock or disagreement with latest.json. Preserve evidence before recovery.

Exit 0 indicates completed checks with no triggered review, 1 indicates a review, 2 indicates incomplete coverage or delivery failure, 64 indicates invalid usage. Weekly and verify are reporting commands. Read their output for individual results.
