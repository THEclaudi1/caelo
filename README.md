[English](./README.md) | [简体中文](./README_ZH.md) | [日本語](./README_JA.md) | [한국어](./README_KO.md) | [Español](./README_ES.md)

# Caelo

**Catch leaked credentials, risky database rules, and unguarded AI routes before you ship.**

## Quickstart

```bash
npx caelo .
```

Run this from your project folder. The dot tells Caelo to scan the current directory. To check a different folder, run `npx caelo ./my-app`.

Free local security CLI and MCP server. Fixed patterns inspect your project files without uploading source code. Node.js 18 or later. MIT licensed.

![Caelo scanning a synthetic demo project](./docs/assets/caelo-demo.gif)

[Quickstart](#quickstart) | [Checks and measured limitations](#what-it-checks) | [Contribute](./CONTRIBUTING.md) | [Star on GitHub](https://github.com/irthlabs/caelo)

[![npm version](https://img.shields.io/npm/v/caelo)](https://www.npmjs.com/package/caelo)
[![license](https://img.shields.io/npm/l/caelo)](LICENSE)
[![node](https://img.shields.io/node/v/caelo)](https://nodejs.org)

The first run of `npx` may download the package. Once installed, Caelo reads files as data without running your app, calling an AI model or uploading source. Matched keys are redacted in reports.

## Caelo Pocket

[Review existing security evidence](./docs/pocket-review.md) for a specific commit. Pocket separates failed controls from missing records, summarizes supported reports locally and produces a printable HTML review. It does not run a live assessment.

The **Pocket tier** costs **$999/month** and includes Guard for up to five repositories. [Check plan availability](https://caelo.sh/pocket). You can use the offline reviewer and manual summary skill without a subscription.

Get the [local reviewer and checksum](https://caelo.sh/pocket#start) or read a [sample report](https://caelo.sh/reports/pocket-example). Extract the ZIP and run `node check-install.mjs` with Node.js 18 or newer.

To add the manual summary skill to a project, select your assistant when prompted. This installs the instructions only. Use the local reviewer to create the summary. Skip Eve for now because its installer removes the manual invocation setting.

```sh
npx skills@1.12.2 add https://github.com/irthlabs/caelo/tree/master/plugins/caelo/skills/pocket --copy --no-telemetry
```

Claude Code users can instead load the included plugin from the extracted folder with `claude --plugin-dir ./plugins/caelo`. Enable only one Caelo plugin. Use `/caelo:pocket` with a sanitized summary and keep original reports, credentials and source code out of chat. Your model provider may receive the summary.

From this source checkout, build the local reviewer with `node scripts/build-pocket-preview.mjs ./pocket-dist`. Run `node ./pocket-dist/check-install.mjs` to verify the files and test the reviewer.

## What the output looks like

This is the real output for a small, deliberately leaky demo app (the fixture is in
[`test/demo-app.js`](test/demo-app.js), and a test fails if this block drifts from what the code prints):

<!-- sample-output:start -->
```text
Caelo roast: /home/you/my-app
6 files examined, 0 skipped
findings: 2 critical, 1 high, 0 medium, 0 low
grade: Critical (38/100)

CRITICAL (2)
- Stripe live secret key in source
    .env:2  (secrets.stripe-secret)
    value: [redacted] (45 chars)
    why: Matches the Stripe live secret key format, in a file that a running app or its config can read (not a test, fixture, example or dataset).
    fix: Revoke this key in the provider dashboard now (assume it is compromised), issue a new one, keep it only in server-side environment variables, and purge it from git history.
- Supabase service-role key in source
    src/lib/admin.ts:3  (secrets.supabase-service-role)
    value: service_role JWT (ref xyzcompany)
    why: A JWT with role=service_role bypasses row-level security. The anon key is fine; this one is not.
    fix: Roll the service-role key in Supabase, remove it from client-reachable code, and use it only in server-side code (API route, server action, edge function).

HIGH (1)
- Env file with secret-looking values is not git-ignored [needs review]
    .env:1  (env.not-ignored)
    value: (.env sets STRIPE_SECRET_KEY)
    why: There is no git metadata in this folder, so Caelo cannot tell whether this file is committed. No .gitignore rule excludes it, and if this folder was exported or downloaded from a repository, the file was in that repository.
    fix: Add `.env*` and `!.env.example` to the root .gitignore. If the file was ever committed, remove it from history and rotate every secret it held.

Caelo matches known leak patterns in files. It does not run your app, so a clean scan is not proof the app is secure.
After applying a fix, rerun npx caelo . from the project folder to check the result.
Irth Labs can verify these findings and give you a fixed quote for repairs. Request an App Health Check at https://www.irthlabs.com/start?service=app-health-check
```
<!-- sample-output:end -->

`[needs review]` marks a finding where the pattern is clear but the intent is not: a policy that lets
everyone read a table is correct for blog posts and a leak for invoices. Findings without the tag are
format matches Caelo is confident about.

## What it checks

On by default:

| Check | Rule id | Severity |
| --- | --- | --- |
| A Supabase `sb_secret_` key in a file | `secrets.supabase-secret` | critical |
| A Supabase `service_role` JWT (decoded locally; the anon key is not flagged) | `secrets.supabase-service-role` | critical |
| Provider keys in files a running app can read: Stripe, OpenAI, Anthropic, AWS, GitHub, SendGrid, Slack, Google, private key blocks | `secrets.*` | critical or high |
| Env files that git tracks, or that git can see and nothing ignores | `env.committed`, `env.not-ignored` | high |
| Supabase tables that no migration ever enables row-level security on | `supabase.rls-not-enabled` | high |
| AI spend: AI routes with no rate limit, including routes that check no signed-in user | `ai-spend.no-rate-limit` | medium (needs review) |
| AI spend: Anthropic conversation or tool loop with no `cache_control` | `ai-spend.no-prompt-cache` | medium (needs review) |
| AI reliability: an OpenAI, Anthropic or Gemini client or call with no timeout, on a path a user waits on | `ai-reliability.no-timeout` | medium (needs review) |

On 10 Dec 2026 we tested Caelo on 300 public projects that no fix was made from, with blind review.
Two checks passed our bar of 80% real warnings: `ai-reliability.no-timeout` (33 of 40) and
`ai-spend.no-rate-limit` (13 of 15). The other checks above fired too rarely in that test to prove.

Off by default, because too many of their warnings in our blind tests were not real risks:

| Check | Rule id | Real warnings in the latest blind test |
| --- | --- | --- |
| A server-only key behind a browser-public prefix | `browser.public-secret-name` | 7 of 16 |
| A secret-named or server-only key in the `env` block of `next.config`, which Next.js ships to the browser with or without a prefix | `browser.next-config-env` | New, not measured yet |
| Firestore, Storage and Realtime Database rules with no condition (`allow write: if true`, `".write": true`) | `firebase.open-rule` | 6 of 15 |
| AI spend: a request handler that calls a model with the app's own key and checks no signed-in user | `ai-spend.unauthenticated-route` | 6 of 12 |
| Postgres row-level-security policies whose condition is literally `true` | `supabase.permissive-policy`, `supabase.public-read-policy` | 2 of 8, 1 of 4 |
| AI spend: no per-user credit, quota or usage cap anywhere in the project | `ai-spend.no-usage-cap` | 5 of 5, too few to prove |

You can still turn them on with `CAELO_CANDIDATE_RULES`. Give it a comma list of rule ids, a family
such as `firebase`, or `1` for all of them. Their findings are then marked as candidates.

The grade starts at 100 and loses 25 per critical, 12 per high, 5 per medium and 2 per low finding:
90 and up is `Solid`, 70 and up `Needs work`, 40 and up `At risk`, below that `Critical`.

## What it deliberately does not flag

- Keys that are meant to be public: Supabase anon and `sb_publishable_` keys, Stripe publishable keys,
  Firebase web config, PostHog, Sentry, Maps and similar.
- A local `.env` that is git-ignored. That is where secrets belong, so Caelo reports that it saw the
  file and does not flag the values inside. To know whether a file is tracked, Caelo reads `.git/index`
  as data. It never runs `git`.
- Placeholders such as `sk_live_xxxxxxxx` or `your_key_here`, and the fixed `service_role` key that every
  local `supabase start` uses.
- A browser-public variable name that only appears in prose (`.md`, `.txt`). Documentation does not ship
  to the browser.
- SQL policies that a later migration drops or rewrites. Migrations are replayed in path order and judged
  on their final state.

## Limits

Caelo is a pattern scanner, and it is honest about that:

- A clean scan is not proof the app is secure. Caelo does not understand your auth or business logic.
- It cannot see your live database. Row-level security that was switched on by hand in the Supabase
  dashboard does not appear in your files, so the SQL checks can be wrong in both directions.
- It reads the working tree, not git history. A key you deleted last week is still in history.
- It will sometimes flag a test fixture or an already-rotated key, and it will miss a secret that has
  no recognizable format (a database password, a custom token).
- It skips `node_modules`, `.git`, build output (`dist`, `build`, `out`, `.next` and similar), `vendor`,
  virtualenvs, lockfiles, binary files, files over 1.5 MB, and symlinks. It stops after 20,000 files and
  says so.

## Options and exit codes

```bash
npx caelo .                 # scan the current folder
npx caelo ./my-app          # scan a specific folder
npx caelo <path> --json     # the same result as JSON
npx caelo --fix <path>      # preview repairs as diffs; changes nothing
npx caelo login             # optional: sign in through caelo.sh
npx caelo account           # your plan, what it includes, your purchases
npx caelo guard             # check access and see where to open Guard
npx caelo logout
npx caelo prompts off       # hide sign-in and paid offers
npx caelo --version
npx caelo --help
```

Exit code `0` means a completed scan with no critical finding, `1` means at least one critical finding,
`2` means incomplete coverage or an internal error, and `64` is bad usage. Output is plain text with no color codes, so it reads the same in a
terminal, a pipe or a CI log.

`--json` prints `schemaVersion` (1), `status`, `coverage`, `caelo` (version), `target`, `examined`, `skipped`, `truncated`, `score`, `grade`,
`counts`, `findings` and `notes`. Each finding has `file`, `line`, `ruleId`, `title`, `severity`, a
redacted `value`, `why`, `fix` and `confidence` (`confirmed` or `needs_review`), plus `occurrences`
when one browser-exposed variable name is used in several files.

## Install it with a package manager

Caelo runs fine with a one-off `npx caelo .`, but you can also install it for good:

```bash
# Nix (locked release source and dependencies)
nix run github:irthlabs/caelo -- .

# mise (no plugin needed)
mise use -g npm:caelo

# npm, global
npm install -g caelo
```

Requires Node.js 18 or newer. The Nix flake supplies its own pinned runtime and locks the release source and npm dependency closure.

## Local release records

Create a signed Passport from the parent of a project. Use a public label that is safe to share. Each export needs a new filename outside the project.

```sh
caelo passport ./app --project "Example Shop" --release v1 --out ./v1.json
caelo passport verify ./v1.json
caelo passport ./app --release v2 --latest --out ./v2.json
caelo passport export ./app --full-history --out ./history.json
```

Share the fingerprint separately with the recipient. The signature can detect changes to a record. The sender supplies project labels and evidence. A signature cannot establish their identity, certify the software or prove a secret was revoked. The signed history includes aggregate counts and any attached measurements. Private decisions, paths, rule details, source and signing keys stay out of the file. The default export shares one observation. Only add `--full-history` to share the saved timeline, including its attached measurements.

Use `caelo passport --help` for local review, monthly summaries, evidence imports and optional comparisons. See [the Passport guide](https://github.com/irthlabs/caelo/blob/master/docs/passport.md) for privacy, recovery and limits. Free local records require no subscription.

## Use it inside your editor (MCP)

Caelo is also an MCP server, so you can scan your repo without leaving Cursor, Claude Code, Windsurf
or any MCP client. This build exposes five read-only tools.

- `roast_project` takes the folder path and returns the same report as the CLI.
- `plan_fixes` takes the folder path and returns numbered repairs, with the changed lines masked, for your agent to make.
- `verify_fixes` takes the folder path and the plan's `id` (or the earlier findings) and returns what is no longer
  detected and why that is not proof, what remains, what is in doubt and what is new. With the `id` it also searches the
  whole project, build folders included, for each key that was found.
- `passport_summary` returns aggregate counts from a fresh scan. It cannot access private history or sign a Passport.
- `guard_policy` drafts a policy for human review. Try "Check renewals and watch AI spending."
  Inspect the listed checks and limitations, then supply the required data sources. No schedule or network target is activated by chat.

Run `caelo connect --help` from a persistent installation to see the available settings formats. For example, `caelo connect cursor` prints a local MCP configuration. Review and merge only the Caelo entry into your client's settings. The paths are specific to this computer. Caelo does not edit settings or grant permissions. Local MCP tools work without a Caelo account. Never give a model your password, terminal code, recovery code or paid grant.

**Cursor** (one click):

[![Add to Cursor](https://cursor.com/deeplink/mcp-install-dark.svg)](cursor://anysphere.cursor-deeplink/mcp/install?name=caelo&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsImNhZWxvIiwiLS1tY3AiXX0=)

**Claude Code** (one line):

```bash
claude mcp add --transport stdio --scope user caelo -- npx -y caelo --mcp
```

**Claude Code plugin** (bundles the scanner, a `/caelo:scan` command, and the skill in one install):

```bash
claude plugin marketplace add irthlabs/caelo
claude plugin install caelo@caelo
```

Then run `/caelo:scan` in any project, or just ask for a security check.

**Claude Desktop** (no terminal): download [`desktop-extension/caelo.mcpb`](desktop-extension/caelo.mcpb) and open it from Claude Desktop, Settings, Extensions. See [`desktop-extension/`](desktop-extension/).

**Any MCP client** (add to your MCP config):

```json
{
  "mcpServers": {
    "caelo": {
      "command": "npx",
      "args": ["-y", "caelo", "--mcp"]
    }
  }
}
```

Then ask: *"roast this project for security issues"*.

On Windows, if your MCP client can't find `npx`, set `"command": "cmd"` and `"args": ["/c", "npx", "-y", "caelo", "--mcp"]`.

**Continue.dev** uses YAML. Add to your `config.yaml`:

```yaml
mcpServers:
  - name: caelo
    command: npx
    args: ["-y", "caelo", "--mcp"]
```

## Use it as a Claude Code skill

Prefer plain English over config? There's a Claude Code skill in [`claude-code-skill/caelo`](claude-code-skill/caelo). Copy that folder into `~/.claude/skills/` and ask Claude Code to *"run a Caelo security scan"*; it runs the scan and explains the findings.

## Run it in CI

Fail a pull request when Caelo finds something critical:

```yaml
- uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5
  with: { persist-credentials: false }
- run: npx --yes caelo@0.1.10 .
```

## Use it as a pre-commit hook

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/irthlabs/caelo
    rev: v0.1.6
    hooks:
      - id: caelo
```

The v0.1.6 hook runs `npx -y caelo@0.1.6 .`, so its executable version agrees with the reviewed hook revision.

## Show it off

Scanned and happy with the result? Add the badge to your README:

```md
[![Scanned with Caelo](https://img.shields.io/badge/scanned%20with-Caelo-c8e630?labelColor=111111)](https://caelo.sh)
```

[![Scanned with Caelo](https://img.shields.io/badge/scanned%20with-Caelo-c8e630?labelColor=111111)](https://caelo.sh)

The badge says a scan was run. It is not a certificate.

## How it is built

- `lib/scan.js` walks the folder and reads files. `lib/rules.js` holds every rule as a regular
  expression or a small state machine. `lib/git.js` parses `.git/index`. `lib/report.js` formats the
  result. None of them opens a network connection.
- `lib/account-api.js` handles account access and optional Guard notifications. Only explicitly configured
  live Guard journeys contact test targets. A free project scan and the MCP tools operate locally.
- The one dependency, `@modelcontextprotocol/sdk`, is loaded only for `--mcp`.
- Tests: `npm test`. Every rule has a "should flag" case and a "should not flag" case, and one test
  checks that Caelo scanning its own repository finds nothing.

Found a false positive or a miss? Please open an issue with the smallest file that reproduces it.

## Preview and apply repairs

```sh
caelo fix                               # review all repairs, then approve once
caelo fix ./my-app                      # review another project
caelo undo                              # restore the last repair
caelo undo --keep-edits                 # keep files you edited after the repair

# Advanced selection and scripts
npx caelo --fix .                        # preview: numbered changes, diffs, what stays with you
npx caelo --fix . --apply                # apply the safe changes
npx caelo --fix . --apply --include 2,5  # also apply the review changes you name
npx caelo --fix . --undo                 # put the files of the last apply back
npx caelo --fix . --undo --keep-edits    # the same, but keep the files you edited since
```

After installing Caelo, run `caelo fix` from your project root. With no global install, use `npx caelo fix`. Read the masked changes, then type `apply` to approve every supported
edit shown, including changes that can affect app behavior. Press Enter to stop. A signed-in terminal checks for
your Quick Fix purchase after approval. Otherwise paste the grant when prompted. No purchase happens in the CLI.
Caelo reports remaining findings, manual steps and any edits that need another preview.

The short commands also accept a project path. JSON output and redirected input or output keep previews read-only.
The older `caelo --fix <path>` remains a read-only preview. `caelo --fix` without a path retains its interactive approval.
Use `caelo ./fix` or `caelo ./undo` to scan folders named after these commands. In scripts, an existing folder named
`fix` or `undo` also wins for a bare name or that name with `--json`. For scripts, review
`caelo --fix . --json`, then pass its `id` to `caelo --fix . --apply --all <id>` with the grant on standard
input. The ID selects the reviewed plan. A changed plan requires a fresh preview.

The preview and `caelo undo` are free. `--apply` needs one Quick Fix purchase for the plan: the preview prints a
`caelo.sh/fix#...` link for it, and one purchase covers every change in that plan for that project, over any number of
applies. You can also make the previewed changes yourself and rescan. Add `--json` for a machine-readable plan.

- **Safe** changes only add an ignore rule for an env file that git does not track. A deploy that uploads the folder may
  stop sending that file, so set its variables in the host's settings. **Review** changes can alter how the app behaves,
  so approve them by number or as part of the whole plan. **Manual** items are steps that no edit can do.
- A key in your code is always a manual item. Caelo says how to revoke it and where to read the new one, and does not move
  it, because it cannot prove what else in your app reads the environment.
- A preview shows the file, the line number and the changed lines, and no other line of your files. Values from your
  project are masked in the changed lines too. `--json` has every detail.
- An apply is all or nothing. Caelo checks that the files are unchanged, saves the originals, writes, and rescans. If a
  finding is still there, a new one appears or the scan is incomplete, it puts every file back.
- **No longer detected is not the same as fixed.** A rescan looks for known patterns. It cannot tell whether a limit is
  used by your routes or whether an SQL rule was run on your live database.
- `--undo` covers the last apply. If you edited one of its files since, for example to put a new key in `.env`, it changes
  nothing and names the file. With `--keep-edits` it keeps your version, puts the other files back, saves the originals
  of the edited files in Caelo's private folder and prints where. Those copies can hold secrets: delete them after use.
- If an apply or undo is interrupted, the next apply or `--undo` first puts the files back. A preview asks you to do so.
  Do this before you copy the folder or move it to another disk: in the new place Caelo does not know about it.
- A grant covers every change of the plan it was bought for, in any order and over several applies, also after an undo,
  and never a change that came later. Bought changes keep their numbers. New lines in `.env`, an existing
  `.env.example` and other line endings are fine. If you edited the lines of a bought change, or the file both above and
  below it, Caelo refuses instead of guessing, and says what you can do.
- A grant is for one project folder on one computer. You can rename the folder or move it on the same disk. A copy, a new
  clone or a folder moved to another disk is another folder, even at the same path. New plans also identify
  the local Git checkout. Replacing its `.git` directory or worktree marker requires a new plan. Normal commits
  and branch switches keep that identity. Caelo still checks the exact edits before applying them.
- In a terminal signed in with `caelo login`, Caelo fetches the grant from caelo.sh and sends only plan identifiers.
- Caelo's private folder is `%LOCALAPPDATA%\caelo\quick-fixes` on Windows and `~/.local/state/caelo/quick-fixes` elsewhere. It
  keeps the original and new bytes of the last apply, which can contain secrets, until you undo it or apply again. It also
  keeps masked findings, salted hashes of the keys found, and the changes of a plan that can be bought, all without raw
  secrets. Plans are deleted after 90 days, except one whose grant you used. Use a grant within 90 days of the preview.
  Nothing from this folder is sent.
- Caelo never runs your code, so run your own tests after a change.
- A key that was exposed stays exposed until you revoke it at its provider.

## Fix an untracked .env

A complete scan may confirm that an untracked `.env` contains a secret-looking value. From the Git repository root, preview the exact line that would protect that file:

```sh
npx caelo --preview-fix .
# Choose a specific finding when the repository has several .env files.
npx caelo --preview-fix . --file packages/api/.env
```

The preview and apply commands require an installed Git executable. Use the host CLI for a writable project and persistent private plan storage.

You can add the previewed rule yourself and rerun `npx caelo .` for free. When checkout is available, Quick Fix costs US$39 for every change in one repair plan for one project. The legacy preview below covers one .gitignore rule. Use `caelo --fix .` to preview a full repair plan. An eligible preview creates a private plan on this computer. The checkout link contains a random-salted plan identifier in its URL fragment. Your repository path, filenames, scan results and file contents stay on your computer. Keep the plan and use the same project and computer when redeeming your grant.

After payment, run `npx caelo --apply-fix .` and paste the grant when prompted. In a terminal signed in with `caelo login`, Caelo fetches the grant for you from caelo.sh, sending only the plan identifier. You can also pipe the grant to standard input. Caelo verifies the signature and the previewed inputs, appends the exact rule, checks it with Git and rescans. It preserves the contents of the `.env`. Rotate any credentials that may have been exposed before you added the rule. The free report continues to show the remaining findings and their recommended fixes.

## Accounts and plans

Scanning never needs an account. You see the full results first, signed in or not, and a scan sends nothing.

| Plan | Price | What it includes |
| --- | --- | --- |
| Free | Free | Unlimited local scans, full results and fixes, JSON output, the MCP server |
| Quick Fix | US$39 per plan | Every approved change in one `caelo fix` plan for one repository, applied and checked on your machine. Each additional plan costs US$39. |
| Caelo Guard | US$249/month | One GitHub repository included. Each additional repository is US$99/month. Includes CI checks, release rules, fix prompts, Slack and HTTPS alerts, and local AI spend comparisons. |

To monitor one application, start with [the Guard setup guide](docs/guard-watch.md).
Run `caelo guard watch` on a trusted runner and `caelo guard weekly` for the owner report.
Guard can block new problems by severity and category. Run `caelo guard spend` with two matching
request-level exports to find missing or duplicate entries and cost differences. An optional budget
applies to the provider export. See the [Guard guide](https://github.com/irthlabs/caelo/blob/master/docs/guard-ci.md)
for the file format, limits and CI setup.

`npx caelo login` shows a short code in an interactive terminal. Open <https://caelo.sh/account>, sign in and enter it under **Sign in a terminal**. Only approve a request you started when the code matches your own terminal. Never share it in chat.
The CLI never sees your password. The sign-in lasts 30 days and is kept in your user config folder
(`%LOCALAPPDATA%\caelo\account` on Windows, `~/.config/caelo/account` elsewhere), readable only by you.
`npx caelo account` shows your plan and purchases. For Guard, choose **Open Caelo Guard** in the signed-in browser.
If Guard status is unconfirmed, retry the account check before paying again. Quick Fix purchases are listed separately.
`npx caelo logout` signs out this terminal. The account page can sign out every terminal at once.

After a scan in an interactive terminal, Caelo may offer sign-in or mention one paid option that fits a finding.
It never asks in `--json`, `--mcp`, CI or piped output. Run `caelo prompts off`, or set `CAELO_NO_PROMPTS=1`, to
stop it. If you have a folder called `account`, `login`, `logout`, `connect`, `passport` or `guard`, scan it with `caelo ./account`.

## Who makes it

Caelo is an MIT-licensed project from [Irth Labs](https://www.irthlabs.com), a cybersecurity research and engineering company.

**A vulnerability should only have to be discovered once.**

Irth Labs also offers security reviews and repairs. When a completed scan has critical or high findings, the CLI and MCP
report ends with a link to [request an App Health Check](https://www.irthlabs.com/start?service=app-health-check).
Opening it sends no report, project path or finding. The line never appears in `--json` output.

Git awareness is limited to repository discovery within the selected scan folder. A root .git file can select linked-worktree metadata outside that folder. Only Git metadata and ignore files are read for this purpose. Caelo never executes Git. Selecting a subfolder does not read a parent repository's index.

Incomplete scans preserve findings and return explicit coverage-gap counts. Their score and grade are unavailable, and the CLI returns 2 unless a critical finding requires exit 1.

## Compare ways to run Caelo

| Task | Local CLI | MCP server |
| --- | --- | --- |
| Start a scan | Run `npx caelo .` | Approve the scan in your editor |
| Project access | Selected directory | Directory available to the server |
| Output | Terminal report or JSON | Tool result returned to the editor |
| CI | Documented exit codes | Use the CLI for batch jobs |

Both use fixed rules. Your editor may send the tool result to its configured model provider.

## Support and contribute

If Caelo helped you find a problem, [star the repository](https://github.com/irthlabs/caelo). Report a false positive through the issue templates, or read [CONTRIBUTING.md](./CONTRIBUTING.md) to propose a rule with safe fixtures.

## License

MIT. See [LICENSE](LICENSE).
