# Changelog

## 0.1.9 (release candidate)

- Run `caelo connect --help` to choose a local MCP settings format. Caelo prints settings for review without editing your client or approving any tools.
- Terminal login requires an interactive session and shows the code expiry. Guard setup stays in the signed-in browser. Account checks show confirmed repository capacity and keep Quick Fix orders visible when Guard cannot be confirmed.
- Repair previews explain how to recover a purchase and cancel safely. Noninteractive repairs accept grants through standard input without waiting silently for a keyboard.

## 0.1.8

- Guard strict CI returns incomplete coverage when credentials are missing, the subscription is inactive or the account service cannot be reached.
- `caelo guard watch` checks approved revenue, AI cost, journey, performance, configuration, backup, dependency, migration, code review and incident evidence on a trusted runner. Missing inputs remain visible as incomplete coverage.
- Guard signs local results, verifies receipt history and checks coverage through a separate heartbeat. Recovery alerts retry after rejected delivery, and `caelo guard weekly --send` sends a summary to an approved notification destination.
- Dependency inventory accepts exact installed prerelease versions and package aliases while preserving complete lockfile coverage and explicit package identity.
- The `guard_policy` MCP tool drafts monitoring settings from plain English for review. It activates no checks. The desktop bundle contains five local tools, is named Caelo and credits Irth Labs.
- Guard operation requires a confirmed subscription, trusted scheduling and supplied exports. Repair proposals and Quick Fix application still require review and the applicable signed grant.
- Run `caelo --fix` in a project folder to review and approve all supported repairs together. Scripts can approve the specific preview with `--apply --all <id>`. Applying requires a valid Quick Fix grant. Scans, previews and undo remain free.

## 0.1.7

- Passport exports include just the latest observation by default. Use `--full-history` to share an entire timeline. Output permissions are checked before the signed record is written.
- Local Passport records with signature verification, private review decisions and recurrence, history export, monthly summaries and opt-in local comparisons.
- Optional repair and undo receipts. Guard supports review ownership and local comparison evidence. Incomplete comparisons withhold new-finding counts.
- `passport_summary` adds an unsigned aggregate scan to MCP. `caelo connect` prints local stdio settings for common clients.

- `caelo guard ci` runs Caelo Guard in your own GitHub Actions: it lists findings that are new since the pull request base or the previous push, with a fix prompt for each, in the job summary and a pull request comment, sends Slack or HTTPS alerts with counts only, and can fail on a new critical finding. Without an active Guard subscription it prints the normal local results. See docs/guard-ci.md.

- `caelo --fix <path>` previews repairs as numbered changes, exposed keys first, and lists the steps that stay with you. It shows only the changed lines, with values masked. It changes nothing in the project. `--apply` (all or nothing, checked by a rescan) and `--undo` (with `--keep-edits` when you edited a file since) apply a plan after one Quick Fix purchase. A grant covers every change of the plan it was bought for, over several applies, and a signed-in terminal fetches it.
- Two read-only MCP tools: `plan_fixes` returns the same plan, and `verify_fixes` checks repairs made by you or your agent. It searches the whole project for each key that was found, and calls everything else no longer detected, with the reason why that is not proof.
- Prompt caching check (needs review): `ai-spend.no-prompt-cache` flags Anthropic calls that resend a growing conversation or tool loop, or a long fixed system prompt or tool list, when nothing in the project sets `cache_control` and the project is not on the Claude Agent SDK. The finding names what is overpaid, where to add `cache_control` (and when to use the 1 hour cache), and how to prove it with `usage.cache_read_input_tokens`.
- AI spend checks (needs review): `ai-spend.unauthenticated-route` flags a request handler that calls OpenAI, Anthropic or Gemini with the app's own key and checks no user; `ai-spend.no-rate-limit` and `ai-spend.no-usage-cap` flag projects with AI routes and no rate limiter or usage cap anywhere. Each finding states what leaks, the fix, and how to prove the fix against the provider's usage report.
- New check, off by default until it is measured: `browser.next-config-env` flags a secret-named or server-only key in the `env` block of `next.config`, which Next.js inlines into client code with or without a `NEXT_PUBLIC_` prefix. Turn it on with `CAELO_CANDIDATE_RULES=browser.next-config-env`.
- Optional sign-in: `caelo login`, `caelo account` and `caelo logout`. You approve the sign-in on caelo.sh, and the CLI never sees your password. Scans still need no account and send nothing.
- `caelo guard` opens Caelo Guard (US$249/month) for accounts with a confirmed subscription.
- In a signed-in terminal, `--apply-fix` fetches a Quick Fix you paid for, so there is nothing to paste.
- Interactive terminals may offer sign-in, or mention one relevant paid option, after the results. `caelo prompts off` stops this. `--json`, `--mcp`, CI and piped output are unchanged.
- Irth Labs services are quoted on request. The report no longer shows a price for them.

## 0.1.6

- Completed high-risk findings in CLI and MCP reports now link to the optional Irth Labs App Health Check. Free reports include local recheck guidance.
- A confirmed untracked secret-bearing .env can be previewed for an exact .gitignore edit. The optional US$19 Quick Fix authorizes that edit on the same computer and verifies it locally.

## 0.1.5

- A completed scan now keeps its score when the last directory entry exactly meets the entry limit. Scans with additional entries still report partial coverage.
- The MCP server resolves the project directory before enforcing its drive-root and home-directory restriction. Unavailable paths return a tool error.

## 0.1.4

- Clarifies Caelo as a local developer security scanner for AI-built products.
- Aligns package, MCP and client descriptions. Checks and findings are unchanged.

## 0.1.3

- File, directory, entry, elapsed-work and retained project-text budgets produce explicit partial coverage. Incomplete scans withhold the score, grade and badge invitation.
- JSON reports carry schema version 1, completion status and safe coverage-gap counts. Exit 2 also covers incomplete scans. Known MCPB, VSIX and TGZ archives are intentional exclusions.
- Secret masking reveals the character count without a secret-derived prefix or suffix.
- Repository discovery stops at the selected folder. Linked worktree metadata requires a verified pointer back to that folder.
- Pre-commit execution pins the reviewed release. Manual container builds use separate tags, and only a matching stable published release promotes latest. The container uses a digest-pinned Node 24 base.

Security fixes. A repository being scanned is untrusted input; before this release a crafted one could
stall Caelo or write its own text into the report. Upgrade if you run Caelo on code you did not write
(pull requests, CI, an AI agent's MCP tool).

- A `.gitignore` line with many `*` could make the scan hang (exponential regex backtracking). Ignore
  lines are now matched with a linear glob matcher.
- A file of repeated `eyJ` made the JWT check quadratic (20 s at 160 KB). The pattern is now linear.
- Four more inputs took minutes or did not finish, each from a single file under the 1.5 MB size limit:
  a `.sql` file of unclosed `/*` comments, a policy with a very long `to` role list, a Firebase rules
  file with thousands of `allow` lines, and any file with tens of thousands of findings (line numbers
  were counted from the top of the file for each one). All four are now linear.
- One file with about 125,000 findings ended the scan with `internal error: Maximum call stack size
  exceeded` (exit code 2) and no report. It is now scanned like any other file.
- Memory: Caelo kept the text of every file until the end of the scan (about 1 GB for 700 files of
  1.4 MB). It now keeps only env and SQL files, which the project-level checks need, so memory follows
  the largest file instead of the size of the folder.
- Env checks now respect anchored and nested ignore rules and ignored folders. A copied worktree
  whose git directory is missing is reported with cautious wording. Oversized ignore files and
  excessive rule comparisons are bounded rather than allowing a scan to stall.
- File paths, matched lines and the `ref` inside a Supabase JWT were printed as they were, so a crafted
  repository could add lines such as "No findings" to the report or send escape codes to the terminal.
  Control, bidirectional and zero-width characters are now shown as visible escapes in every output mode.
- MCP: the tool result begins with a notice that paths and values are data, not instructions. The tool
  refuses a drive root or a home folder.
- `package.json` now has `repository`, `bugs` and `author`.

## 0.1.2

Fewer false positives, git-aware env checks, `--json`, honest output.
