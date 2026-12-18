# Security policy

Caelo is a security tool that runs on your machine and reads your source code, so a flaw in Caelo
matters. Please report one privately.

## Reporting a vulnerability

Email **arthi@irthlabs.com**, or use GitHub's "Report a vulnerability" button on this repository
(Security > Advisories). Please do not open a public issue for a security problem. We acknowledge
within 48 hours and aim to ship a fix or share a plan within 30 days. Good-faith research is welcome.

Supported version: the latest release on npm.

## What Caelo promises, and how to check it

| Promise | How it is kept |
|---|---|
| Free scans read project files locally | Project content is treated as data. When an eligible finding is present, Caelo invokes installed Git with fixed read-only commands to verify repository, tracking and ignore state. It never executes project code. |
| Free scans run locally | Scans, `--json` and the local MCP tools do not send project files to a service. Account commands and signed-in paid repair requests contact `caelo.sh`. Guard runners can also make explicitly configured journey checks and send configured alerts. Review the Guard guides before enabling a runner. |
| Never handles your password | Sign-in happens on caelo.sh. The CLI receives a 30-day token, stored in your user config folder with owner-only access |
| Detected secret values are masked | Matched values are masked at detection before they reach the text report, `--json` or MCP tool result. Tests assert the matched raw values are absent. Pattern matching cannot identify every possible secret. |
| Git inspection uses fixed commands | Local checks may invoke installed Git with fixed arguments to verify repository, tracking and ignore state. Project text is treated as data. Caelo does not execute application code during a scan. |
| Small, auditable package | The npm tarball contains `bin/`, `lib/`, the documented Guard guides and helpers under `docs/`, `README.md`, `LICENSE` and `package.json`. CI enforces the package allowlist. |

## In scope

Anything that breaks a promise above: a scanned repository that makes Caelo read outside the target
folder, execute something, hang (for example a regular expression that backtracks badly), print an
unmasked secret, or pass repository-controlled text to an AI agent in a way that could steer it.

False positives and false negatives are bugs, not vulnerabilities: please open a normal issue.


The CLI's optional Quick Fix requires an explicit preview and an Ed25519-signed, plan-specific grant. Plans stay in user-private local state. A grant can be provided through standard input or recovered from the account service by a signed-in interactive terminal. It authorizes the supported, reviewed edits in one plan for the bound project. The client verifies file identities and hashes, checks applicable changes and reruns its scan. Unsupported repairs and provider credential rotation require action by the user or their team.

The MCP server exposes five local tools for scanning, repair planning, repair verification, Passport summaries and Guard policy drafting. It does not expose payment, account sign-in or paid repair application. Some tools retain local plan or comparison state. The host controls which tool calls are permitted.

Payment and account management happen on the website through the user's browser. The account service decides what an account has paid for. A local file alone cannot create a paid entitlement.
