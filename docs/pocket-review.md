# Caelo Pocket for Claude Code

Review existing evidence on your computer. This reviewer reads JSON from standard input. It has no network client, scanner, credential input or target URL. A pass describes only the supplied evidence. It cannot establish that an application is secure.

## Local use

Run from the extracted folder or the source checkout with Node 18 or later. These commands use PowerShell 7. Replace the example revision with the full commit ID from a trusted release record.

```powershell
$revision = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
node bin/caelo.js pocket template --revision $revision
Get-Content -Raw evidence.json | node bin/caelo.js pocket review --revision $revision --json
Get-Content -Raw report.sarif | node bin/caelo.js pocket sarif --json
Get-Content -Raw github.json | node docs/pocket-github.mjs
```

The template starts incomplete. Save it locally outside version control and populate it only from verified records. Keep raw reports, repository exports and CI logs out of chat. Use UTF-8. The optional Claude Code skill under `plugins/caelo/skills/pocket/` summarizes the sanitized output only. It is provided for manual use and has no tool requirements.

## Combined review

Use a trusted commit ID and keep the input packet private. Run the following from the extracted folder with PowerShell 7. The combined template starts with no passing attestations.

```powershell
node bin/caelo.js pocket bundle-template --revision $revision | Set-Content -Encoding utf8 bundle.json
```

Fill the original packet under `evidence` using the policy below. Add only verified records under `controls`. For optional `githubExports`, supply the matching response objects described below, including `branch.commit.sha`. These replace all manually entered GitHub statuses. A missing or conflicting branch commit leaves the GitHub section incomplete. Keep this field null for an already converted packet.

Each optional `nativeReports` entry has three fields. Use `tool` for the lowercase producer name, `revision` for the full commit ID and `report` for the parsed JSON export. At most 16 native reports and 16 SARIF documents fit in a packet, subject to the combined 8 MiB limit. Native exports provide supplemental counts and cannot establish full coverage. Attaching one will always require follow-up. Do not discard adverse evidence to obtain a pass.

```powershell
Get-Content -Raw bundle.json | node bin/caelo.js pocket bundle --revision $revision --html | Set-Content -Encoding utf8 review.html
Get-Content -Raw bundle.json | node bin/caelo.js pocket bundle --revision $revision --json
node bin/caelo.js pocket controls-template
Get-Content -Raw controls.json | node bin/caelo.js pocket controls --json
Get-Content -Raw semgrep.json | node bin/caelo.js pocket import semgrep --json
```

The local HTML report contains no JavaScript, remote fonts or external requests. The expected revision remains visible. Protect the summary as internal information. The 39 checks combine 26 packet checks and 13 human attestations. A native report group adds one extra check. Malformed controls can produce a schema failure. An invalid revision or expired packet stops evaluation before attribution.

- [Supported native report fields](pocket-import.md)
- [Human readiness attestations](pocket-controls.md)
- [Tools, skills and coverage limits](pocket-resources.md)

## Evidence handling

Use UTF-8 JSON with unique field names. Duplicate names, invalid UTF-8 and nesting deeper than 128 containers are rejected. Store original reports separately with their trusted origin, collection time and revision. This reviewer never authenticates those records.

In a revision review each SARIF run must supply a nonempty `versionControlProvenance` array. Every entry must provide the expected `revisionId`. Excluded runs are counted separately and cannot cancel results from matching runs. The standalone SARIF summary has no expected revision and covers one supplied document only. Missing or malformed evidence is incomplete. Valid failures in other sections still block approval. For oversized report lists, only the first 16 documents in each list are considered and the extra documents leave coverage incomplete.

Use `node bin/caelo.js pocket import caelo --json` with a single archived Caelo record on standard input. Archive rows have no authenticated revision or timestamp. Never re-date them or treat a count as proof of a current issue.

## Evidence policy

- Use schema version 1. Supply the exact 40 or 64 character hexadecimal revision. Set `recordedAt` to the actual collection time in UTC, including milliseconds, such as `2026-12-23T06:34:04.331Z`. The reviewer accepts packets up to 24 hours old. Never refresh the timestamp to reuse old evidence.
- For the GitHub converter, combine matching GitHub REST response objects under `organization`, `repository`, `branch`, `protection` and `actions`. These correspond to organization details, repository details, the selected branch, classic branch protection and default workflow permissions. Supply the converter output as `github`. Its limit is 1 MiB. Missing fields stay unknown. Check rulesets, bypasses and actual owner coverage separately. Two-factor enforcement alone cannot prove phishing resistance.
- For governance, record `pass`, `fail` or `unknown` for pinned actions, dependency alert handling and app or token access review. Confirm the scope, owner and date separately.
- For each application and agent control, copy nonnegative integer counts for `passed`, `failed` and `skipped` from the matching CI run. At least one pass is required. A failure blocks approval. Missing, empty or skipped coverage stays incomplete. Review who may read records, tenant boundaries, anonymous denial, administrator permissions, approval for consequential actions, retrieval isolation and secret redaction.
- Supply up to 16 complete SARIF 2.1.0 objects in `reports`. The packet limit is 8 MiB. The reviewer expects source (CodeQL or Semgrep), secrets (Gitleaks or TruffleHog) and supply chain or configuration evidence (Trivy or Checkov). Tool names are matched exactly without case sensitivity. Caelo reports are also recognized. Native formats vary. Unrecognized producers, missing successful invocations and suppressed results cannot establish a pass. A single report review never certifies the full packet.
- Independently confirm producer identity, revision, timestamps, coverage and artifact integrity. The reviewer checks declared packet metadata and rejects conflicting SARIF revision IDs. It cannot authenticate declarations or detect every omitted rule or result.

Exit codes are 0 for supplied evidence passed, 1 for review required, 2 for incomplete or invalid evidence and 64 for invalid usage. A failure takes precedence over gaps. Preserve both in your release decision.

## Follow-up

Review the original record privately with its owner. For a confirmed credential exposure, revoke or rotate the credential, check associated access logs, document the incident and verify recovery. Recheck the corrected revision before release. Keep all external changes subject to owner approval.

See [GitHub Actions security](https://docs.github.com/en/actions/reference/security/secure-use), [SARIF support](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning), [OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) and [NIST incident response guidance](https://csrc.nist.gov/pubs/sp/800/61/r3/final).
