# Offline readiness attestations

`lib/pocket-controls.js` exports `controlsTemplate()` and `reviewControls(input, now = Date.now())`. It has no dependencies or I/O. It accepts structured attestations only. It does not run software, discover vulnerabilities, create detection rules, contact endpoints, install tools or upload data. Output contains only fixed IDs, statuses and next steps, never submitted text.

The generated JSON is deliberately incomplete. Its root keys are `version` (exactly `1`) and `controls`. Each fixed control has only these fields:

| Field | Meaning |
| --- | --- |
| `evidence` | Boolean. True attests supporting evidence is retained locally. |
| `reviewed` | Boolean. True attests a human reviewed the evidence and its limitations. |
| `outcome` | `pass`, `fail`, or `unknown`. Use fail for an adverse result. |
| `date` | UTC calendar date as `YYYY-MM-DD`, or null when missing. |

No report bodies, identities, commands, paths, rules, secrets or free text belong in the packet. A positive boolean alone does not prove evidence authenticity. Keep underlying evidence and reviewer accountability in the organization's approved local records. Callers parse JSON and enforce their own input size limit before invoking the reviewer.

A check passes only when both booleans are true, the outcome is pass, and a valid date is at most 90 elapsed days old. This freshness interval is a local checklist policy, not a requirement imposed by any referenced framework. A future date or malformed field fails. Missing controls, missing fields, unknown outcomes and stale positive evidence are partial. Any explicit fail outcome fails. An unknown field or unsupported schema fails. Overall status is fail if any check fails, otherwise partial if any check is partial, otherwise pass. Even a pass describes submitted attestations, not verified security, compliance or production readiness. There is no not-applicable exemption in this small schema.

Each attestation covers the following human review scope:

| Fixed control ID | Evidence reviewed locally |
| --- | --- |
| `wazuh_monitoring` | Telemetry coverage, retention and alert ownership. [Wazuh documents collection and monitoring capabilities](https://documentation.wazuh.com/current/user-manual/capabilities/index.html). |
| `sigma_governance` | Provenance, approvals and coverage of existing Sigma material. [Sigma is a generic log signature format](https://sigmahq.io/docs/guide/about.html). |
| `yara_governance` | Provenance, approvals and handling policy for existing YARA material. [YARA documents pattern based classification](https://yara.readthedocs.io/en/latest/). |
| `osquery_monitoring` | Authorized inventory coverage, access and retention. [osquery represents operating system information as tables](https://osquery.readthedocs.io/en/stable/). |
| `velociraptor_readiness` | Collection authorization, access and retention. [Velociraptor documents endpoint monitoring](https://docs.velociraptor.app/docs/clients/monitoring/). |
| `incident_response` | Roles, escalation and communications, recovery and lessons learned. [NIST SP 800-61 Rev. 3 integrates incident response with CSF 2.0 cybersecurity risk management](https://csrc.nist.gov/pubs/sp/800/61/r3/final). This row is a narrow prompt for readiness review, not an implementation of the publication. |
| `cis_hardening` | Applicable benchmark version and profile, approved exceptions and change impact review. [CIS Benchmarks provide secure configuration guidance](https://www.cisecurity.org/cis-benchmarks-overview). |
| `ai_approval` | Explicit human approval, bounded evaluation scope and accountable owner. |
| `ai_isolation` | Isolated evaluation environment and approved data handling, including any provider or network dependencies of previously collected evidence. |
| `promptfoo_evidence` | Previously retained evaluation scope, results, version and limitations reviewed by a human. [Promptfoo documents evaluation configuration](https://www.promptfoo.dev/docs/red-team/configuration/). This checklist supplies no evaluation commands or payloads. |
| `garak_evidence` | Previously retained evaluation scope, results, version and limitations reviewed by a human. [Garak documents its report artifacts](https://reference.garak.ai/en/stable/reporting.html). No report is executed or parsed here. |
| `source_review` | Human source review, ownership and the revision approved for release. |
| `ci_governance` | Required CI results for that revision, workflow permissions and human release approval. [GitHub documents branch protections with review and status requirements](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches). |

The approval, isolation and evidence requirements above are this checklist's governance policy. Mentioning a tool does not mean it is installed, correctly configured or universally required. Primary references explain the named frameworks and tools. They do not certify this checklist. Documentation links were reviewed on 2026-12-23.
