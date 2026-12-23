# Offline native report summaries

`summarizeNative(tool, input)` in `lib/pocket-import.js` accepts a JSON-parsed value. It returns status, normalized tools, results and runs. Caelo archive summaries also retain the original coverage status. It performs no I/O, starts no scanners, and does not verify secrets, targets, producer identity, coverage, signatures, completeness or report provenance.

Tool names are trimmed and lowercased against the six names below. Unknown names become `other`. Report-controlled paths, rule identifiers, messages, secrets and metadata are never returned. Input is not mutated.

Any recognized finding makes status `fail`, including when another report portion is malformed or unsupported. Otherwise status is `partial`. Empty reports never grant `pass`. `fail` describes supplied reported findings, not independently confirmed vulnerabilities. Findings are counted as supplied without deduplication, severity filtering or verification requests.

| Tool | Supported JSON subset | Count |
| --- | --- | --- |
| `caelo` | One archived Caelo summary with `status` of completed or partial, nonnegative integer `examined`, a `gaps` object and a `hits` array of objects. | The number of supplied records. Coverage is retained separately. No historical record grants a pass. |
| `semgrep` | Object with `results` array. Finding requires nonempty string `check_id` and `path`. | Valid result objects. |
| `gitleaks` | Array of findings with nonempty string `RuleID` and `File`. | Valid finding objects, including redacted reports. |
| `trivy` | Object with `SchemaVersion: 2` and `Results` array. Each target requires nonempty string `Target`. | `Vulnerabilities` with `VulnerabilityID`, `Secrets` with `RuleID`, and `Misconfigurations` with `ID` and `Status: "FAIL"`. IDs must be nonempty strings. `PASS` and `EXCEPTION` misconfigurations are not counted. |
| `checkov` | Single object or array of objects with nonempty `check_type` and `results.failed_checks` array. | Entries with nonempty `check_id`. Optional `check_result`, when present, must have `result: "FAILED"`. |
| `trufflehog` | Array of finding objects with nonempty `DetectorName` and boolean `Verified`. | Valid finding objects whether verified or unverified. |

`runs` counts accepted report envelopes, not independently verified producer executions: one for Semgrep, Gitleaks, Trivy or TruffleHog. One per accepted Checkov envelope. Empty arrays for Gitleaks and TruffleHog count as one supplied envelope. Invalid envelopes count as zero. Each collection is limited to 10,000 entries. Checkov is limited to 100 report envelopes. A collection that would exceed 10,000 aggregate findings is skipped, preserving prior counts.

Malformed entries are skipped. Unsupported categories are not counted. Semgrep errors, Checkov parsing errors or skipped checks, Trivy licenses, crypto, suppressed findings, and unsupported schema versions cannot establish completeness. A count can therefore be lower than the producer's total. The adapter cannot infer missing findings, detect every producer error or filter, or reconstruct scan scope. It is a bounded subset parser, not full schema validation. Treat `partial` as requiring review.

TruffleHog normally emits a stream of JSON objects. This adapter accepts an already collected JSON array only. JSON Lines, log prefixes, concatenated documents, alternate wrappers, SARIF, XML, text, CSV and HTML are outside this API. JSON string parsing and stdin limits belong to the caller.

```js
import { summarizeNative } from './lib/pocket-import.js';
summarizeNative('semgrep', { results: [{ check_id: 'synthetic', path: 'fixture.txt' }] });
// { status: 'fail', tools: ['semgrep'], results: 1, runs: 1 }
summarizeNative('gitleaks', []);
// { status: 'partial', tools: ['gitleaks'], results: 0, runs: 1 }
```

See [Semgrep JSON fields](https://docs.semgrep.dev/semgrep-appsec-platform/json-and-sarif), [Gitleaks JSON fixture](https://github.com/gitleaks/gitleaks/blob/master/testdata/expected/report/json_simple.got.json), [Trivy reporting](https://trivy.dev/docs/latest/guide/configuration/reporting/), [Checkov scan results](https://www.checkov.io/2.Basics/Reviewing%20Scan%20Results.html), [TruffleHog JSON output](https://github.com/trufflesecurity/trufflehog#json-output).

Validation uses synthetic in-memory fixtures only via `node --test test/pocket-import.test.js`.
