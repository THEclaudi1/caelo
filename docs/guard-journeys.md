# Guard journeys and performance

`lib/guard/journeys.js` exports `checkJourneys(ctx)` and `checkPerformance(ctx)`.
Both use `{config, read, now, previous, env}` from the trusted runner contract.
`now` is epoch milliseconds. `previous` is this check's last complete `metrics`
object, not its enclosing result. Results are `{status, messages, metrics}`.
Invalid, stale, missing or unavailable evidence returns `incomplete`; a completed
check finding a failed expectation or threshold returns `review`.

The caller must validate paid repository access before calling a check and load
the policy and exports from its approved external input directory. These functions
do not grant access or establish where a policy came from. Project changes must
never supply policy, targets, environment names or input exports. No project code
or browser script is run by either check. No runtime dependencies were added.

## Offline multi-step journeys

The default `config: {}` reads exactly `journeys.json`, with this schema:

```json
{
  "generatedAt": "2026-12-17T12:00:00Z",
  "complete": true,
  "journeys": [
    {
      "id": "test-checkout",
      "expectedSteps": ["test-login", "checkout-ready"],
      "steps": [
        {"id": "test-login", "status": "pass", "durationMs": 100},
        {"id": "checkout-ready", "status": "pass", "durationMs": 250}
      ],
      "certificateExpiresAt": "2027-03-17T00:00:00Z"
    }
  ]
}
```

Use an independently trusted synthetic browser runner and test accounts to
produce this export. Every declared step must appear exactly once, in order,
with a finite nonnegative duration and status `pass` or `fail`. Missing, skipped,
duplicated and reordered steps are incomplete. A recorded `fail` is review.
Journey IDs must be unique. `complete: true` attests that the external job finished;
this adapter does not independently verify browser execution or payment readiness.
Do not include customer identities, response bodies, credentials or real purchases.

Optional policy fields:

- `mode: "offline"` explicitly selects the default mode.
- `maxAgeMs` defaults to 86400000. Exports must have an ISO timestamp no later than
  `now` and no older than this limit.
- `expectedJourneys` lists trusted required journey IDs. Use this to detect an
  entire missing journey; the export alone cannot prove the intended inventory.
- `expectedSteps` binds the complete journey inventory and exact ordered step IDs
  in trusted policy, for example
  `{"test-checkout": ["test-login", "checkout-ready"]}`. No other journey or
  altered step list is accepted. Set this before activation: an export's own
  `expectedSteps` declaration alone cannot prove that the intended checks ran.
- `maxLatencyMs` defaults to 5000 and applies to each journey's summed step time.
- `certificateWarningDays` defaults to 14. Optional exported certificate expiry
  triggers review when expired or within the warning window. Omitted certificate
  evidence is counted as unchecked; an offline pass does not prove TLS coverage.
- `maxRegressionPercent` defaults to 25. Maximum journey duration is compared
  against the last comparable complete run, with review above this percentage.
- `baselineRevision` is an optional nonempty trusted label, at most 200 characters,
  for explicitly approving a new inventory baseline. It is never read from exports.

At most 100 journeys and 100 steps per journey are accepted. Outputs contain
aggregate counts, maximum duration and an opaque comparison hash. Raw IDs, URLs,
body checks and credentials never appear in results or exception messages.

## Opt-in public HTTPS probes

Only trusted policy with `mode: "https"` opens the network. This mode reads no
journey export. Example policy:

```json
{
  "mode": "https",
  "timeoutMs": 10000,
  "certificateWarningDays": 14,
  "targets": [
    {
      "url": "https://monitor.example/test-checkout-ready",
      "expectedStatus": 200,
      "bodyIncludes": "ready",
      "maxLatencyMs": 2000,
      "headersFromEnv": {"Authorization": "CAELO_JOURNEY_TEST_AUTH"}
    }
  ]
}
```

The runner performs a GET for each explicitly approved target. No credentials are
sent by default. Optional `headersFromEnv` accepts only `Authorization` and
`X-Test-Token`, sourced only from `CAELO_JOURNEY_*` environment variables. Use
dedicated synthetic account credentials, never copied Guard, CI or production user
tokens. Environment value provenance remains the trusted operator's responsibility.
The adapter does not log headers or bodies. Body matches are fixed strings, not
scripts or regular expressions, limited to 4096 characters.

Targets require HTTPS on port 443 with no userinfo, query or fragment. Redirects
are never followed and count as failed response expectations. DNS resolves once;
every returned address must be public, and a validated address is pinned into the
actual TLS connection lookup. New requests use isolated agents with normal TLS
verification. The adapter does not use environment proxies. Private, loopback,
link-local, multicast, reserved IPv4 and mapped IPv6 addresses are denied. IPv6
uses a conservative public-unicast allowlist excluding all `2001::/16`, `2002::/16`
and `3fff::/16`; some otherwise public services consequently require offline
monitoring. The trusted runner and its DNS resolver must also be uncompromised.

The 1 to 60000 ms deadline covers DNS and the response. DNS cannot be cancelled
through Node's lookup API, but a timed-out DNS answer never starts a request.
Response size is capped at 256 KiB. Oversize, connection/TLS errors, absent
certificate evidence and timeout are incomplete, rather than successful coverage.
Every live response includes certificate expiry analysis. Valid non-success
responses or a failed body match are review. Expected status must be 2xx.
At most 50 targets are accepted. Unknown policy or target fields are rejected.

These probes establish HTTP readiness only. Use offline browser exports for
multi-step authenticated navigation and checkout assertions; GET probes do not
perform or prove an actual checkout, login interaction or renewal.

## Performance exports

Default `config: {}` reads exactly `performance.json`:

```json
{
  "generatedAt": "2026-12-17T12:00:00Z",
  "complete": true,
  "profile": "desktop-test",
  "metrics": {"lcpMs": 1200, "responseMs": 150}
}
```

Metric values must be finite and nonnegative. At most 100 metric names are accepted,
using ASCII letters, digits and underscore, beginning with a letter. Each metric
must have a consistent unit and mean that higher is worse, such as latency,
error count, transfer size or layout shift. Scores where higher is better are not
supported. `profile` is an optional opaque test-profile label, at most 200 characters.

Optional performance policy accepts `maxAgeMs` (same default freshness limit),
`limits: {"lcpMs": 2500, "responseMs": 500}` and `maxRegressionPercent` (default 25).
Every named absolute limit must have an exported value; missing coverage is
incomplete. A fresh default export without a baseline establishes an initial
measurement; it does not assert any absolute service level until limits are set.
Use `expectedMetrics: ["lcpMs", "responseMs"]` to bind the exact metric inventory
on the first run, and `profile: "desktop-test"` to require the approved profile.
The optional `baselineRevision` label has the same meaning as for journeys.

Absolute breaches and relative increases are evaluated independently. Complete
metrics retain separate policy, inventory and combined comparison hashes. With an
unchanged trusted policy, any different metric inventory or performance profile,
or any different journey/ordered-step inventory, is **incomplete**. This includes
removing a failing step from both the declared and recorded step lists, removing
an entire journey, removing exported certificate coverage, or dropping a metric.
Changing an export cannot silently start a new passing baseline. Adding inventory
also requires approval because measurements would no longer be comparable.

An approved trusted policy change authorizes a new baseline, while all its explicit
`expectedSteps`, `expectedJourneys`, `expectedMetrics` and `profile` requirements
still apply. Update these requirements for the intended scope, or change
`baselineRevision` when approving a previously implicit inventory change. Policy
object key order and export journey ordering do not authorize resets. Exact step
order remains significant. Baseline zero to positive is an increase.

Missing or malformed values in a supplied same-policy previous baseline are
incomplete. Older receipts without a separate policy hash must match the complete
comparison hash; a mismatch fails closed because policy authorization cannot be
established. Start a deliberately new trusted history when migrating incompatible
legacy receipts. The caller must preserve and supply the last complete metrics;
`previous: null` means an explicitly initial observation, not proof of continuity.
This compares measurements, not an inferred deployment cause. The runner is
responsible for associating evidence with a release and preserving trusted history.

Performance results retain numeric values in sorted-name order and a comparison
hash; names and profile labels are never retained. Messages are fixed counts-only
categories. No raw user input or network exception detail enters output.

## Verification

Run `node --test test/guard-journeys.test.js`. The tests use injected in-memory
DNS and HTTPS doubles through `createJourneyChecker`, without real network,
accounts, user data, payments or customer execution. The normal runner uses the
default `checkJourneys` export, which always uses Node DNS and verified HTTPS.
