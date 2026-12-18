# Guard revenue and spend adapters

`checkRevenue(ctx)` and `checkSpend(ctx)` are async exports from
`lib/guard/business.js`. They return `{status, messages, metrics}`. Status is
`pass`, `review`, or `incomplete`. Missing files, malformed data, partial exports,
stale windows and invalid limits return incomplete with empty metrics. Messages
contain fixed explanations and aggregate counts. They never contain source IDs,
account references, model names, source errors or source values.

The trusted runner supplies `read(filename)` and `now` in epoch milliseconds.
The adapters read only `revenue.json` or `spend.json`; they execute no customer
code, perform no network requests, and change no payments or access. The runner
must enforce paid access and trusted file provenance before calling them.

Config defaults to `{}`. Supported limits:

| Config | Default | Meaning |
| --- | --- | --- |
| `maxAgeSeconds` | 86400 | Positive integer maximum age of both generation time and reporting end |
| `graceSeconds` | 86400 | Nonnegative integer renewal and access grace for revenue |
| `budgetUSD` | absent | Spend budget string, up to 12 whole digits and 6 decimal places |
| `trendPercent` | 20 | Nonnegative integer threshold for increases in total and mean request cost |

Every timestamp is a nonnegative safe integer in epoch milliseconds. All snapshots
have `complete: true`, `periodStart < periodEnd <= generatedAt <= now`. A recently
generated old reporting window is still stale. `periodEnd` is the explicit
reporting time. The exporter must provide all relevant records at that time,
including coverage that began before the reporting window. An explicit complete
flag is an attestation by the exporter, not independent proof of source coverage.
Arrays are limited to 100000 records per source. Unknown fields are rejected to
discourage exports of unnecessary customer data. Opaque references and model
labels match `[A-Za-z0-9._:-]{1,160}`. Use aliases without customer identities.

## Revenue schema

```json
{
  "complete": true,
  "generatedAt": 1800000000000,
  "periodStart": 1799913600000,
  "periodEnd": 1800000000000,
  "payments": [{
    "id": "order-1", "accountRef": "account-1", "status": "settled",
    "periodStart": 1799913600000, "periodEnd": 1800086400000
  }],
  "entitlements": [{
    "accountRef": "account-1", "active": true, "paidUntil": 1800086400000
  }],
  "subscriptions": [{
    "id": "subscription-1", "accountRef": "account-1", "status": "active",
    "nextRenewalAt": 1800086400000
  }]
}
```

Payments represent final normalized order state, one row per order; status is
`settled`, `refunded`, or `revoked`. A refund replaces that order's settled row.
Never export a raw event stream. A settled payment covers an account from its
start until its end plus configured grace. Refunds and revocations establish no
coverage; another settled order can still cover the same account. Future periods
do not establish current coverage. This adapter assumes one monitored access
product per account; normalize multiple products into separate opaque references.

Repeated payment IDs require review and are excluded from coverage. Separate
settled order IDs for an identical account and period are flagged as potential
duplicate settlements. Repeated entitlement references and subscription IDs also
require review. An active entitlement needs valid settled coverage, and its
`paidUntil` must match the settled end within grace. Covered accounts missing
active access require review. An active subscription becomes overdue after
`nextRenewalAt + grace` unless a settled order covers the renewal instant.
Canceled subscriptions do not require renewals; legitimate paid access may
continue until its coverage expires. Empty complete revenue arrays can pass.

Metrics contain reporting bounds and counts for payments, revoked orders,
active access, duplicates, missing or unauthorized access, expiry mismatches and
missed renewals. The adapter does not calculate gross revenue, taxes, credits,
proration or subscription-provider state transitions.

## Spend schema

```json
{
  "complete": true,
  "generatedAt": 1800000000000,
  "periodStart": 1799913600000,
  "periodEnd": 1800000000000,
  "provider": [{"id": "request-1", "costMicros": 1000000, "model": "model-a"}],
  "app": [{"id": "request-1", "costMicros": 1000000, "model": "model-a"}]
}
```

Both arrays must be nonempty and attest the same reporting window and USD cost
basis. `costMicros` is a nonnegative safe integer; 1000000 micros equals one USD.
The exporter converts source currencies before producing this schema. Totals use
BigInt internally and decimal strings in metrics, avoiding floating-point budget
rounding and total overflow. No provider API or currency conversion is performed.

The row reconciliation helper in `lib/guard-spend.js` preserves the existing
Guard spend rules: include repeated rows in raw totals, exclude repeated IDs from
comparison evidence, and check missing, extra, lower and higher per-request costs.
Equal totals cannot hide missing requests. Different model aliases for a shared
request also require review. Spending exactly the configured budget is allowed.
The existing `caelo guard spend` JSONL interface is preserved.

`previous` is this check's last complete metrics. Trends require equal window
durations and nonoverlapping chronological bounds. Absent or incompatible history
is explicitly reported as unavailable, while current reconciliation still runs.
Metrics track total cost increase, mean request cost increase, and model inventory
additions/removals. Model distribution stores counts, exact costs and SHA-256
fingerprints of opaque model aliases, never model names. Changing aliases creates
a model inventory change. These hashes are identifiers for comparisons, not a
mechanism for protecting sensitive names: use non-sensitive aliases at export.
Trend thresholds compare exact integer ratios. No percentage change is invented
for a zero prior cost: any positive increase crosses the relative threshold.

These are local normalized snapshot checks. Passing fixtures or exporter
attestations does not prove that a live provider integration is complete.

## Offline CSV export importer

The repository includes a runnable operator adapter:

```text
node docs/guard-revenue-import.mjs <snapshot.json> <trusted-input-dir/revenue.json>
```

This dependency-free adapter reads a local JSON envelope containing three CSV
tables, validates it through the revenue checker and creates a new normalized
`revenue.json` outside the CLI project. It never replaces an existing export or
changes subscription, payment or entitlement state. The source is read-only.
The output directory must already exist, have no symlinked ancestry and be an
operator-controlled trusted input directory. Keep source and output private.
On Windows, provision its ACL yourself; the file creation mode does not establish
a private Windows directory. The CLI importer exits 0 on successful conversion,
2 on incomplete or invalid exports, and 64 on invalid arguments. A successful
conversion can retain reconciliation concerns; Guard reports these as review.

The JSON envelope has exactly these fields. Values below are synthetic:

```json
{
  "complete": true,
  "generatedAt": 1800000000000,
  "periodStart": 1799913600000,
  "periodEnd": 1800000000000,
  "paymentsCsv": "id,accountRef,status,periodStart,periodEnd\norder-1,account-1,settled,1799913600000,1800086400000\n",
  "entitlementsCsv": "accountRef,active,paidUntil\naccount-1,true,1800086400000\n",
  "subscriptionsCsv": "id,accountRef,status,nextRenewalAt\nsubscription-1,account-1,active,1800086400000\n"
}
```

Generate fresh real reporting timestamps at export time. Do not copy the example
timestamps for an operational run. The ordinary default maximum age is 24 hours;
the importer rejects stale, future and partial data. CSV supports comma
delimiters, quoted fields, doubled quotes and LF/CRLF records. Headers and their
order must match exactly. Timestamps are decimal epoch milliseconds, booleans
are exactly `true` or `false`, and opaque references and statuses follow the
schemas above. Blank data rows, unknown fields and spreadsheet expressions in
reference fields are rejected. A header-only table represents an explicitly empty
complete source. The overall input is limited to 8 MiB. Arrays are limited to
100000 rows by the checker.

Export provider payment and subscription truth independently from application
access records. Export final order states, including refunds/revocations; do not
infer a payment solely from active app access. The operator must attest complete
source coverage, account-reference joins and matching reporting time. No secrets,
email addresses, customer names or raw provider exports belong in the envelope.
Errors and successful console output contain fixed messages, never CSV values.

This is a normalized CSV export adapter, not an automatic Caelo/Polar database
adapter. Inspection of Caelo's `guard_polar` schema and `guard.mjs` shows why: the
cache stores only the latest order, current state and paid-until time. It lacks
the current period start and historical order coverage. Caelo computes active
access after fresh provider confirmation rather than treating that cache as an
independent entitlement ledger. Converting the cache alone would invent payment
periods and duplicate the same evidence across provider and app sides. Obtain
complete authorized operator exports upstream before using this importer. No
provider queries, production secrets or customer records were used to build or
validate it. The executable is in this repository's docs directory; published
package inclusion is a separate packaging decision.
