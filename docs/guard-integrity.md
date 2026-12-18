# Guard integrity adapters

`lib/guard/integrity.js` exports async `checkBackups(ctx = {})`,
`checkDependencies(ctx = {})`, and `checkMigrations(ctx = {})`. Each returns
`{status, messages, metrics}`. Status is `pass`, `review`, or `incomplete`.
Exceptions and source contents are never included in the result. Missing,
malformed, stale, partial or unsupported evidence is incomplete. Messages and
metrics contain fixed descriptions and counts, never package names, paths,
identifiers, SQL, file contents or credentials.

All external evidence uses the runner's `read(fixedFilename)` JSON interface.
The trusted input directory and approved policy must be outside the project.
Every snapshot has `generatedAt` (ISO date), `complete: true`; the default
maximum age is 24 hours, adjustable by positive `config.maxAgeMs`. Future dates
are rejected. `ctx.now` is epoch milliseconds and defaults to current time.
These adapters never contact a network or execute project scripts.

## Backup integrity and restore drill

`backups.json` uses this format:

```json
{
  "generatedAt": "2026-12-17T10:00:00Z",
  "complete": true,
  "format": "caelo-file-bundle-v1",
  "files": [
    {"path": "data/example.txt", "base64": "aGVsbG8=", "sha256": "SHA256_OF_DECODED_BYTES"}
  ]
}
```

Approved `config.artifactSha256` must equal SHA256 of the UTF-8 bytes of
`JSON.stringify(snapshot.files)`. This independently pins the supplied manifest;
the snapshot cannot approve its own artifact. Maintain that pin in the trusted
policy when accepting a new backup. A pin mismatch is review. A missing pin is
incomplete. SHA256 detects corruption and binds content to approved evidence;
it does not establish the backup's source or completeness.

The adapter validates canonical base64, relative portable paths, unique
case-insensitive names, per-file SHA256, at most 1,000 files and 10 MiB decoded
content. It rejects traversal, Windows drive paths, alternate data streams,
device names, backslashes and trailing dot/space components. It writes only
ordinary data files into a new OS temporary directory using exclusive file
creation, reads each back, checks its digest, and removes that exact temporary
directory in `finally`. No archive extraction, database connection, shell or
backup executable is involved. Results report file count, byte count and
`localRestore: true`. This proves a file bundle restore, not application or
database recovery. Sensitive backup contents remain local and are not reported.

`format: "external-database-attestation"` is recognized but returns incomplete
with `externalAttestation: true, localRestore: false`. An externally recorded
database recovery cannot impersonate the local file drill.

## Dependency advisory and maintenance inventory

Reads `root/package-lock.json` as bounded data, rejecting symlink components.
Supported lock versions are npm 2 and 3. Every non-root lock package must have
exactly one inventory entry, including nested dependencies and dev dependencies.
Links, unsupported lock formats, version ranges and unsupported advisory
syntax are incomplete. No package manager command, install, audit request or
package lifecycle script runs.

`dependencies.json`:

```json
{
  "generatedAt": "2026-12-17T10:00:00Z",
  "complete": true,
  "lockSha256": "SHA256_OF_EXACT_PACKAGE_LOCK_FILE_BYTES",
  "packages": [
    {
      "path": "node_modules/example",
      "installedVersion": "1.2.3",
      "latestVersion": "2.0.0",
      "maintained": true,
      "affectedVersions": ["1.2.3"]
    }
  ]
}
```

The trusted producer resolves advisory ranges to exact versions and supplies
maintenance decisions. An installed version can include prerelease identifiers
and build metadata. A stable release supersedes a prerelease of the same core
version. Build metadata alone does not imply an update. `installedVersion` must
match the lock entry and `lockSha256` binds the complete source snapshot.
For npm aliases the inventory must also specify `resolvedName` matching the
lock entry's actual package name. Advisory nodes must match that name and
the exact installed path. Conflicting or ambiguous mappings are incomplete.
The lock is the installed dependency inventory for this check; it does not
prove that deployed `node_modules` matches the lock. The trusted producer is
responsible for complete advisory coverage and truthful timestamps. A fresh
inventory is not an independent remote advisory verification.

Any affected installed version, available newer version or unmaintained package
requires review. Metrics count installed entries, affected entries, updates,
potential breaking updates and unmaintained entries. A major update, or a minor
update within major zero, is potentially breaking. Exact versions and package
names remain in the local source inventory for operator review.

### Produce the inventory from existing npm JSON reports

The local utility `docs/guard-inventory.mjs` converts a user-supplied npm audit
report, npm outdated report, matching lock file and trusted capture sidecar:

```powershell
node docs/guard-inventory.mjs C:/private/package-lock.json C:/private/audit.json C:/private/outdated.json C:/private/capture.json C:/private/dependencies.json
```

It reads JSON files only. It never invokes npm, installs dependencies, executes
project code, contacts an advisory service or transmits package names. Raw reports
and the generated inventory stay in the operator's private local directory. Do
not upload customer package names or reports to Caelo. The destination must not
already exist; existing files and symlink destinations are refused. Inputs must
be ordinary files no larger than 16 MiB each.

The supported npm audit format is `auditReportVersion: 2`, with a
`vulnerabilities` object and `metadata.dependencies.total` matching the number of
non-root lock entries. Each vulnerability must identify its affected installed
`nodes` and matching package `name`. The producer uses those exact npm node
results, not its own semver interpretation. Affected installed versions become
the exact `affectedVersions` array consumed by the adapter.

The outdated report is an object keyed by package name. Entries provide exact
`current` versions and stable `latest` targets. A value may be one entry or an array.
An optional relative `location` resolves a specific lock path. Without a location,
the name and current version must identify exactly one lock entry; duplicated
nested versions are incomplete. Unlisted entries retain their installed version
as latest only when the trusted capture explicitly confirms complete coverage
of all installed dependencies. A direct-dependencies-only capture cannot make
that assertion. Sources containing package links, prerelease update targets,
unmapped advisory nodes or ambiguous outdated entries remain incomplete.

The trusted capture sidecar must contain:

```json
{
  "generatedAt": "2026-12-17T10:00:00Z",
  "lockSha256": "SHA256_OF_EXACT_LOCK_BYTES",
  "auditSha256": "SHA256_OF_EXACT_AUDIT_BYTES",
  "outdatedSha256": "SHA256_OF_EXACT_OUTDATED_BYTES",
  "auditAllDependencies": true,
  "outdatedAllDependencies": true,
  "maintenance": [
    {"path": "node_modules/example", "maintained": true}
  ]
}
```

Compute these digests over the captured files' exact bytes, independently in the
trusted capture workflow. `generatedAt` is their actual capture time, not a new
time assigned to old reports. The utility preserves it and rejects captures
older than 24 hours or from the future. The sidecar must be prepared outside the
untrusted project; its assertions are operator attestations, not cryptographic
proof of npm coverage. A report count mismatch fails closed even when assertions
are present.

Neither npm audit nor outdated establishes whether a package is maintained.
The operator must supply one explicit maintenance decision for every installed
lock path. Missing decisions never silently become `maintained: true`. A known
unmaintained package may have `maintained: false`; this is complete evidence that
produces a review result in the adapter.

Successful conversion exits 0 and emits the exact `dependencies.json` contract.
Unresolved coverage, mapping, freshness or maintenance produces `complete: false`,
sanitized local `issues` codes and exit 2. The Guard dependency adapter then
returns incomplete. Invalid command usage exits 64. Conversion does not prove
that the reports came from npm, that deployed modules match the lock, or that
the supplied reports include every advisory; those remain trusted capture duties.

## Migration changes and recovery evidence

`ctx.base` is a Git commit/ref, not a checkout directory. The watch runner passes
the trusted `CAELO_GUARD_BASE_SHA` environment selection as this value. This adapter
does not select a baseline from project files. It resolves that ref to a commit
and compares the working tree against it, including tracked additions, edits,
deletions and untracked migration files. Default `config.paths` is
`["supabase/migrations", "prisma/migrations", "drizzle"]`; approved policy may
provide other relative directories. Coverage is limited to those directories.
The comparison can pass without a recovery snapshot only when no migration
changes exist.

Git uses the existing Quick Fix helper to resolve an absolute installed binary
outside the customer root, strips inherited `GIT_*` variables, and executes from
the Node installation directory. It runs via argument arrays with no shell,
hooks and filesystem monitoring disabled. This adapter explicitly requests a
bounded 4 MiB output limit; existing Quick Fix callers retain their 8 KiB default.
It only enumerates tree entries and tracked/untracked filenames and
reads baseline blob objects. Worktree bytes are compared locally, avoiding
Git diff, clean filters, external diff commands and text conversion. No SQL,
migration tool, project hook or package script executes. Files are bounded and
symlink components rejected. SQL is read as data only. Removed or edited existing
migrations require review. New SQL flags destructive/incompatible patterns such
as DROP, DELETE, UPDATE, TRUNCATE, ALTER COLUMN, NOT NULL and rename operations.
Constraints, CHECK, uniqueness, defaults, inheritance, partitioning and unknown
ALTER TABLE forms also require review. A lexer replaces line/block comments
(including nested block comments) with whitespace before checking tokens, so
comment separators cannot hide destructive operations. Quoted text is excluded
from keyword checks. This remains conservative pattern review, not a SQL parser
or compatibility proof. Unrecognized statement types, ambiguous backslash
quoting, executable comments, dollar-quoted/procedural SQL and non-SQL migrations
remain incomplete before recovery assertions are evaluated.

For changed migrations, `migrations.json` must be fresh and complete, with:

```json
{
  "generatedAt": "2026-12-17T10:00:00Z",
  "complete": true,
  "baseCommit": "FULL_RESOLVED_BASE_COMMIT",
  "changeDigest": "SHA256_OF_CHANGE_MANIFEST",
  "backupVerified": true,
  "rollbackReviewed": true,
  "restoreTested": true
}
```

The manifest is a path-sorted array of objects inserted in this key order:
`{status, path, sha256}`. Status is Git A/M/D; paths use `/`; sha256 is the current
SQL UTF-8 content digest, or null for deleted or unsupported files. Sort using
JavaScript `path.localeCompare`, then hash UTF-8 `JSON.stringify(manifest)`.
The snapshot must bind both this digest and resolved baseline commit. Boolean
attestations alone never establish coverage after a change. Absent/stale evidence
is incomplete; mismatched or missing recovery assertions require review.
Risky changes remain review even when recovery evidence matches. This adapter
checks supplied recovery attestations; it does not execute a database rollback.
