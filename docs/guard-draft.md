# Local Guard draft PR proposal

After reviewing and applying a paid Quick Fix plan, run:

```text
caelo guard draft <project> --preview <reviewed-preview-id> --digest <paid-plan-digest>
```

Pipe the signed Quick Fix grant on stdin through your trusted credential handling
workflow. Never put it in an argument, repository file, shell history or PR body.
Interactive terminal stdin is refused to avoid visible grant input. The caller
must first validate Guard access. `GITHUB_REPOSITORY` must identify the same
repository as the local origin, using `owner/repository`.

The command prints a sanitized, actionable local PR proposal. It checks the
existing Quick Fix grant signature and project-bound paid offer, reconstructs the
exact reviewed preview identifier, requires a completed local apply, and compares
current bytes with that apply's recorded output. Interrupted work, changed files,
altered paid offers, incorrect preview IDs and wrong grants are refused.

The proposal includes review, trusted validation, credential rotation and rollback
guidance. It contains no patch, source bytes, original file content, grant, raw
file paths or customer values. Redirect stdout to a private file if you want to
retain it. The command changes no project files, index, branches or commits. It
does not execute project scripts, Git hooks, `gh`, network requests or Git writes.
Existing Quick Fix state maintenance and a short-lived state lock use the private
per-user state directory.

## Handoff for an already pushed branch

A human must explicitly push a dedicated reviewed branch through their trusted
workflow. Then name it:

```text
caelo guard draft <project> --preview <reviewed-preview-id> --digest <paid-plan-digest> --pushed-branch repairs --base main
```

The command requires matching local and origin remote-tracking commit references
for that branch and emits a GitHub comparison link. On GitHub, inspect the actual
comparison, choose Create pull request, then choose Create draft pull request.
No draft PR is automatically created and no merge operation is offered.

The comparison URL uses only an origin verified against the explicit repository
identity. Supported origin formats are `https://github.com/owner/repository.git`
and `git@github.com:owner/repository.git`, with optional `.git`. Credential-bearing
URLs and other hosts are refused. Branch names are conservatively validated.

## Evidence limits

Matching local tracking refs cannot establish remote freshness without network
access. Naming `--pushed-branch` is the user's assertion that the branch was
already pushed. Local apply journals are not signed repair attestations. The
proposal verifies journal-covered files belong to the signed plan and match the
current bytes, but does not claim the branch contains only those changes or that
every signed plan edit has been applied. Inspect the diff before publishing.

Exit codes: `0` means a local proposal was produced (or help printed), `2` means
verification was incomplete, and `64` means invalid arguments. `--push`, PR
creation and automatic merge flags are deliberately unsupported. Publication is
handled by the separate trusted manual workflow after explicit human action.
