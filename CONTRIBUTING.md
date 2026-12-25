# Contributing to Caelo

Thanks for helping improve a local, deterministic scanner. Open an issue before a large change so we can discuss its scope.

## Develop locally

Use Node.js 18 or later. Run `npm ci --ignore-scripts`, then `npm test`. Keep changes focused. Source rules live in `lib/rules.js` and related rule modules. Read `lib/candidate-rules.js` before changing a default rule.

## Improve docs or translations

For a small documentation change, start from an existing issue or describe the proposed change in your pull request. Name the user benefit and exact files changed. For larger changes, discuss the scope in an issue first. Start with the [English README](./README.md) or the existing [Chinese](./README_ZH.md), [Japanese](./README_JA.md), [Korean](./README_KO.md), and [Spanish](./README_ES.md) editions.

Before opening a documentation pull request:

- Check relative links against the files in the branch, including links in translated pages.
- Preserve command syntax, CLI flags, and report field names; verify examples against the current project.
- Use synthetic examples and paths. Never include real credentials, customer data, or private source code.
- Keep capability limits accurate. Do not imply that a clean scan proves a project is secure.
- For a translation, have a fluent speaker review the wording and record the English source file and commit SHA in the pull request so future reviewers can identify drift.
- For docs-only changes, describe the content and link checks you actually performed. If the change affects behavior, follow the local development and test guidance above, including `npm test`.

## Propose a rule

Describe the file pattern, the risk, and cases where the same pattern is safe. Add synthetic positive and negative fixtures in `test/`, including a realistic safe example. Test redaction and hostile filenames when applicable. Run the relevant tests and the full suite. A new rule may remain a candidate until independent precision review supports enabling it. Avoid promises about detection coverage or repair times.

## Report an issue

Use the bug, false positive, or rule request template. Include the Caelo version, Node version, operating system, rule ID, and a minimal synthetic reproduction. Remove tokens, customer data, private repository names, and source code you cannot share. Never paste a real credential.

## Security reports

For a suspected vulnerability in Caelo, contact arthi@irthlabs.com privately with a minimal synthetic reproduction. Avoid publishing exploit details in a public issue before the report is reviewed.

## Review

Explain behavior changes and tests in the pull request. Contributions use the repository's MIT license. Maintainer review and response times vary.
