# Contributing to Caelo

Thanks for helping improve a local, deterministic scanner. Open an issue before a large change so we can discuss its scope.

## Develop locally

Use Node.js 18 or later. Run `npm ci --ignore-scripts`, then `npm test`. Keep changes focused. Source rules live in `lib/rules.js` and related rule modules. Read `lib/candidate-rules.js` before changing a default rule.

## Propose a rule

Describe the file pattern, the risk, and cases where the same pattern is safe. Add synthetic positive and negative fixtures in `test/`, including a realistic safe example. Test redaction and hostile filenames when applicable. Run the relevant tests and the full suite. A new rule may remain a candidate until independent precision review supports enabling it. Avoid promises about detection coverage or repair times.

## Report an issue

Use the bug, false positive, or rule request template. Include the Caelo version, Node version, operating system, rule ID, and a minimal synthetic reproduction. Remove tokens, customer data, private repository names, and source code you cannot share. Never paste a real credential.

## Security reports

For a suspected vulnerability in Caelo, contact arthi@irthlabs.com privately with a minimal synthetic reproduction. Avoid publishing exploit details in a public issue before the report is reviewed.

## Review

Explain behavior changes and tests in the pull request. Contributions use the repository's MIT license. Maintainer review and response times vary.
