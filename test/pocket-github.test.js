import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { convertGithub, runGithub, MAX_BYTES } from '../docs/pocket-github.mjs';

const fixture = () => ({
  branch: { protected: true },
  organization: { two_factor_requirement_enabled: true },
  protection: {
    required_pull_request_reviews: { required_approving_review_count: 1, require_code_owner_reviews: true },
    required_status_checks: { contexts: ['synthetic-check'] },
    required_signatures: { enabled: true }
  },
  repository: { security_and_analysis: {
    dependabot_security_updates: { status: 'enabled' },
    secret_scanning: { status: 'enabled' }, secret_scanning_push_protection: { status: 'enabled' }
  } },
  actions: { default_workflow_permissions: 'read' }
});
const all = value => Object.fromEntries(Object.keys(convertGithub({})).map(key => [key, value]));

test('maps documented affirmative export fields to only the fixed policy keys', () => {
  assert.deepEqual(convertGithub(fixture()), all('pass'));
});

test('maps explicit disabled settings to fail', () => {
  const source = fixture();
  source.branch.protected = false;
  source.repository.security_and_analysis.dependabot_security_updates.status = 'disabled';
  source.organization.two_factor_requirement_enabled = false;
  source.protection.required_pull_request_reviews = { required_approving_review_count: 0, require_code_owner_reviews: false };
  source.protection.required_status_checks = { contexts: [], checks: [] };
  source.protection.required_signatures.enabled = false;
  source.repository.security_and_analysis.secret_scanning.status = 'disabled';
  source.repository.security_and_analysis.secret_scanning_push_protection.status = 'disabled';
  source.actions.default_workflow_permissions = 'write';
  assert.deepEqual(convertGithub(source), all('fail'));
});

test('missing, null, API errors and wrong types are unknown', () => {
  for (const source of [null, [], {}, { protection: { message: 'Not Found' } }, {
    organization: { two_factor_requirement_enabled: 'true' },
    protection: { required_pull_request_reviews: null, required_status_checks: [], required_signatures: { enabled: 1 } },
    repository: { security_and_analysis: { secret_scanning: { status: true } } },
    actions: { default_workflow_permissions: 'admin' }
  }]) assert.deepEqual(convertGithub(source), all('unknown'));
});

test('an unprotected branch fails even when protection details are unavailable', () => {
  const result = convertGithub({ branch: { protected: false }, protection: { message: 'Not Found' } });
  assert.deepEqual(result, { ...all('unknown'), protectedBranch: 'fail' });
});

test('requires valid nonempty check names and bounded approval counts', () => {
  for (const value of [-1, 7, 1.5, '1']) {
    const source = fixture();
    source.protection.required_pull_request_reviews.required_approving_review_count = value;
    assert.equal(convertGithub(source).branchReviews, 'unknown');
  }
  for (const value of [{}, { contexts: [''] }, { checks: [{}] }, { contexts: 'check' }, { contexts: ['ok'], checks: null }]) {
    assert.equal(convertGithub({ protection: { required_status_checks: value } }).statusChecks, 'unknown');
  }
  assert.equal(convertGithub({ protection: { required_status_checks: { checks: [{ context: 'check', app_id: 1 }] } } }).statusChecks, 'pass');
});

async function run(chunks) {
  let stdout = '', stderr = '';
  const code = await runGithub(Readable.from(chunks), { write: value => { stdout += value; } }, { write: value => { stderr += value; } });
  return { code, stdout, stderr };
}

test('stdin conversion never returns identifiers or extra input fields', async () => {
  const source = { ...fixture(), identifier: 'synthetic-private-id', command: 'do-not-execute' };
  const result = await run([JSON.stringify(source)]);
  assert.equal(result.code, 0);
  assert.equal(result.stderr, '');
  assert.deepEqual(JSON.parse(result.stdout), all('pass'));
  assert.ok(!result.stdout.includes('synthetic'));
});

test('malformed, oversized, invalid UTF-8 and failed streams emit only unknown with a generic error', async () => {
  for (const chunks of [['{"private-identifier":'], ['[]'], [Buffer.from([0xff])], [' '.repeat(MAX_BYTES), 'x']]) {
    const result = await run(chunks);
    assert.equal(result.code, 2);
    assert.deepEqual(JSON.parse(result.stdout), all('unknown'));
    assert.equal(result.stderr, 'GitHub export unavailable or invalid. No settings were changed.\n');
  }
  const input = Readable.from((async function* () { throw new Error('private-identifier'); })());
  let stdout = '', stderr = '';
  assert.equal(await runGithub(input, { write: value => { stdout += value; } }, { write: value => { stderr += value; } }), 2);
  assert.deepEqual(JSON.parse(stdout), all('unknown'));
  assert.ok(!stderr.includes('private-identifier'));
});
