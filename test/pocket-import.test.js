import test from 'node:test';
import assert from 'node:assert/strict';
import { summarizeNative } from '../lib/pocket-import.js';

const fixtures = {
  semgrep: { results: [{ check_id: 'synthetic-rule', path: 'fixture.txt' }], errors: [] },
  gitleaks: [{ RuleID: 'synthetic-rule', File: 'fixture.txt', Secret: 'SYNTHETIC_ONLY' }],
  trivy: { SchemaVersion: 2, Results: [{ Target: 'fixture', Vulnerabilities: [{ VulnerabilityID: 'SYNTHETIC-1' }], Secrets: [{ RuleID: 'synthetic' }], Misconfigurations: [{ ID: 'synthetic', Status: 'FAIL' }, { ID: 'synthetic-pass', Status: 'PASS' }] }] },
  checkov: { check_type: 'terraform', results: { failed_checks: [{ check_id: 'synthetic', check_result: { result: 'FAILED' } }] } },
  trufflehog: [{ DetectorName: 'synthetic', Verified: false, Raw: 'SYNTHETIC_ONLY' }],
};

for (const [tool, fixture] of Object.entries(fixtures)) {
  test(`${tool} counts synthetic findings without retaining raw content or mutating input`, () => {
    const before = JSON.stringify(fixture);
    const result = summarizeNative(` ${tool.toUpperCase()} `, fixture);
    assert.deepEqual(result, { status: 'fail', tools: [tool], results: tool === 'trivy' ? 3 : 1, runs: 1 });
    assert.equal(JSON.stringify(fixture), before);
    assert.equal(JSON.stringify(result).includes('SYNTHETIC'), false);
    assert.equal(JSON.stringify(result).includes('fixture'), false);
  });
  test(`${tool} rejects wrong envelopes and cannot pass empty data`, () => {
    for (const input of [null, {}, [], '', '[]', { results: [] }]) {
      assert.equal(summarizeNative(tool, input).status, 'partial');
    }
  });
}

test('empty supported envelopes remain partial', () => {
  for (const [tool, input] of [
    ['semgrep', { results: [], errors: [] }], ['gitleaks', []], ['trufflehog', []],
    ['trivy', { SchemaVersion: 2, Results: [] }],
    ['checkov', { check_type: 'terraform', results: { failed_checks: [] } }],
  ]) assert.equal(summarizeNative(tool, input).status, 'partial');
});

test('Checkov supports multiple report envelopes and retains counts from valid members', () => {
  assert.deepEqual(summarizeNative('checkov', [fixtures.checkov, fixtures.checkov]), { status: 'fail', tools: ['checkov'], results: 2, runs: 2 });
  assert.deepEqual(summarizeNative('checkov', [fixtures.checkov, null]), { status: 'fail', tools: ['checkov'], results: 1, runs: 1 });
});

test('malformed rows cannot erase recognized findings and cannot grant pass', () => {
  for (const [tool, input] of [
    ['semgrep', { ...fixtures.semgrep, errors: [{}] }],
    ['gitleaks', [...fixtures.gitleaks, null, {}]],
    ['trufflehog', [{ DetectorName: 'synthetic', Verified: 'false' }]],
    ['checkov', { ...fixtures.checkov, results: { failed_checks: [null] } }],
    ['trivy', { SchemaVersion: 2, Results: [{ ...fixtures.trivy.Results[0], Licenses: [{}] }] }],
    ['trivy', { SchemaVersion: 2, Results: [{ ...fixtures.trivy.Results[0], Secrets: {} }] }],
    ['trivy', { SchemaVersion: 2, Results: [{ Target: 'fixture', Misconfigurations: [{ ID: 'synthetic' }] }] }],
  ]) {
    const summary = summarizeNative(tool, input);
    assert.equal(summary.status, summary.results > 0 ? 'fail' : 'partial');
  }
});

test('unknown tools never echo supplied identifiers', () => {
  for (const tool of ['arbitrary-private-name', null, {}, 'x'.repeat(101)]) {
    assert.deepEqual(summarizeNative(tool, fixtures.semgrep), { status: 'partial', tools: ['other'], results: 0, runs: 0 });
  }
});

test('bounds document collections and aggregate finding counts', () => {
  assert.equal(summarizeNative('gitleaks', Array(10001).fill(fixtures.gitleaks[0])).results, 0);
  assert.equal(summarizeNative('checkov', Array(101).fill(fixtures.checkov)).runs, 0);
  const input = [fixtures.checkov, { check_type: 'terraform', results: { failed_checks: Array(10000).fill({ check_id: 'synthetic' }) } }];
  assert.equal(summarizeNative('checkov', input).status, 'fail');
  assert.equal(summarizeNative('checkov', input).results, 1);
});
