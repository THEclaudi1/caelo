import test from 'node:test';
import assert from 'node:assert/strict';
import { summarizeSarif } from '../lib/pocket-sarif.js';

const run = (results = [], extra = {}) => ({ tool: { driver: { name: 'CodeQL' } }, invocations: [{ executionSuccessful: true }], results, ...extra });
const report = (...runs) => ({ version: '2.1.0', runs });

test('requires valid version, nonempty runs and explicit execution evidence', () => {
  for (const input of [null, [], {}, report(), { version: '2.0.0', runs: [run()] }, report(null), report(run([], { invocations: [] })), report(run([], { invocations: undefined })), report(run([], { results: undefined }))]) {
    assert.equal(summarizeSarif(input).status, 'partial');
  }
  assert.deepEqual(summarizeSarif(report(run())), { status: 'pass', runs: 1, results: 0, tools: ['codeql'] });
});

test('any unsuppressed result blocks regardless of severity or unrelated incomplete runs', () => {
  for (const result of [{}, { level: 'none' }, { kind: 'review' }, { suppressions: [{ status: 'rejected' }] }, { suppressions: [{ status: 'underReview' }] }]) {
    assert.equal(summarizeSarif(report(run([result]), run([], { invocations: [] }))).status, 'fail');
  }
});

test('filtered and suppressed evidence cannot pass', () => {
  for (const result of [{ kind: 'pass' }, { kind: 'notApplicable' }, { baselineState: 'absent' }, { suppressions: [{}] }, { suppressions: [{ status: 'accepted' }] }, null]) {
    assert.equal(summarizeSarif(report(run([result]))).status, 'partial');
  }
  for (const invocation of [{ executionSuccessful: false }, {}, { executionSuccessful: true, exitCode: 2 }, { executionSuccessful: true, ruleConfigurationOverrides: [] }, { executionSuccessful: true, toolExecutionNotifications: [{}] }]) {
    assert.equal(summarizeSarif(report(run([], { invocations: [invocation] }))).status, 'partial');
  }
  assert.equal(summarizeSarif(report(run([], { tool: { driver: { name: 'codeql', rules: [{ defaultConfiguration: { enabled: false } }] } } }))).status, 'partial');
  assert.equal(summarizeSarif(report(run([], { baselineGuid: 'synthetic' }))).status, 'partial');
});

test('normalizes tool names and never exposes supplied text', () => {
  const names = ['CodeQL', ' Semgrep ', 'Gitleaks', 'Trivy', 'Checkov', 'TruffleHog', 'Caelo', 'private-secret-value'];
  const value = summarizeSarif(report(...names.map(name => run([{ message: { text: 'private-secret-value' }, locations: ['private-secret-value'] }], { tool: { driver: { name } } }))));
  assert.deepEqual(value.tools, ['caelo', 'checkov', 'codeql', 'gitleaks', 'other', 'semgrep', 'trivy', 'trufflehog']);
  assert.deepEqual(Object.keys(value), ['status', 'runs', 'results', 'tools']);
  assert.equal(JSON.stringify(value).includes('private-secret-value'), false);
  assert.equal(value.results, 8);
});

test('bounds runs, results, invocations and suppressions', () => {
  for (const input of [report(...Array(101).fill(run())), report(run(Array(10001).fill({}))), report(run([], { invocations: Array(1001).fill({ executionSuccessful: true }) })), report(run([{ suppressions: Array(1001).fill({}) }]))]) {
    assert.equal(summarizeSarif(input).status, 'partial');
  }
  assert.equal(summarizeSarif(report(run(Array(6000).fill({})), run(Array(6000).fill({})))).results, 6000);
});
