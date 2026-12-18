import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { buildInventory } from '../docs/guard-inventory.mjs';
import { checkDependencies } from '../lib/guard/integrity.js';

const sha = value => createHash('sha256').update(value).digest('hex');
function source(overrides = {}) {
  const lock = { lockfileVersion: 3, packages: { '': {}, 'node_modules/demo': { version: '1.0.0' } } };
  const audit = { auditReportVersion: 2, vulnerabilities: {}, metadata: { dependencies: { total: 1 } } };
  const outdated = {};
  Object.assign(lock, overrides.lock);
  Object.assign(audit, overrides.audit);
  Object.assign(outdated, overrides.outdated);
  const lockBytes = JSON.stringify(lock), auditBytes = JSON.stringify(audit), outdatedBytes = JSON.stringify(outdated);
  return { lockBytes, auditBytes, outdatedBytes, evidence: { generatedAt: new Date().toISOString(), lockSha256: sha(lockBytes), auditSha256: sha(auditBytes), outdatedSha256: sha(outdatedBytes), auditAllDependencies: true, outdatedAllDependencies: true, maintenance: [{ path: 'node_modules/demo', maintained: true }], ...overrides.evidence } };
}
function fixture(t) {
  const root = mkdtempSync(path.join(tmpdir(), 'guard-inventory-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}
test('complete bound audit/outdated exports produce an adapter-compatible inventory', async t => {
  const input = source(), inventory = buildInventory(input), root = fixture(t);
  assert.equal(inventory.complete, true);
  writeFileSync(path.join(root, 'package-lock.json'), input.lockBytes);
  const result = await checkDependencies({ root, read: async () => inventory });
  assert.equal(result.status, 'pass');
});
test('affected npm audit nodes and newer versions produce exact local review entries', async t => {
  const input = source({ audit: { vulnerabilities: { demo: { name: 'demo', nodes: ['node_modules/demo'], range: '<2.0.0' } } }, outdated: { demo: { current: '1.0.0', latest: '2.0.0' } } });
  const inventory = buildInventory(input), root = fixture(t);
  assert.equal(inventory.complete, true);
  assert.deepEqual(inventory.packages[0].affectedVersions, ['1.0.0']);
  writeFileSync(path.join(root, 'package-lock.json'), input.lockBytes);
  const result = await checkDependencies({ root, read: async () => inventory });
  assert.equal(result.status, 'review');
  assert.equal(result.metrics.affected, 1);
  assert.equal(result.metrics.potentialBreakingUpdates, 1);
});
test('missing maintenance, capture coverage, stale or mismatched source cannot produce complete', () => {
  for (const evidence of [{ maintenance: [] }, { maintenance: {} }, { auditAllDependencies: false }, { outdatedAllDependencies: false }, { generatedAt: '2020-01-01' }, { lockSha256: '0'.repeat(64) }, { auditSha256: '0'.repeat(64) }, { outdatedSha256: '0'.repeat(64) }]) {
    assert.equal(buildInventory(source({ evidence })).complete, false);
  }
});
test('advisory nodes must map to a known installed name and path', () => {
  for (const vulnerability of [{ name: 'demo', nodes: [] }, { name: 'demo', nodes: ['node_modules/absent'] }, { name: 'wrong', nodes: ['node_modules/demo'] }]) {
    const result = buildInventory(source({ audit: { vulnerabilities: { demo: vulnerability } } }));
    assert.equal(result.complete, false);
    assert.ok(result.issues.includes('unmapped-advisory'));
  }
});
test('nested duplicate versions require explicit npm outdated location', () => {
  const input = source({ lock: { packages: { '': {}, 'node_modules/demo': { version: '1.0.0' }, 'node_modules/parent/node_modules/demo': { version: '1.0.0' } } }, audit: { metadata: { dependencies: { total: 2 } } }, outdated: { demo: { current: '1.0.0', latest: '2.0.0' } } });
  input.evidence.maintenance.push({ path: 'node_modules/parent/node_modules/demo', maintained: true });
  assert.equal(buildInventory(input).complete, false);
  input.outdatedBytes = JSON.stringify({ demo: { current: '1.0.0', latest: '2.0.0', location: 'node_modules/parent/node_modules/demo' } });
  input.evidence.outdatedSha256 = sha(input.outdatedBytes);
  const resolved = buildInventory(input);
  assert.equal(resolved.complete, true);
  assert.equal(resolved.packages[0].latestVersion, '1.0.0');
  assert.equal(resolved.packages[1].latestVersion, '2.0.0');
});
test('exact installed prereleases compare to stable releases and retain their exact identity', async t => {
  const root=fixture(t);
  for (const version of ['1.0.0-rc.1','1.0.0-canary.a1+build.09','1.0.0+build']) {
    const lock={packages:{'':{},'node_modules/demo':{version}}};
    const input=source({lock,outdated:{demo:{current:version,latest:'1.0.0'}}});
    writeFileSync(path.join(root,'package-lock.json'),input.lockBytes);
    const inventory=buildInventory(input);
    assert.equal(inventory.complete,true);
    const check=()=>checkDependencies({root,read:()=>inventory});
    assert.equal((await check()).metrics.updates,Number(version.includes('-')));
    inventory.packages[0].affectedVersions=[version];
    assert.equal((await check()).metrics.affected,1);
    inventory.packages[0].installedVersion='1.0.0';
    assert.equal((await check()).status,'incomplete');
  }
  for (const version of ['1.0.0-01','1.0.0-x..y','1.2','1.0.0+','1.0.0-x/abc','v1.0.0','1.0.0-','^1.0.0']) {
    assert.equal(buildInventory(source({lock:{packages:{'node_modules/demo':{version}}}})).complete,false);
  }
});
test('alias requires the real package identity and a matching lock location', async t => {
  const root=fixture(t);
  const name='@scope/real', location='node_modules/demo';
  const lock={packages:{'':{},[location]:{name,version:'1.0.0'}}};
  const audit={vulnerabilities:{[name]:{name,nodes:[location]}}};
  const outdated={[name]:{current:'1.0.0',latest:'2.0.0',location}};
  const input=source({lock,audit,outdated});
  const data=buildInventory(input);
  assert.equal(data.complete,true);
  writeFileSync(path.join(root,'package-lock.json'),input.lockBytes);
  const result=await checkDependencies({root,read:()=>data});
  assert.equal(result.metrics.affected,1);
  assert.equal(result.metrics.updates,1);
  delete data.packages[0].resolvedName;
  assert.equal((await checkDependencies({root,read:()=>data})).status,'incomplete');
  assert.equal(buildInventory(source({lock,outdated:{demo:outdated[name]}})).complete,false);
  assert.equal(buildInventory(source({lock,audit:{vulnerabilities:{demo:{name:'demo',nodes:[location]}}}})).complete,false);
});
test('unsupported audit, count mismatch, linked dependencies and prerelease update targets stay incomplete', () => {
  for (const overrides of [{ audit: { auditReportVersion: 1 } }, { audit: { error: { secret: 'sensitive-local-data' } } }, { audit: { metadata: { dependencies: { total: 2 } } } }, { lock: { packages: { '': {}, 'node_modules/demo': { version: '1.0.0', link: true } } } }, { outdated: { demo: { current: '1.0.0', latest: '2.0.0-beta.1' } } }]) {
    const result = buildInventory(source(overrides));
    assert.equal(result.complete, false);
    assert.ok(!JSON.stringify(result.issues).includes('sensitive-local-data'));
  }
  assert.equal(buildInventory({ lockBytes: '{' }).complete, false);
});
test('CLI writes a new private local file and refuses to overwrite it', t => {
  const root = fixture(t), input = source();
  const names = ['package-lock.json', 'audit.json', 'outdated.json', 'evidence.json', 'dependencies.json'].map(name => path.join(root, name));
  [input.lockBytes, input.auditBytes, input.outdatedBytes, JSON.stringify(input.evidence)].forEach((value, i) => writeFileSync(names[i], value));
  const script = fileURLToPath(new URL('../docs/guard-inventory.mjs', import.meta.url));
  let result = spawnSync(process.execPath, [script, ...names], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(readFileSync(names[4], 'utf8')).complete, true);
  assert.ok(!result.stdout.includes('demo'));
  writeFileSync(names[4], 'preserved');
  result = spawnSync(process.execPath, [script, ...names], { encoding: 'utf8' });
  assert.equal(result.status, 2);
  assert.equal(readFileSync(names[4], 'utf8'), 'preserved');
  assert.ok(!result.stderr.includes(root));
});
