import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, readFileSync, existsSync, chmodSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { checkBackups, checkDependencies, checkMigrations } from '../lib/guard/integrity.js';

const now = Date.parse('2026-12-17T10:00:00Z');
const hash = value => createHash('sha256').update(value).digest('hex');
const envelope = value => ({ generatedAt: new Date(now).toISOString(), complete: true, ...value });
const ctx = data => ({ now, read: async () => data });
function fixture(t) {
  const root = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'guard-integrity-test-')));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}
function bundle(name = 'nested/data.json') {
  const content = Buffer.from('{"value":42}');
  return envelope({ format: 'caelo-file-bundle-v1', files: [{ path: name, base64: content.toString('base64'), sha256: hash(content) }] });
}
const backupContext = data => ({ ...ctx(data), config: { artifactSha256: hash(JSON.stringify(data.files)) } });

test('integrity checks fail closed without context and never expose underlying errors', async () => {
  for (const check of [checkBackups, checkDependencies, checkMigrations]) {
    const result = await check();
    assert.equal(result.status, 'incomplete');
    assert.deepEqual(result.metrics, {});
  }
  const result = await checkBackups({ read: () => { throw Error('secret-value'); } });
  assert.ok(!JSON.stringify(result).includes('secret-value'));
});
test('backup verifies trusted digest, restores files in isolation and returns only counts', async () => {
  const data = bundle();
  const result = await checkBackups(backupContext(data));
  assert.equal(result.status, 'pass');
  assert.deepEqual(result.metrics, { files: 1, bytes: 12, localRestore: true });
  assert.ok(!JSON.stringify(result).includes('nested'));
});
test('backup rejects stale, partial, corrupt, unpinned and unsafe bundles', async () => {
  for (const edit of [d => { d.complete = false; }, d => { d.generatedAt = '2020-01-01'; }, d => { d.files[0].sha256 = '0'.repeat(64); }, d => { d.files[0].base64 = '!!!'; }]) {
    const data = bundle(); edit(data);
    assert.equal((await checkBackups(backupContext(data))).status, 'incomplete');
  }
  for (const name of ['../escape', '/absolute', 'C:/drive', 'x\\y', 'nul', 'x/../y']) {
    assert.equal((await checkBackups(backupContext(bundle(name)))).status, 'incomplete');
  }
  const data = bundle();
  assert.equal((await checkBackups(ctx(data))).status, 'incomplete');
  assert.equal((await checkBackups({ ...ctx(data), config: { artifactSha256: '0'.repeat(64) } })).status, 'review');
});
test('external database attestation cannot claim local restore coverage', async () => {
  const result = await checkBackups(ctx(envelope({ format: 'external-database-attestation' })));
  assert.equal(result.status, 'incomplete');
  assert.equal(result.metrics.localRestore, false);
});
function dependencies(root) {
  const lock = JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/demo': { version: '1.2.3' } } });
  writeFileSync(path.join(root, 'package-lock.json'), lock);
  return envelope({ lockSha256: hash(lock), packages: [{ path: 'node_modules/demo', installedVersion: '1.2.3', latestVersion: '1.2.3', maintained: true, affectedVersions: [] }] });
}
test('dependencies validates exact lock coverage with no remote access', async t => {
  const root = fixture(t), data = dependencies(root);
  assert.equal((await checkDependencies({ ...ctx(data), root })).status, 'pass');
  data.packages[0].latestVersion = '2.0.0';
  data.packages[0].affectedVersions = ['1.2.3'];
  data.packages[0].maintained = false;
  const result = await checkDependencies({ ...ctx(data), root });
  assert.equal(result.status, 'review');
  assert.deepEqual(result.metrics, { installed: 1, affected: 1, updates: 1, potentialBreakingUpdates: 1, unmaintained: 1 });
  assert.ok(!JSON.stringify(result).includes('demo'));
});
test('dependencies rejects stale, missing, duplicate, unsupported ranges and lock mismatch', async t => {
  const root = fixture(t);
  for (const edit of [d => { d.generatedAt = '2020-01-01'; }, d => { d.packages = []; }, d => { d.packages.push(d.packages[0]); }, d => { d.packages[0].affectedVersions = ['<2.0.0']; }, d => { d.lockSha256 = '0'.repeat(64); }, d => { d.packages[0].installedVersion = '1.2.4'; }]) {
    const data = dependencies(root); edit(data);
    assert.equal((await checkDependencies({ ...ctx(data), root })).status, 'incomplete');
  }
});
function repository(t) {
  const root = fixture(t);
  const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  git('init');
  mkdirSync(path.join(root, 'supabase/migrations'), { recursive: true });
  writeFileSync(path.join(root, 'supabase/migrations/001.sql'), 'CREATE TABLE items (id int);');
  git('add', '.'); git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'core.hooksPath=NUL', 'commit', '-m', 'fixture');
  return { root, base: git('rev-parse', 'HEAD') };
}
function recovery(repo, files) {
  const changes = files.map(([name, status]) => ({ status, path: name, sha256: status === 'D' ? null : hash(readFileSync(path.join(repo.root, name))) })).sort((a, b) => a.path.localeCompare(b.path));
  return envelope({ baseCommit: repo.base, changeDigest: hash(JSON.stringify(changes)), backupVerified: true, rollbackReviewed: true, restoreTested: true });
}
test('migration baseline is required, unchanged baseline passes', async t => {
  const repo = repository(t);
  assert.equal((await checkMigrations({ ...repo, now })).status, 'pass');
  assert.equal((await checkMigrations({ ...repo, base: '--unsafe' })).status, 'incomplete');
  assert.equal((await checkMigrations({ ...repo, base: 'missing-ref' })).status, 'incomplete');
});
test('migration inspection never invokes configured Git clean filters or fsmonitor commands', async t => {
  const repo = repository(t);
  const marker = path.join(repo.root, 'executed-marker');
  const script = path.join(repo.root, 'untrusted.cjs');
  writeFileSync(script, `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'executed');`);
  const command = `node "${script.replaceAll('\\', '/')}"`;
  const configure = (...args) => execFileSync('git', ['config', ...args], { cwd: repo.root });
  configure('filter.hostile.clean', command);
  configure('filter.hostile.required', 'true');
  configure('core.fsmonitor', command);
  configure('diff.external', command);
  writeFileSync(path.join(repo.root, '.gitattributes'), '*.sql filter=hostile diff=hostile\n');
  configure('diff.hostile.textconv', command);
  const result = await checkMigrations({ ...repo, now });
  assert.equal(result.status, 'pass');
  assert.equal(existsSync(marker), false);
});
test('migration Git resolution ignores customer binaries and inherited GIT overrides', async t => {
  const repo = repository(t);
  writeFileSync(path.join(repo.root, 'git.exe'), 'untrusted executable placeholder');
  writeFileSync(path.join(repo.root, 'git'), '#!/bin/sh\nexit 99\n');
  chmodSync(path.join(repo.root, 'git'), 0o700);
  const pathKey = Object.keys(process.env).find(key => key.toLowerCase() === 'path');
  const priorPath = process.env[pathKey], priorGit = process.env.GIT_DIR;
  process.env[pathKey] = `${repo.root}${path.delimiter}${priorPath}`;
  process.env.GIT_DIR = path.join(repo.root, 'not-the-repository');
  try { assert.equal((await checkMigrations({ ...repo, now })).status, 'pass'); }
  finally {
    process.env[pathKey] = priorPath;
    if (priorGit === undefined) delete process.env.GIT_DIR; else process.env.GIT_DIR = priorGit;
  }
});
test('migration Git helper supports baseline blob output larger than its default limit', async t => {
  const repo = repository(t);
  writeFileSync(path.join(repo.root, 'supabase/migrations/001.sql'), `/*${'x'.repeat(20000)}*/ CREATE TABLE items (id int);`);
  const git = (...args) => execFileSync('git', args, { cwd: repo.root, encoding: 'utf8' }).trim();
  git('add', '.');
  git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'core.hooksPath=NUL', 'commit', '-m', 'large fixture');
  repo.base = git('rev-parse', 'HEAD');
  assert.equal((await checkMigrations({ ...repo, now })).status, 'pass');
});
test('SQL comments cannot hide destructive tokens or incompatible constraints', async t => {
  const repo = repository(t), name = 'supabase/migrations/002.sql';
  for (const sql of ['DROP/**/TABLE items;', 'DROP/* outer /* nested */ end */TABLE items;', 'DELETE-- separator\nFROM items;', 'ALTER TABLE items ADD/**/CONSTRAINT blocked CHECK(false);', 'CREATE TABLE blocked (id int CHECK (false));', 'ALTER TABLE items ALTER/**/COLUMN id TYPE text;', 'ALTER TABLE items ENABLE TRIGGER custom;']) {
    writeFileSync(path.join(repo.root, name), sql);
    const result = await checkMigrations({ ...repo, ...ctx(recovery(repo, [[name, 'A']])) });
    assert.equal(result.status, 'review', sql);
    assert.equal(result.metrics.risky, 1, sql);
  }
});
test('unsupported SQL and formats are incomplete before recovery assertions are evaluated', async t => {
  const repo = repository(t), name = 'supabase/migrations/002.sql';
  for (const sql of ['DO/**/$$ BEGIN END $$;', 'VACUUM items;', '/*! DROP TABLE items */;', 'CREATE TABLE copy AS EXECUTE command;', 'CREATE TABLE items (value text /* unterminated']) {
    writeFileSync(path.join(repo.root, name), sql);
    const data = recovery(repo, [[name, 'A']]); data.restoreTested = false;
    assert.equal((await checkMigrations({ ...repo, ...ctx(data) })).status, 'incomplete', sql);
  }
});
test('new migrations bind recovery evidence to actual changes, including untracked SQL', async t => {
  const repo = repository(t), name = 'supabase/migrations/002.sql';
  writeFileSync(path.join(repo.root, name), 'ALTER TABLE items ADD COLUMN value text;');
  const data = recovery(repo, [[name, 'A']]);
  assert.equal((await checkMigrations({ ...repo, ...ctx(data) })).status, 'pass');
  data.restoreTested = false;
  assert.equal((await checkMigrations({ ...repo, ...ctx(data) })).status, 'review');
  data.restoreTested = true;
  writeFileSync(path.join(repo.root, name), 'DROP TABLE items;');
  assert.equal((await checkMigrations({ ...repo, ...ctx(data) })).status, 'review');
  const risky = await checkMigrations({ ...repo, ...ctx(recovery(repo, [[name, 'A']])) });
  assert.equal(risky.status, 'review');
  assert.equal(risky.metrics.risky, 1);
});
test('modified and deleted historical migrations require review', async t => {
  const repo = repository(t), name = 'supabase/migrations/001.sql';
  writeFileSync(path.join(repo.root, name), 'CREATE TABLE items (id bigint);');
  assert.equal((await checkMigrations({ ...repo, ...ctx(recovery(repo, [[name, 'M']])) })).metrics.risky, 1);
  rmSync(path.join(repo.root, name));
  const result = await checkMigrations({ ...repo, ...ctx(recovery(repo, [[name, 'D']])) });
  assert.equal(result.status, 'review');
  assert.equal(result.metrics.risky, 1);
});
test('migration missing or stale evidence is incomplete and unsupported formats cannot pass', async t => {
  const repo = repository(t), name = 'supabase/migrations/002.js';
  writeFileSync(path.join(repo.root, name), 'throw new Error("must never execute");');
  assert.equal((await checkMigrations({ ...repo, now })).status, 'incomplete');
  const data = envelope({ baseCommit: repo.base, changeDigest: hash(JSON.stringify([{ status: 'A', path: name, sha256: null }])), backupVerified: true, rollbackReviewed: true, restoreTested: true });
  assert.equal((await checkMigrations({ ...repo, ...ctx(data) })).status, 'incomplete');
});
