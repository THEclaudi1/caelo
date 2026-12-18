import { createHash } from 'node:crypto';
import { git as trustedGit } from '../quick-fix.js';
import {parseVersion,newerStable,packageIdentity} from './npm-version.js';
import { lstat, readFile, mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

const hash = value => createHash('sha256').update(value).digest('hex');
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const result = (status, message, metrics = {}) => ({ status, messages: [message], metrics });
const invalid = () => { throw new Error('Integrity evidence is malformed, unavailable or unsupported.'); };
function fresh(data, now, config) {
  const time = Date.parse(data?.generatedAt);
  const maxAge = config.maxAgeMs ?? 86400000;
  if (!Number.isFinite(now) || !Number.isFinite(time) || !Number.isFinite(maxAge) || maxAge <= 0 || time > now || now - time > maxAge || data.complete !== true) invalid();
}
function relative(value) {
  if (typeof value !== 'string' || value.length > 240 || !value || /[\\:\x00-\x1f]/.test(value) || path.posix.isAbsolute(value) || value.split('/').some(p => !p || p === '.' || p === '..' || /[. ]$/.test(p) || /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(p))) invalid();
  return value;
}
async function localFile(root, rel, maxBytes = 4 * 1024 * 1024) {
  if (!root) invalid();
  relative(rel);
  let cursor = path.resolve(root);
  if ((await lstat(cursor)).isSymbolicLink()) invalid();
  for (const part of rel.split('/')) {
    cursor = path.join(cursor, part);
    if ((await lstat(cursor)).isSymbolicLink()) invalid();
  }
  const stat = await lstat(cursor);
  if (!stat.isFile() || stat.size > maxBytes) invalid();
  return readFile(cursor);
}
async function bounded(check) {
  try { return await check(); }
  catch { return result('incomplete', 'Required integrity evidence is missing, stale, malformed or unsupported.'); }
}

export async function checkBackups({ config = {}, read, now = Date.now() } = {}) {
  return bounded(async () => {
    const data = await read('backups.json');
    fresh(data, now, config);
    if (data.format === 'external-database-attestation') {
      return result('incomplete', 'External database restore attestation supplied; no local restore drill was performed.', { externalAttestation: true, localRestore: false });
    }
    if (data.format !== 'caelo-file-bundle-v1' || !Array.isArray(data.files) || !data.files.length || data.files.length > 1000 || !digest(config.artifactSha256)) invalid();
    // Pin the complete serialized file manifest in the approved policy, independent of the supplied hashes.
    if (hash(JSON.stringify(data.files)) !== config.artifactSha256) return result('review', 'Backup artifact integrity does not match the approved digest.');
    const names = new Set();
    let bytes = 0;
    const files = data.files.map(file => {
      const name = relative(file.path);
      const key = name.toLowerCase();
      if (names.has(key) || typeof file.base64 !== 'string' || file.base64.length > 14000000 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(file.base64) || !digest(file.sha256)) invalid();
      names.add(key);
      const content = Buffer.from(file.base64, 'base64');
      bytes += content.length;
      if (bytes > 10 * 1024 * 1024 || hash(content) !== file.sha256) invalid();
      return { name, content, sha256: file.sha256 };
    });
    const directory = await mkdtemp(path.join(tmpdir(), 'caelo-restore-'));
    try {
      for (const file of files) {
        const target = path.join(directory, ...file.name.split('/'));
        await mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
        await writeFile(target, file.content, { flag: 'wx', mode: 0o600 });
        if (hash(await readFile(target)) !== file.sha256) invalid();
      }
    } finally { await rm(directory, { recursive: true, force: true }); }
    return result('pass', 'Backup integrity and isolated file restore drill verified.', { files: files.length, bytes, localRestore: true });
  });
}

export async function checkDependencies({ config = {}, read, now = Date.now(), root } = {}) {
  return bounded(async () => {
    const data = await read('dependencies.json');
    fresh(data, now, config);
    const raw = await localFile(root, 'package-lock.json');
    if (!digest(data.lockSha256) || hash(raw) !== data.lockSha256 || !Array.isArray(data.packages)) invalid();
    const lock = JSON.parse(raw);
    if (![2, 3].includes(lock.lockfileVersion) || !lock.packages || typeof lock.packages !== 'object') invalid();
    const installed = Object.entries(lock.packages).filter(([key]) => key !== '');
    if (installed.length > 20000 || data.packages.length !== installed.length) invalid();
    const inventory = new Map();
    for (const item of data.packages) {
      if (!item || typeof item.path !== 'string' || inventory.has(item.path) || !parseVersion(item.installedVersion) || typeof item.maintained !== 'boolean' || !Array.isArray(item.affectedVersions) || !item.affectedVersions.every(parseVersion)) invalid();
      inventory.set(item.path, item);
    }
    let affected = 0, updates = 0, breaking = 0, unmaintained = 0;
    for (const [key, entry] of installed) {
      const item = inventory.get(key);
      const identity=packageIdentity(key,entry);
      if (!item || !identity || entry.link || item.installedVersion !== entry.version ||
          item.resolvedName!==(identity.alias?identity.name:undefined)) invalid();
      if (item.affectedVersions.includes(entry.version)) affected++;
      if (!item.maintained) unmaintained++;
      if (newerStable(entry.version,item.latestVersion)) {
        updates++;
        if (item.latestVersion.split('.')[0] !== entry.version.split('.')[0] || (entry.version.startsWith('0.') && item.latestVersion.split('.')[1] !== entry.version.split('.')[1])) breaking++;
      }
    }
    const metrics = { installed: installed.length, affected, updates, potentialBreakingUpdates: breaking, unmaintained };
    return result(affected || updates || unmaintained ? 'review' : 'pass', affected || updates || unmaintained ? 'Installed dependencies have advisory, update or maintenance concerns; review the trusted local inventory.' : 'Installed dependency versions match a fresh complete local inventory.', metrics);
  });
}

function git(root, args) {
  return trustedGit(root, ['--no-pager', '--no-replace-objects', '-c', 'core.hooksPath=/dev/null', ...args], [0], { maxBuffer: 4 * 1024 * 1024 }).stdout;
}

function sqlTokens(sql) {
  let output = '', unsupported = false;
  for (let i = 0; i < sql.length;) {
    if (sql.startsWith('--', i)) {
      const end = sql.indexOf('\n', i + 2);
      i = end < 0 ? sql.length : end; output += ' '; continue;
    }
    if (sql.startsWith('/*', i)) {
      if (sql[i + 2] === '!' || sql[i + 2] === '+') unsupported = true;
      let depth = 1; i += 2;
      while (i < sql.length && depth) {
        if (sql.startsWith('/*', i)) { depth++; i += 2; }
        else if (sql.startsWith('*/', i)) { depth--; i += 2; }
        else i++;
      }
      if (depth) invalid();
      output += ' '; continue;
    }
    const quote = sql[i];
    if (quote === "'" || quote === '"' || quote === '`') {
      let closed = false; i++;
      while (i < sql.length) {
        if (sql[i] === '\\') { unsupported = true; i += 2; continue; }
        if (sql[i] === quote) {
          if (sql[i + 1] === quote) { i += 2; continue; }
          i++; closed = true; break;
        }
        i++;
      }
      if (!closed) invalid();
      output += ' quoted '; continue;
    }
    if (sql[i] === '$' && /^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/.test(sql.slice(i))) unsupported = true;
    output += sql[i++];
  }
  return { text: output, unsupported };
}
export async function checkMigrations({ config = {}, read, now = Date.now(), root, base } = {}) {
  return bounded(async () => {
    if (!root || typeof base !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_./~^+-]{0,199}$/.test(base)) invalid();
    const commit = git(root, ['rev-parse', '--verify', `${base}^{commit}`]).trim();
    const directories = config.paths ?? ['supabase/migrations', 'prisma/migrations', 'drizzle'];
    if (!Array.isArray(directories) || !directories.length || directories.length > 20) invalid();
    directories.forEach(relative);
    // Do not diff worktree content through Git: clean filters can execute project code.
    // Enumerate names/objects only, then compare raw bytes ourselves.
    const tree = git(root, ['ls-tree', '-r', '-z', commit, '--', ...directories]).split('\0').filter(Boolean);
    const baseline = new Map();
    for (const entry of tree) {
      const match = /^(\d+) blob ([a-f0-9]+)\t([\s\S]+)$/.exec(entry);
      if (!match || match[1] === '120000') invalid();
      baseline.set(relative(match[3]), match[2]);
    }
    const listed = git(root, ['ls-files', '--cached', '--others', '--exclude-standard', '-z', '--', ...directories]).split('\0').filter(Boolean);
    const names = new Set([...baseline.keys(), ...listed]);
    if (names.size > 2000) invalid();
    const changes = [];
    for (const name of names) {
      relative(name);
      let content;
      try { content = await localFile(root, name); }
      catch (error) {
        if (error.code !== 'ENOENT') throw error;
        if (baseline.has(name)) changes.push({ status: 'D', path: name });
        continue;
      }
      if (!baseline.has(name)) changes.push({ status: 'A', path: name });
      else if (hash(content) !== hash(git(root, ['cat-file', 'blob', baseline.get(name)]))) changes.push({ status: 'M', path: name });
    }
    let risky = 0, unsupported = 0;
    for (const item of changes) {
      relative(item.path);
      if (!item.path.endsWith('.sql')) { unsupported++; item.sha256 = null; continue; }
      const sql = item.status === 'D' ? null : (await localFile(root, item.path)).toString('utf8');
      if (sql !== null && sql.includes('\0')) invalid();
      item.sha256 = sql === null ? null : hash(sql);
      const tokens = sql === null ? { text: '', unsupported: false } : sqlTokens(sql);
      // Existing migrations are immutable. New SQL is inspected as data, never executed.
      const statements = tokens.text.split(';').map(value => value.trim()).filter(Boolean);
      const unsafeAlter = statements.some(value => /^ALTER\s+TABLE\b/i.test(value) && !/^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:[a-z_][\w.]*(?:\s+|$)|quoted\s+)ADD\s+COLUMN\b/i.test(value));
      if (item.status !== 'A' || unsafeAlter || /\b(?:DROP\s+(?:TABLE|COLUMN|SCHEMA|INDEX|TYPE|CONSTRAINT|VIEW|FUNCTION|POLICY)|TRUNCATE|DELETE\s+FROM|UPDATE|ALTER\s+COLUMN|NOT\s+NULL|RENAME\s+(?:COLUMN|TO)|DISABLE\s+ROW\s+LEVEL\s+SECURITY|CONSTRAINT|CHECK|FOREIGN\s+KEY|UNIQUE|PRIMARY\s+KEY|DEFAULT|INHERITS|PARTITION|AS\s+SELECT)\b/i.test(tokens.text)) risky++;
      const unknown = statements.some(value => !/^(?:CREATE\s+(?:TABLE|(?:UNIQUE\s+)?INDEX)|ALTER\s+TABLE|DROP\s+(?:TABLE|COLUMN|SCHEMA|INDEX|TYPE|CONSTRAINT|VIEW|FUNCTION|POLICY)|TRUNCATE|DELETE\s+FROM|UPDATE|COMMENT\s+ON)\b/i.test(value));
      if (tokens.unsupported || unknown || /\b(?:EXECUTE|PREPARE|DO\s+\$|CREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE))\b/i.test(tokens.text)) unsupported++;
    }
    changes.sort((a, b) => a.path.localeCompare(b.path));
    const metrics = { changed: changes.length, risky, unsupported };
    if (!changes.length) return result('pass', 'No migration changes detected against the comparison commit.', metrics);
    if (unsupported) return result('incomplete', 'Migration changes include an unsupported format requiring external review.', metrics);
    const data = await read('migrations.json');
    fresh(data, now, config);
    const changeDigest = hash(JSON.stringify(changes));
    if (data.baseCommit !== commit || data.changeDigest !== changeDigest || data.backupVerified !== true || data.rollbackReviewed !== true || data.restoreTested !== true) return result('review', 'Migration changes lack matching backup, rollback and restore recovery evidence.', metrics);
    return result(risky ? 'review' : 'pass', risky ? 'Destructive, incompatible or modified historical migrations require review; recovery evidence is present.' : 'New SQL migrations have matching recovery evidence and no recognized destructive patterns.', metrics);
  });
}
