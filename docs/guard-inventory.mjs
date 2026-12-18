// Trusted, local-only npm export adapter. Never invokes npm or project code.
import { createHash } from 'node:crypto';
import { readFile, lstat, open } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {parseVersion,packageIdentity} from '../lib/guard/npm-version.js';

const sha = value => createHash('sha256').update(value).digest('hex');
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const own = (value, key) => Object.hasOwn(value, key);

export function buildInventory({ lockBytes, auditBytes, outdatedBytes, evidence, now = Date.now(), maxAgeMs = 86400000 } = {}) {
  const problems = new Set();
  const issue = code => problems.add(code);
  let lock, audit, outdated;
  try {
    lock = JSON.parse(lockBytes); audit = JSON.parse(auditBytes); outdated = JSON.parse(outdatedBytes);
  } catch { return { complete: false, packages: [], issues: ['invalid-json'] }; }
  const lockSha256 = sha(lockBytes);
  const generatedAt = typeof evidence?.generatedAt === 'string' ? evidence.generatedAt : null;
  const captured = Date.parse(generatedAt);
  if (!object(evidence) || !Number.isFinite(captured) || !Number.isFinite(now) || !Number.isFinite(maxAgeMs) || maxAgeMs <= 0 || captured > now || now - captured > maxAgeMs) issue('invalid-or-stale-capture');
  if (evidence?.lockSha256 !== lockSha256 || evidence?.auditSha256 !== sha(auditBytes) || evidence?.outdatedSha256 !== sha(outdatedBytes)) issue('source-digest-mismatch');
  if (evidence?.auditAllDependencies !== true || evidence?.outdatedAllDependencies !== true) issue('unconfirmed-source-coverage');
  if (!object(lock) || ![2, 3].includes(lock.lockfileVersion) || !object(lock.packages)) issue('unsupported-lock');
  if (!object(audit) || audit.auditReportVersion !== 2 || !object(audit.vulnerabilities) || audit.error || !object(audit.metadata?.dependencies)) issue('unsupported-audit');
  if (!object(outdated) || own(outdated, 'error')) issue('unsupported-outdated');
  const packages = [];
  const byPath = new Map();
  for (const [path, entry] of Object.entries(lock?.packages ?? {})) {
    if (path === '') continue;
    if (!object(entry) || entry.link || !parseVersion(entry.version)) { issue('unsupported-lock-entry'); continue; }
    const identity=packageIdentity(path,entry);
    if (!identity) { issue('unsupported-package-identity'); continue; }
    const {name,alias}=identity;
    const item = { path, installedVersion: entry.version, latestVersion: entry.version, maintained: false, affectedVersions: [] };
    if (alias) item.resolvedName=name;
    byPath.set(path, { item, name }); packages.push(item);
  }
  if (packages.length > 20000) issue('inventory-too-large');
  if (!Number.isInteger(audit?.metadata?.dependencies?.total) || audit.metadata.dependencies.total !== packages.length) issue('audit-count-mismatch');
  const maintenance = new Map();
  if (!Array.isArray(evidence?.maintenance)) issue('missing-maintenance-evidence');
  for (const item of Array.isArray(evidence?.maintenance) ? evidence.maintenance : []) {
    if (!object(item) || !byPath.has(item.path) || maintenance.has(item.path) || typeof item.maintained !== 'boolean') { issue('invalid-maintenance-evidence'); continue; }
    maintenance.set(item.path, item.maintained);
  }
  for (const item of packages) {
    if (!maintenance.has(item.path)) issue('missing-maintenance-evidence');
    else item.maintained = maintenance.get(item.path);
  }
  for (const [name, vulnerability] of Object.entries(audit?.vulnerabilities ?? {})) {
    if (!object(vulnerability) || vulnerability.name !== name || !Array.isArray(vulnerability.nodes) || !vulnerability.nodes.length) { issue('unmapped-advisory'); continue; }
    const seen = new Set();
    for (const node of vulnerability.nodes) {
      const entry = byPath.get(node);
      if (!entry || entry.name !== name || seen.has(node)) { issue('unmapped-advisory'); continue; }
      seen.add(node);
      entry.item.affectedVersions = [entry.item.installedVersion];
    }
  }
  const mapped = new Set();
  for (const [name, entries] of Object.entries(outdated ?? {})) {
    for (const entry of Array.isArray(entries) ? entries : [entries]) {
      if (!object(entry) || !parseVersion(entry.current) || parseVersion(entry.latest)?.prerelease!==false) { issue('unsupported-outdated-entry'); continue; }
      let matches = [...byPath.values()].filter(value => value.name === name && value.item.installedVersion === entry.current);
      if (entry.location !== undefined) matches = matches.filter(value => value.item.path === entry.location);
      if (matches.length !== 1 || mapped.has(matches[0]?.item.path)) { issue('ambiguous-outdated-entry'); continue; }
      const item = matches[0].item;
      mapped.add(item.path); item.latestVersion = entry.latest;
    }
  }
  return { generatedAt, complete: problems.size === 0, lockSha256, packages, ...(problems.size ? { issues: [...problems].sort() } : {}) };
}

async function readBounded(filename) {
  const stat = await lstat(filename);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 16 * 1024 * 1024) throw Error('unsupported input');
  return readFile(filename);
}

export async function main(args = process.argv.slice(2)) {
  // Positional paths avoid accepting arbitrary npm flags or commands.
  if (args.length !== 5) {
    process.stderr.write('Usage: node guard-inventory.mjs <package-lock.json> <audit.json> <outdated.json> <evidence.json> <dependencies.json>\n');
    return 64;
  }
  try {
    const [lockBytes, auditBytes, outdatedBytes, evidenceBytes] = await Promise.all(args.slice(0, 4).map(readBounded));
    const inventory = buildInventory({ lockBytes, auditBytes, outdatedBytes, evidence: JSON.parse(evidenceBytes) });
    // Exclusive creation protects existing evidence and symlink destinations.
    const output = await open(args[4], 'wx', 0o600);
    try { await output.writeFile(`${JSON.stringify(inventory, null, 2)}\n`); }
    finally { await output.close(); }
    process.stdout.write(inventory.complete ? 'Complete local dependency inventory written.\n' : 'Incomplete local dependency inventory written; inspect local issue codes.\n');
    return inventory.complete ? 0 : 2;
  } catch {
    process.stderr.write('Local inventory conversion failed; check bounded JSON inputs and a new output destination.\n');
    return 2;
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) process.exitCode = await main();
