import { createHash, createPublicKey, randomBytes, verify } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { findGitDir } from "./git.js";
import { privateDir } from "./private-dir.js";
import { scanDir } from "./scan.js";
import { QUICK_FIX_RELEASE } from "./quick-fix-release.js";

const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const fail = (message) => { const error = new Error(message); error.quickFix = true; throw error; };
export const identity = (stat) => String(stat.dev) + ":" + String(stat.ino);
const MAX_IGNORE = 256 * 1024;
const MAX_ENV = 1_500_000;
const noFollow = fs.constants.O_NOFOLLOW || 0;
const fmt = new TextDecoder("utf8", { fatal: true, ignoreBOM: true });


function samePath(a, b) {
  return path.relative(a, b) === "";
}

export function readOrdinary(file, limit, allowMissing = false) {
  let before;
  try { before = fs.lstatSync(file, { bigint: true }); }
  catch (error) { if (allowMissing && error.code === "ENOENT") return null; throw error; }
  if (!before.isFile() || before.ino === 0n || before.nlink !== 1n || before.size > BigInt(limit))
    fail("The selected file is outside the supported file limits.");
  const fd = fs.openSync(file, fs.constants.O_RDONLY | noFollow | (fs.constants.O_NONBLOCK || 0));
  try {
    const opened = fs.fstatSync(fd, { bigint: true });
    if (identity(opened) !== identity(before) || !opened.isFile() || opened.nlink !== 1n || opened.size !== before.size)
      fail("The selected file changed. Preview the fix again.");
    const data = Buffer.alloc(Number(opened.size) + 1);
    let size = 0;
    while (size < data.length) {
      const n = fs.readSync(fd, data, size, data.length - size, null);
      if (!n) break;
      size += n;
    }
    const after = fs.fstatSync(fd, { bigint: true });
    if (size !== Number(opened.size) || after.mtimeNs !== opened.mtimeNs || after.ctimeNs !== opened.ctimeNs)
      fail("The selected file changed. Preview the fix again.");
    const bytes = data.subarray(0, size);
    return { id: identity(opened), hash: sha(bytes), bytes };
  } finally { fs.closeSync(fd); }
}

export function git(root, args, expected = [0], { maxBuffer = 8192 } = {}) {
  if (!Number.isInteger(maxBuffer) || maxBuffer < 1 || maxBuffer > 4 * 1024 * 1024)
    fail("Git output limit is outside the supported bounds.");
  const env = { ...process.env };
  for (const key of Object.keys(env)) if (/^GIT_/i.test(key)) delete env[key];
  env.GIT_TERMINAL_PROMPT = "0";
  const program = process.platform === "win32" ? "git.exe" : "git";
  const envPath = Object.keys(env).find(k => k.toLowerCase() === "path");
  const directories = (env[envPath] || "").split(path.delimiter).filter(path.isAbsolute);
  let binary;
  for (const directory of directories) {
    try {
      const candidate = fs.realpathSync.native(path.join(directory, program));
      const relative = path.relative(root, candidate);
      if ((path.isAbsolute(relative) || relative.startsWith(".." + path.sep)) && fs.statSync(candidate).isFile()) {
        binary = candidate;
        break;
      }
    } catch { /* Try the next installed Git binary. */ }
  }
  if (!binary) fail("Install Git to verify this project.");
  const result = spawnSync(binary, ["--no-optional-locks", "-C", root, "-c", "core.fsmonitor=false", ...args], {
    cwd: path.dirname(process.execPath), env, encoding: "utf8", timeout: 4000, maxBuffer, windowsHide: true,
  });
  if (result.error || !expected.includes(result.status)) fail("Git could not verify this project. No fix is available.");
  return result;
}

function safeRoot(root) {
  const real = fs.realpathSync.native(root);
  let home = path.resolve(os.homedir());
  try { home = fs.realpathSync.native(home); } catch (error) { if (error.code !== "ENOENT") throw error; }
  if (fs.lstatSync(path.resolve(root)).isSymbolicLink() || samePath(real, path.parse(real).root) || samePath(real, home))
    fail("Choose the actual project directory.");
  const meta = findGitDir(real, real);
  if (!meta || !samePath(meta.workTree, real)) fail("Choose the root of a Git repository.");
  const top = git(real, ["rev-parse", "--show-toplevel"]).stdout.trimEnd();
  if (!samePath(fs.realpathSync.native(top), real)) fail("Choose the root of a Git repository.");
  return real;
}

function safeRelative(rel) {
  if (typeof rel !== "string" || rel.length > 180 || /[\\\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/u.test(rel)) return false;
  const parts = rel.split("/");
  return parts.at(-1) === ".env" && parts.every(p => p && p !== "." && p !== ".." && p.toLowerCase() !== ".git");
}

function inspect(root, rel) {
  if (!safeRelative(rel)) fail("Only an untracked secret-bearing .env file can use this fix.");
  const target = path.join(root, ...rel.split("/"));
  if (!samePath(fs.realpathSync.native(target), target)) fail("Linked files cannot use this fix.");
  for (let dir = path.dirname(target); !samePath(dir, root); dir = path.dirname(dir)) {
    if (fs.lstatSync(dir).isSymbolicLink() || fs.existsSync(path.join(dir, ".git")) || fs.existsSync(path.join(dir, ".gitignore")))
      fail("A nested repository or ignore rule needs a manual check.");
  }
  if (git(root, ["--literal-pathspecs", "ls-files", "--error-unmatch", "--", rel], [0, 1]).status !== 1)
    fail("Git already tracks that file. Use the free guidance for tracked files.");
  const ignored = git(root, ["check-ignore", "--quiet", "--", "./" + rel], [0, 1]).status === 0;
  const envFile = readOrdinary(target, MAX_ENV);
  const ignore = readOrdinary(path.join(root, ".gitignore"), MAX_IGNORE, true);
  const current = ignore?.bytes ?? Buffer.alloc(0);
  const decoded = fmt.decode(current);
  if (decoded.includes("\0")) fail("This .gitignore encoding needs a manual edit.");
  const eol = decoded.includes("\r\n") ? "\r\n" : "\n";
  const rule = "/" + rel.replace(/([*?\[\]#! ])/g, "\\$1");
  if (rule.length > 256) fail("The ignore entry exceeds the supported length.");
  const append = Buffer.from((current.length && !decoded.endsWith("\n") ? eol : "") + rule + eol);
  return { repoId: identity(fs.statSync(root, { bigint: true })), envId: envFile.id, envHash: envFile.hash,
    beforeId: ignore?.id ?? null, beforeHash: ignore?.hash ?? null, afterHash: sha(Buffer.concat([current, append])),
    current, append, rule, ignored };
}

export function eligibleFix(result, config = QUICK_FIX_RELEASE, selectedFile) {
  if (result.status !== "completed" || result.truncated) return null;
  const candidates = result.findings.filter(f => f.ruleId === "env.not-ignored" && f.severity === "high" && f.confidence === "confirmed" && safeRelative(f.file));
  if (!candidates.length) return null;
  try {
    const root = safeRoot(result.target);
    const deadline = performance.now() + 2000;
    const selection = selectedFile === undefined ? candidates : candidates.filter(f => f.file === selectedFile);
    for (const candidate of selection) {
      if (performance.now() > deadline) break;
      try {
        const snap = inspect(root, candidate.file);
        if (!snap.ignored && snap.current.length + snap.append.length <= MAX_IGNORE)
          return { root, file: candidate.file, snap, enrollment: Boolean(config.enabled && config.spki) };
      } catch { /* Unsupported files remain in the ordinary free report. */ }
    }
    return null;
  } catch { return null; }
}

export function stateDir() {
  const base = process.platform === "win32" ? (process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local"))
    : (process.env.XDG_STATE_HOME || path.join(os.homedir(), ".local", "state"));
  return path.join(base, "caelo", "quick-fixes");
}

const privatePlans = (dir, root) => privateDir(dir, root, "Quick Fix state", fail);

export function writePrivateOnce(filename, text) {
  const fd = fs.openSync(filename, "wx", 0o600);
  try { fs.writeFileSync(fd, text); fs.fsyncSync(fd); }
  finally { fs.closeSync(fd); }
}

function claimFor(plan) {
  return sha(JSON.stringify([1, plan.salt, plan.root, plan.repoId, plan.rel, plan.envId, plan.envHash, plan.beforeId, plan.beforeHash, plan.beforeLength, plan.addition, plan.afterHash]));
}

export function previewFix(project, { config = QUICK_FIX_RELEASE, dir = stateDir(), file: selectedFile } = {}) {
  const root = safeRoot(project);
  const selected = eligibleFix(scanDir(root), config, selectedFile);
  if (!selected) fail("No supported high-risk .env finding was found in a complete scan.");
  const { snap, file } = selected;
  if (!selected.enrollment) return { file, rule: snap.rule, checkout: null };
  privatePlans(dir, root);
  const binding = { root, repoId: snap.repoId, rel: file, envId: snap.envId, envHash: snap.envHash,
    beforeId: snap.beforeId, beforeHash: snap.beforeHash, beforeLength: snap.current.length, addition: snap.append.toString("utf8"), afterHash: snap.afterHash };
  // The lookup stays private. Only the independently salted claim leaves this machine.
  const pointer = path.join(dir, "preview-" + sha(JSON.stringify(binding)));
  const lock = path.join(dir, sha(root) + ".lock");
  acquireLock(lock);
  try {
    let claim = readOrdinary(pointer, 64, true)?.bytes.toString("ascii");
    if (claim) {
      if (!/^[a-f0-9]{64}$/.test(claim)) fail("The saved preview is unreadable.");
      const prior = JSON.parse(fmt.decode(readOrdinary(path.join(dir, claim + ".json"), 8192).bytes));
      if (claimFor(prior) !== claim || claimFor({ ...binding, salt: prior.salt }) !== claim)
        fail("The saved preview no longer matches this project.");
    } else {
      const plan = { ...binding, salt: randomBytes(32).toString("hex") };
      claim = claimFor(plan);
      writePrivateOnce(path.join(dir, claim + ".json"), JSON.stringify(plan));
      const pending = pointer + "." + claim + ".tmp";
      writePrivateOnce(pending, claim);
      fs.renameSync(pending, pointer);
    }
    return { claim, file, rule: snap.rule, checkout: "https://caelo.sh/fix#" + claim };
  } finally { fs.unlinkSync(lock); }
}

export function decodeGrant(token, config) {
  if (typeof token !== "string" || token.length > 4096 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) fail("Invalid Quick Fix grant.");
  const [body, signature] = token.split(".");
  const sig = Buffer.from(signature, "base64url");
  const payload = Buffer.from(body, "base64url");
  if (sig.length !== 64 || sig.toString("base64url") !== signature || payload.toString("base64url") !== body) fail("Invalid Quick Fix grant.");
  const key = createPublicKey({ key: Buffer.from(config.spki, "base64url"), format: "der", type: "spki" });
  if (key.asymmetricKeyType !== "ed25519" || !verify(null, Buffer.from(body, "ascii"), key, sig)) fail("Invalid Quick Fix grant.");
  const g = JSON.parse(fmt.decode(payload));
  if (!g || Array.isArray(g) || typeof g.claimDigest !== "string" || typeof g.orderId !== "string" || g.v !== 1 || g.iss !== "caelo.sh" || g.aud !== "caelo-quick-fix" || g.kid !== config.kid ||
      !/^[a-f0-9]{64}$/.test(g.claimDigest) || !/^order_[A-Za-z0-9]{6,64}$/.test(g.orderId) ||
      !Number.isSafeInteger(g.iat) || g.iat <= 0 || g.iat > Date.now() / 1000 + 300) fail("Invalid Quick Fix grant.");
  return g.claimDigest;
}

function appendRule(root, snap, journal) {
  const filename = path.join(root, ".gitignore");
  const flags = fs.constants.O_APPEND | fs.constants.O_RDWR | noFollow | (fs.constants.O_NONBLOCK || 0);
  const fd = fs.openSync(filename, snap.beforeId ? flags : flags | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o644);
  try {
    const st = fs.fstatSync(fd, { bigint: true });
    const dirEntry = fs.lstatSync(filename, { bigint: true });
    if (!st.isFile() || st.nlink !== 1n || identity(st) !== identity(dirEntry) || (snap.beforeId && identity(st) !== snap.beforeId) ||
        st.size !== BigInt(snap.current.length)) fail("The ignore file changed. Preview the fix again.");
    const bytes = Buffer.alloc(snap.current.length);
    let count = 0;
    while (count < bytes.length) {
      const read = fs.readSync(fd, bytes, count, bytes.length - count, count);
      if (!read) break;
      count += read;
    }
    const unchanged = fs.fstatSync(fd, { bigint: true });
    if (count !== bytes.length || !bytes.equals(snap.current) || unchanged.ctimeNs !== st.ctimeNs ||
        unchanged.mtimeNs !== st.mtimeNs || identity(fs.lstatSync(filename, { bigint: true })) !== identity(st) ||
        identity(fs.statSync(root, { bigint: true })) !== snap.repoId)
      fail("The ignore file changed. Preview the fix again.");
    // Record the opened identity before the append, so a retry can finish our own short write.
    if (!fs.existsSync(journal)) writePrivateOnce(journal, identity(st));
    if (fs.writeSync(fd, snap.append) !== snap.append.length) fail("The ignore entry was only partially written. Check the file.");
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
}

export function acquireLock(filename) {
  const create = () => {
    const fd = fs.openSync(filename, "wx", 0o600);
    try { fs.writeFileSync(fd, String(process.pid)); }
    finally { fs.closeSync(fd); }
  };
  try { create(); return; }
  catch (error) { if (error.code !== "EEXIST") throw error; }
  const recovery = filename + ".recover";
  let guard;
  try { guard = fs.openSync(recovery, "wx", 0o600); }
  catch { fail("Another Quick Fix is running. Retry after it finishes."); }
  try {
    const owner = readOrdinary(filename, 32, true);
    if (owner) {
      const pid = Number(owner.bytes.toString("ascii"));
      if (!Number.isSafeInteger(pid) || pid < 1) fail("Another Quick Fix is initializing. Retry shortly.");
      try { process.kill(pid, 0); fail("Another Quick Fix is running. Retry after it finishes."); }
      catch (error) { if (error.code !== "ESRCH") throw error; }
      fs.unlinkSync(filename);
    }
    create();
  } finally { fs.closeSync(guard); fs.unlinkSync(recovery); }
}

export function applyFix(project, token, { config = QUICK_FIX_RELEASE, dir = stateDir() } = {}) {
  if (!config.spki) fail("No trusted Quick Fix issuer is configured.");
  const claim = decodeGrant(token, config);
  const root = safeRoot(project);
  privatePlans(dir, root);
  const entry = readOrdinary(path.join(dir, claim + ".json"), 8192);
  const plan = JSON.parse(fmt.decode(entry.bytes));
  if (claimFor(plan) !== claim || !samePath(plan.root, root)) fail("This grant belongs to a different project or plan.");
  const lock = path.join(dir, sha(root) + ".lock");
  acquireLock(lock);
  try {
    const snap = inspect(root, plan.rel);
    if (snap.repoId !== plan.repoId || snap.envId !== plan.envId || snap.envHash !== plan.envHash)
      fail("The project or .env changed. Preview the fix again.");
    const already = snap.ignored && snap.beforeHash === plan.afterHash;
    const journal = path.join(dir, claim + ".writing");
    if (!already) {
      const sameBefore = !snap.ignored && snap.beforeId === plan.beforeId && snap.beforeHash === plan.beforeHash && snap.afterHash === plan.afterHash;
      if (sameBefore) {
        const finding = eligibleFix(scanDir(root), config, plan.rel);
        if (!finding || finding.file !== plan.rel) fail("The scan no longer supports this fix.");
      } else {
        const attempted = readOrdinary(journal, 128, true);
        const intended = Buffer.from(plan.addition);
        const prefix = snap.current.subarray(0, plan.beforeLength);
        const suffix = snap.current.subarray(plan.beforeLength);
        if (!attempted || attempted.bytes.toString("utf8") !== snap.beforeId || prefix.length !== plan.beforeLength ||
            sha(prefix) !== (plan.beforeHash ?? sha(Buffer.alloc(0))) || suffix.length >= intended.length ||
            !intended.subarray(0, suffix.length).equals(suffix))
          fail("The planned change is stale. Preview the fix again.");
        snap.append = intended.subarray(suffix.length);
      }
      appendRule(root, snap, journal);
    }
    const current = readOrdinary(path.join(root, ".gitignore"), MAX_IGNORE);
    if (current.hash !== plan.afterHash || git(root, ["check-ignore", "--quiet", "--", "./" + plan.rel], [0, 1]).status !== 0)
      fail("The change could not be verified. Inspect .gitignore and repeat the scan.");
    const result = scanDir(root);
    if (result.status !== "completed" || result.findings.some(f => f.file === plan.rel && f.ruleId === "env.not-ignored"))
      fail("The change could not be verified by a complete rescan. Inspect .gitignore.");
    if (fs.existsSync(journal)) fs.unlinkSync(journal);
    return { file: plan.rel, already, remaining: result.findings.length };
  } finally { fs.unlinkSync(lock); }
}
