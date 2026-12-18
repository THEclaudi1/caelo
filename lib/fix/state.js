// Everything caelo --fix keeps between runs, in the same private per-user folder as Quick Fix:
//   fix-salt             random value that makes plan digests and key hashes impossible to guess
//   fix-plan-<id>.json   masked findings of a preview and salted hashes of their keys, for verify
//   fix-offer-<project>-<digest>.json   the changes of a plan that can be bought, without raw secrets (see purchase.js)
//   fix-<project>.where    the folder this project is in, so that it is found again after a rename or a move
//   fix-<project>.bought   digests of the plans whose grants were used in this project, the last one first
//   fix-<project>.pending     original and new bytes of an apply that has not finished
//   fix-<project>.last        the same for the last finished apply, until the next apply or undo
//   fix-<project>.restoring   the same for an undo that has not finished
//   fix-<project>.applying / .undoing   which file was being written, so a crash can be told from an edit
//   fix-<project>.copies/   originals on their way to the next line
//   originals-<time>/      originals that --undo --keep-edits handed to the user
// A pending or restoring record is unfinished work. Nothing else starts before it is settled, and it is deleted
// only after the files in the project were read back.
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { privateDir } from "../private-dir.js";
import { identity, readOrdinary, stateDir, writePrivateOnce } from "../quick-fix.js";
import { clean } from "../rules.js";
import { withLock } from "./lock.js";
import { fail, locate, readFile } from "./project.js";

export { withLock };

export const sha = (data) => createHash("sha256").update(data).digest("hex");
const noFollow = fs.constants.O_NOFOLLOW || 0;
const MAX_RECORD = 200_000_000;
const KEEP_PLANS = 100;
const KEEP_OFFERS = 100; // for each project
const KEEP_DAYS = 90; // for plans and for offers that were never used
const drop = (file) => fs.rmSync(file, { force: true });

const inode = (id) => id.slice(id.indexOf(":") + 1);

/**
 * Which project this folder is: { key, folderId }. Both stay the same when the folder is renamed or moved on its disk.
 * A copy has its own, also when it stands where the original was.
 */
function projectOf(dir, root) {
  const st = fs.statSync(root, { bigint: true });
  const id = identity(st);
  const born = String(st.birthtimeNs);
  const at = (key) => path.join(dir, `fix-${key}.where`);
  const known = fs.readdirSync(dir).flatMap((name) => {
    const key = /^fix-([a-f0-9]{64})\.where$/.exec(name)?.[1];
    try { return key ? [{ ...JSON.parse(fs.readFileSync(at(key), "utf8")), key }] : []; } catch { return []; }
  }).filter((w) => w.born === born);
  // A system can give a disk a new number after a restart.
  const same = known.find((w) => w.id === id) ?? known.find((w) => w.root === root && inode(w.id) === inode(id));
  if (same) {
    if (same.root !== root || same.id !== id) writePrivate(at(same.key), JSON.stringify({ root, id, born, first: same.first }));
    return { key: same.key, folderId: same.first, born };
  }
  // Some disks have no lasting folder numbers. Undo still works there, because it compares the files themselves.
  // A purchase does not, because nothing tells the folder from a copy.
  const likely = known.find((w) => w.root === root);
  if (likely) return { key: likely.key, folderId: id, born };
  const key = fs.existsSync(at(sha(root))) ? sha(`${root}\0${id}\0${born}`) : sha(root);
  writePrivate(at(key), JSON.stringify({ root, id, born, first: id }));
  return { key, folderId: id, born };
}

// A checkout can be replaced without deleting its parent folder. Bind new offers
// to the local Git marker too. No Git command, remote URL or file content needed.
// Ordinary commits/branch switches keep the marker. Never follow a link here.
function checkoutId(root, folder, born) {
  const git = fs.lstatSync(path.join(root, ".git"), { bigint: true, throwIfNoEntry: false });
  const marker = git ? [git.isDirectory() ? "dir" : "file", String(git.ino), String(git.birthtimeNs)] : null;
  return "checkout:" + sha(JSON.stringify([folder, born, marker]));
}

export function openState(root, dir = stateDir()) {
  privateDir(dir, root, "Caelo's private folder", fail);
  tidy(dir);
  const { key, folderId: legacyId, born } = projectOf(dir, root);
  const folderId = checkoutId(root, legacyId, born);
  const at = (name) => path.join(dir, `fix-${key}.${name}`);
  // Quick Fix uses the same lock name, so the two can never write to one project at once.
  return { dir, root, key, folderId, legacyId, offers: `fix-offer-${key.slice(0, 16)}-`, bought: at("bought"), lock: path.join(dir, sha(root) + ".lock"),
    pending: at("pending"), last: at("last"), restoring: at("restoring"), applying: at("applying"), undoing: at("undoing"), copies: at("copies") };
}

/** Removes what no command needs any more: drafts of a stopped write, old plans, and old offers that were never used. */
function tidy(dir) {
  const names = fs.readdirSync(dir);
  const used = new Set(names.filter((n) => n.endsWith(".bought")).flatMap((n) => fs.readFileSync(path.join(dir, n), "utf8").split("\n")));
  for (const n of names) {
    const days = /^fix-.*\.tmp$/.test(n) ? 1 / 24 : /^fix-(?:plan|offer)-.*\.json$/.test(n) && !used.has(n.slice(-69, -5)) ? KEEP_DAYS : Infinity;
    if (days === Infinity) continue;
    const st = fs.statSync(path.join(dir, n), { throwIfNoEntry: false });
    if (st && Date.now() - st.mtimeMs > days * 86_400_000) drop(path.join(dir, n));
  }
}

/** Makes a rename survive a power cut where the system allows it. Windows cannot open a folder for this. */
function syncFolder(dir) {
  if (process.platform === "win32") return;
  try {
    const fd = fs.openSync(dir, "r");
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  } catch { /* not supported by this file system */ }
}

/** Replaces a private file in one step: a reader sees the old text or the new text, never half of it. */
function writePrivate(file, text) {
  const draft = `${file}.${process.pid}.tmp`;
  drop(draft);
  writePrivateOnce(draft, text);
  fs.renameSync(draft, file);
  syncFolder(path.dirname(file));
}

export function readSalt(state) {
  const file = path.join(state.dir, "fix-salt");
  const read = () => readOrdinary(file, 64, true)?.bytes.toString("ascii");
  const salt = read() ?? withLock(file + ".lock", () => {
    if (!fs.existsSync(file)) writePrivate(file, randomBytes(32).toString("hex"));
    return read();
  });
  if (!/^[a-f0-9]{64}$/.test(salt)) fail("Caelo's private folder is damaged: fix-salt is unreadable.");
  return salt;
}

export function savePlan(state, id, plan) {
  writePrivate(path.join(state.dir, `fix-plan-${id}.json`), JSON.stringify(plan));
  for (const name of newest(state, "fix-plan-").slice(KEEP_PLANS)) drop(path.join(state.dir, name));
}

/** Names of the saved files with this prefix, newest first. */
const newest = (state, prefix) => fs.readdirSync(state.dir).filter((n) => n.startsWith(prefix) && n.endsWith(".json"))
  .map((n) => ({ n, at: fs.statSync(path.join(state.dir, n), { throwIfNoEntry: false })?.mtimeMs ?? 0 })).sort((a, b) => b.at - a.at).map((x) => x.n);

// ---- Plans that can be bought --------------------------------------------------------------------
const offerFile = (state, digest) => path.join(state.dir, `${state.offers}${digest}.json`);
export const offerDigests = (state) => newest(state, state.offers).map((n) => n.slice(state.offers.length, -".json".length));

export function saveOffer(state, digest, record) {
  writePrivate(offerFile(state, digest), record);
  const used = boughtDigests(state);
  for (const old of offerDigests(state).slice(KEEP_OFFERS)) if (!used.includes(old)) drop(offerFile(state, old));
}

const ONE_FOLDER = "This purchase covers one project folder, and this is another folder or a copy of it. Nothing was changed. " +
  "Use the original folder: renaming it, or moving it on the same disk, is fine. If it is gone, you can still make the previewed changes by hand.";

/** The saved record with this digest, or null when there is none. Throws when it was changed or is for another folder. */
export function loadOffer(state, digest) {
  const data = readOrdinary(offerFile(state, digest), MAX_RECORD, true);
  if (!data) {
    if (fs.readdirSync(state.dir).some((n) => n.startsWith("fix-offer-") && n.endsWith(`-${digest}.json`))) fail(ONE_FOLDER);
    return null;
  }
  if (sha(data.bytes) !== digest) fail("The saved copy of this plan was changed or is damaged, so the grant does not cover it. Nothing was changed.");
  const record = JSON.parse(data.bytes.toString("utf8"));
  // Existing purchases signed the physical folder ID only. Honor their original terms.
  if (record.rootId !== state.folderId && record.rootId !== state.legacyId) fail(ONE_FOLDER);
  return record;
}

/** Remembers which plans were bought. It unlocks nothing: every apply needs the signed grant again. */
export const setBought = (state, digest) => writePrivate(state.bought, [...new Set([digest, ...boughtDigests(state)])].slice(0, 100).join("\n"));
const boughtDigests = (state) => (readOrdinary(state.bought, 10_000, true)?.bytes.toString("ascii") ?? "").split("\n").filter((d) => /^[a-f0-9]{64}$/.test(d));
export const boughtDigest = (state) => boughtDigests(state)[0] ?? null;

export function loadPlan(state, id) {
  const data = /^[a-f0-9]{32}$/.test(id) && readOrdinary(path.join(state.dir, `fix-plan-${id}.json`), MAX_RECORD, true);
  if (!data) fail("No saved plan has this identifier. Build a new plan, or pass the list of findings.");
  return JSON.parse(data.bytes.toString("utf8"));
}

// ---- Writing project files -----------------------------------------------------------------------
/** Notes on disk that file `i` is about to be written; `!i` takes the note back. A note cut short by a crash does not count. */
function mark(file, i) {
  const fd = fs.openSync(file, "a", 0o600);
  try { fs.writeSync(fd, `\n${i}\n`); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}
const marks = (file) => {
  const text = fs.existsSync(file) ? fs.readFileSync(file, "utf8") : "";
  const open = [];
  for (const line of text.slice(0, text.lastIndexOf("\n") + 1).split("\n").filter(Boolean)) {
    if (line.startsWith("!")) open.splice(open.lastIndexOf(Number(line.slice(1))), 1);
    else open.push(Number(line));
  }
  return open;
};

function writeAll(fd, bytes) {
  for (let at = 0; at < bytes.length;) at += fs.writeSync(fd, bytes, at, bytes.length - at, at);
  fs.ftruncateSync(fd, bytes.length);
}

/** Overwrites a file in place, which keeps its mode, owner and access rules. The file must still hold `now`. */
function overwrite(full, now, next, onStart) {
  const fd = fs.openSync(full, fs.constants.O_RDWR | noFollow | (fs.constants.O_NONBLOCK || 0));
  try {
    const st = fs.fstatSync(fd, { bigint: true });
    const current = Buffer.alloc(now.bytes.length + 1);
    let size = 0;
    for (let n = 1; n && size < current.length; size += n) n = fs.readSync(fd, current, size, current.length - size, size);
    if (!st.isFile() || st.nlink !== 1n || identity(st) !== now.id || identity(fs.lstatSync(full, { bigint: true })) !== now.id || !current.subarray(0, size).equals(now.bytes))
      fail("A file changed while it was being fixed.");
    onStart();
    writeAll(fd, next);
    const mode = Number(st.mode) & 0o7777;
    if ((fs.fstatSync(fd).mode & 0o7777) !== mode) fs.fchmodSync(fd, mode); // a write can clear special bits
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
}

function create(full, bytes) {
  const fd = fs.openSync(full, fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL | noFollow, 0o644);
  try { writeAll(fd, bytes); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

/** Saves the record, then writes every change. `changes`: [{ file, now: readFile() result or null, next: bytes }]. */
export function writeChanges(root, state, changes) {
  if (unfinished(state)) fail("Earlier work in this project is not finished. Nothing was changed. Run caelo --fix <path> --undo first.");
  const folders = [...new Set(changes.flatMap((c) => locate(root, c.file).missing))].sort();
  drop(state.applying);
  drop(state.undoing);
  writePrivate(state.pending, JSON.stringify({ v: 1, folders,
    files: changes.map((c) => ({ file: c.file, before: c.now && c.now.bytes.toString("base64"), after: c.next.toString("base64") })) }));
  for (const folder of folders) fs.mkdirSync(path.join(root, ...folder.split("/")));
  for (const [i, c] of changes.entries()) {
    const place = locate(root, c.file);
    if (!place || place.missing.length) fail("A folder changed while its files were being fixed.");
    const started = () => mark(state.applying, i);
    if (c.now) { overwrite(place.full, c.now, c.next, started); continue; }
    started();
    try { create(place.full, c.next); } catch (error) {
      if (error.code === "EEXIST") mark(state.applying, "!" + i); // someone else made this file: it is not ours to remove
      throw error;
    }
  }
}

export function finishApply(state) {
  fs.renameSync(state.pending, state.last);
  syncFolder(state.dir);
  // The apply is final now. A leftover note is harmless, because only a pending record reads it.
  try { drop(state.applying); } catch { /* removed by the next apply */ }
}

/** True when every byte is the old or the new one at its place, as an interrupted write leaves it. */
function halfWritten(now, a, b) {
  if (now.length > Math.max(a.length, b.length)) return false;
  for (let i = 0; i < now.length; i++) if (now[i] !== a[i] && now[i] !== b[i]) return false;
  return true;
}

/** The record of an apply or an undo that was stopped, or null. */
export const unfinished = (state) => [state.pending, state.restoring].find((f) => fs.existsSync(f)) ?? null;

function readRecord(file) {
  try {
    const record = JSON.parse(readOrdinary(file, MAX_RECORD).bytes.toString("utf8"));
    if (record.v === 1) return record;
  } catch (error) { if (!(error instanceof SyntaxError)) throw error; }
  fail(`Caelo's saved originals are damaged, so nothing was changed. The file is ${file}. Move it away to use --fix in this project again.`);
}

/**
 * Saves originals outside the project, because they can hold secrets. They get their final name with keep(files), when
 * it is clear which ones are needed. Returns { of(file), keep(files) }.
 */
function copyOriginals(state, files) {
  const base = path.join(state.dir, `originals-${new Date().toISOString().slice(0, 19).replace(/\D/g, "")}-${randomBytes(3).toString("hex")}`);
  const at = (dir, file) => path.join(dir, ...file.split("/"));
  fs.rmSync(state.copies, { recursive: true, force: true });
  for (const { file, before } of files) {
    fs.mkdirSync(path.dirname(at(state.copies, file)), { recursive: true, mode: 0o700 });
    const fd = fs.openSync(at(state.copies, file), "wx", 0o600);
    try { writeAll(fd, before); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  }
  return {
    of: (file) => at(base, file),
    keep(list) {
      for (const { file } of files) if (!list.some((f) => f.file === file)) drop(at(state.copies, file));
      if (list.length) fs.renameSync(state.copies, base);
      else fs.rmSync(state.copies, { recursive: true, force: true });
    },
  };
}

/**
 * Puts the original files back, from stopped work if there is any, else from the last finished apply.
 * Restores all of them or none: a file that holds anything but what Caelo wrote belongs to the user. With keepEdits
 * such a file stays as it is, its original is saved outside the project, and the other files are restored.
 * Returns { restored, interrupted, kept }, or null when there is no record.
 */
export function restore(root, state, { onlyUnfinished = false, keepEdits = false } = {}) {
  let source = unfinished(state);
  const interrupted = source !== null;
  if (!interrupted && (onlyUnfinished || !fs.existsSync(state.last))) return null;
  source ??= state.last;
  const record = readRecord(source);

  const started = source === state.pending ? marks(state.applying) : null; // an undo touches every file
  const torn = new Set(interrupted ? [started?.at(-1), marks(state.undoing).at(-1)] : []);
  const files = record.files.map((f, i) => ({ i, file: f.file, before: f.before === null ? null : Buffer.from(f.before, "base64"), after: Buffer.from(f.after, "base64") }))
    .filter((f) => !started || started.includes(f.i));
  const isBack = (f, now) => (now ? Boolean(f.before?.equals(now.bytes)) : f.before === null);
  const work = [];
  const kept = new Set();
  for (const f of files) {
    try {
      f.now = readFile(root, f.file);
      if (isBack(f, f.now)) continue;
      if (f.now && (f.now.bytes.equals(f.after) || (torn.has(f.i) && halfWritten(f.now.bytes, f.before ?? Buffer.alloc(0), f.after)))) work.push(f);
      else kept.add(f);
    } catch { kept.add(f); }
  }
  if (kept.size && !keepEdits) {
    const edited = [...kept].map((f) => f.file);
    fail(`Nothing was restored, because these files changed after Caelo wrote them: ${edited.map((f) => clean(f)).join(", ")}. ` +
      "To keep your version of them, run caelo --fix <path> --undo --keep-edits. It puts the other files back and saves the originals of these outside the project.", { files: edited });
  }
  if (!keepEdits) for (const f of work) if (f.before) checkWritable(locate(root, f.file).full, f.file);

  const copies = keepEdits ? copyOriginals(state, [...work, ...kept].filter((f) => f.before)) : null;
  if (source === state.last) {
    // From here on this is unfinished work. Old notes go first: they belong to the apply.
    drop(state.applying);
    drop(state.undoing);
    fs.renameSync(state.last, state.restoring);
    syncFolder(state.dir);
    source = state.restoring;
  }
  for (const f of work.reverse()) {
    try {
      const { full } = locate(root, f.file);
      const start = () => mark(state.undoing, f.i);
      if (f.before) { if (keepEdits) checkWritable(full, f.file); overwrite(full, f.now, f.before, start); }
      else { start(); fs.unlinkSync(full); }
    } catch (error) { if (!keepEdits) throw error; kept.add(f); }
  }
  for (const name of record.folders.reverse()) {
    // Only an empty folder goes: anything inside it now is the user's.
    const place = locate(root, name);
    if (place) try { fs.rmdirSync(place.full); } catch (error) { if (!keepEdits && !["ENOENT", "ENOTEMPTY", "EEXIST", "ENOTDIR"].includes(error.code)) throw error; }
  }
  for (const f of files) if (!kept.has(f)) {
    let back = false;
    try { back = isBack(f, readFile(root, f.file)); } catch { /* reported below */ }
    if (back) continue;
    if (!keepEdits) fail(`${clean(f.file)} could not be put back. Its original is still saved. Run caelo --fix <path> --undo again.`, { files: [f.file] });
    kept.add(f);
  }
  // Every file was read back, or its original was saved elsewhere. Only now may the record go.
  copies?.keep([...kept].filter((f) => f.before));
  drop(source);
  syncFolder(state.dir);
  drop(state.applying);
  drop(state.undoing);
  return { restored: work.filter((f) => !kept.has(f)).map((f) => f.file), interrupted, kept: [...kept].map((f) => ({ file: f.file, original: f.before ? copies.of(f.file) : null })) };
}

export function checkWritable(full, file) {
  try { fs.accessSync(full, fs.constants.W_OK); if (fs.statSync(full).mode & 0o200) return; } catch { /* reported below */ }
  fail(`${clean(file)} is read-only. Nothing was changed.`);
}
