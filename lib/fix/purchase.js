// What one purchase covers: the exact changes of one plan, for one project, over any number of applies.
//
// The record of a plan is a text that holds every change. The plan's digest is the SHA-256 of that text, and
// the grant signs the digest, so a record that was edited no longer belongs to the grant.
//
// After the first apply, line numbers and file hashes differ. The bought edits themselves are applied, never a
// new draft, and each one is placed by walking the file from its start or its end. On the way every piece must
// be what it was when the plan was made, with each bought edit either made or not made. An edit is placed only
// when the walk passes the whole of its lines, so the user's own edits elsewhere are fine on one side of it.
// Line endings do not count: git and editors change them, and the edit is written in the style of the file.
//
// In an env file the change is "this name has this value", so it does not matter where the line stands.
//
// The record holds no raw secret: a secret in the text of an edit is stored as a mark. No change writes a key
// anywhere, so a change with such a mark (from a plan an older Caelo made, which moved keys into env files) is
// refused and never replayed.
import { createHash } from "node:crypto";
import { clean, isEnvFile } from "../rules.js";
import { isIgnoreFile } from "./project.js";

const sha = (text) => createHash("sha256").update(text).digest("hex");
const MAX_PATHS = 64;
// What a piece between two edits is: text on one line, the rest of a line, the start of a line, whole lines.
const INLINE = 0, TAIL = 1, HEAD = 2, LINES = 3;
const keyOf = (e) => JSON.stringify([e.start, e.end, e.text]);
const lf = (text) => text.replace(/\r\n/g, "\n");
const isEnvLike = (file) => /(?:^|\/)\.?env(?:\.[^/]*)?$|\.env$/i.test(file);
const ENV_LINE = /^[ \t]*(?:export[ \t]+)?([A-Za-z_]\w*)[ \t]*=[ \t]*(.*?)[ \t]*$/;
const lineOf = (text, at) => text.slice(0, at).split("\n").length;
const dirOf = (file) => file.slice(0, file.lastIndexOf("/") + 1);
const isSql = (file) => /\.sql$/i.test(file);

/** Cuts a file at its edits: [length, hash, kind] for a piece of text, a number for an edit in `cuts`. */
function cutFile(text, edits, hash) {
  const pieces = [];
  const add = (from, to, kind) => { if (to > from) pieces.push([to - from, hash(text.slice(from, to)), kind]); };
  let at = 0;
  for (const [i, e] of [...edits, null].entries()) {
    const to = e ? e.start : text.length;
    const first = text.indexOf("\n", at);
    const oneLine = first === -1 || first >= to;
    if (oneLine) add(at, to, !i ? HEAD : e ? INLINE : TAIL);
    else {
      const tail = i ? first + 1 : at;
      const head = e ? text.lastIndexOf("\n", to - 1) + 1 : to;
      add(at, tail, TAIL);
      add(tail, head, LINES);
      add(head, to, HEAD);
    }
    if (e) { pieces.push(i); at = e.end; }
  }
  return { pieces, cuts: edits.map((e) => ({ length: e.end - e.start, old: hash(text.slice(e.start, e.end)), made: [e.text.length, hash(e.text)], line: lineOf(text, e.start) })) };
}

/** The other SQL files in a folder: a migration is right only as long as none was added after it. */
const sqlBeside = (project, dir, made) => project.files().filter((f) => isSql(f) && dirOf(f) === dir && !made.includes(f)).sort();

/** The lines that an edit puts in an env file, or null when it does anything else there. `text` is null for a new file. */
function envLines(text, e) {
  let added = e.text;
  if (text !== null && !(e.start === text.length && e.end === text.length)) {
    // An empty NAME= that gets its value.
    const from = text.lastIndexOf("\n", e.start - 1) + 1;
    const rest = /^[^\n]*/.exec(text.slice(e.end))[0];
    if (text.slice(e.start, e.end).trim() || rest.trim() || !/^[ \t]*(?:export[ \t]+)?[A-Za-z_]\w*[ \t]*=[ \t]*$/.test(text.slice(from, e.start)) || /\n/.test(e.text.trim())) return null;
    added = text.slice(from, e.start) + e.text;
  }
  const lines = added.split("\n").filter((l) => l.trim());
  return lines.length && lines.every((l) => /^\s*#/.test(l) || ENV_LINE.test(l)) ? lines : null;
}

/** The record of a plan, as text. The same project and changes always give the same text. */
export function recordOf({ project, items, mask }, salt, rootId) {
  const hash = (text) => sha(salt + text);
  const original = new Map();
  const textOf = (file) => {
    if (!original.has(file)) { const text = project.file(file)?.text; original.set(file, text === undefined ? null : { raw: text, lf: lf(text) }); }
    return original.get(file);
  };
  /** The same edit for the text with plain line breaks. */
  const plain = (e) => {
    if (e.create) return { ...e, text: lf(e.text) };
    const { raw } = textOf(e.file);
    const start = lf(raw.slice(0, e.start)).length;
    return { ...e, start, end: start + lf(raw.slice(e.start, e.end)).length, text: lf(e.text) };
  };
  const changes = items.filter((p) => p.edits.length).map((p) => ({ ...p, edits: p.edits.map(plain) }));
  const byFile = new Map();
  for (const e of changes.flatMap((p) => p.edits)) {
    if (!byFile.has(e.file)) byFile.set(e.file, new Map());
    byFile.get(e.file).set(keyOf(e), e);
  }
  const made = [...byFile].filter(([, edits]) => [...edits.values()].some((e) => e.create)).map(([file]) => file).sort();
  const sorted = new Map();
  const files = [...byFile].sort(([a], [b]) => (a < b ? -1 : 1)).map(([file, map]) => {
    // A stable sort keeps two insertions at one point in the order of the plan.
    const edits = [...map.values()].sort((a, b) => a.start - b.start || a.end - b.end);
    const text = textOf(file)?.lf ?? null;
    const before = text === null ? null : hash(text);
    if (isIgnoreFile(file) && edits.every((e) => e.start === e.end)) return { file, before, how: "rules" };
    if (isEnvLike(file) && edits.every((e) => envLines(text, e))) return { file, before, how: "names" };
    if (edits[0].create) return { file, before, how: "create", ...(isSql(file) && { beside: sqlBeside(project, dirOf(file), made) }) };
    sorted.set(file, edits.map(keyOf));
    return { file, before, how: "edit", ...cutFile(text, edits, hash) };
  });
  const how = new Map(files.map((f) => [f.file, f.how]));

  /** A text as a list of plain parts, with a mark in place of each secret. */
  const parts = (text, secrets) => {
    let out = [text];
    for (const value of secrets) out = out.flatMap((part) => (typeof part !== "string" ? [part] : part.split(value).flatMap((t, i) => (i ? [{ secret: true }, t] : [t]))));
    return out.filter((part) => part !== "");
  };
  const secretsOf = (p) => [...new Set(p.secrets.map(lf))].filter((v) => v.length > 3).sort((a, b) => b.length - a.length);
  return JSON.stringify({ v: 2, kind: "caelo-fix", salt, rootId, made, files,
    changes: changes.map((p) => ({ n: p.n, id: p.id, tier: p.tier, title: mask(p.title), why: mask(p.why), manual: p.manual.map((m) => mask(m)),
      findings: p.findings.map(({ ruleId, file, line, value }) => ({ ruleId, file, line, value })),
      edits: p.edits.map((e) => ({ file: e.file, ...(e.create && { create: true }), ...(how.get(e.file) === "edit" && { cut: sorted.get(e.file).indexOf(keyOf(e)) }),
        parts: parts(how.get(e.file) === "names" ? envLines(textOf(e.file)?.lf ?? null, e).join("\n") : e.text, secretsOf(p)) })) })) });
}

/** Walks a file in one direction. Returns every way to read it: [{ trail: [{ cut, made, start }], reach, whole }]. */
function walk(text, { pieces, cuts }, hash, forward) {
  const order = forward ? pieces : [...pieces].reverse();
  let paths = [{ at: forward ? 0 : text.length, trail: [] }];
  const ended = [];
  for (const [k, piece] of order.entries()) {
    const cut = typeof piece === "number" ? cuts[piece] : null;
    const options = cut ? [[cut.length, cut.old, false], [...cut.made, true]] : [piece];
    const next = [];
    for (const path of paths) {
      let moved = false;
      for (const [length, want, made] of options) {
        const start = forward ? path.at : path.at - length;
        if (start < 0 || start + length > text.length || hash(text.slice(start, start + length)) !== want) continue;
        moved = true;
        next.push({ at: forward ? start + length : start, trail: cut ? [...path.trail, { cut: piece, made, start }] : path.trail });
      }
      if (!moved) ended.push({ trail: path.trail, reach: k, whole: false });
    }
    if (next.length > MAX_PATHS) return [];
    paths = next;
  }
  return [...ended, ...paths.map((p) => ({ trail: p.trail, reach: order.length, whole: p.at === (forward ? text.length : 0) }))];
}

/** How many pieces a walk must pass so that all of the lines of the edit at `i` are known to be unchanged. */
function needed(pieces, i, forward) {
  const [side, step] = forward ? [TAIL, 1] : [HEAD, -1];
  const kind = (k) => (typeof pieces[k] === "number" ? INLINE : pieces[k]?.[2]);
  let k = i;
  while (kind(k + step) === INLINE) k += step;
  if (kind(k + step) === side) k += step;
  return forward ? k + 1 : pieces.length - k;
}

/** For each edit of a file: { made, start } where it is now, or null when that is not certain. */
function placeEdits(text, plan, hash) {
  const walks = [true, false].map((forward) => ({ forward, paths: walk(text, plan, hash, forward) }));
  const whole = walks[0].paths.filter((p) => p.whole);
  return plan.cuts.map((_, cut) => {
    const i = plan.pieces.indexOf(cut);
    const seen = new Map();
    for (const { forward, paths } of whole.length ? [{ forward: true, paths: whole }] : walks)
      for (const p of paths) {
        const at = p.reach >= needed(plan.pieces, i, forward) && p.trail.find((x) => x.cut === cut);
        if (at) seen.set(`${at.made}|${at.start}`, at);
      }
    return seen.size === 1 ? [...seen.values()][0] : null;
  });
}

/**
 * The bought changes in the project as it is now. Each one is returned with `edits` for the current files and
 * `lineNow(finding)`, or with `done`, or with `blocked`: a sentence that says why Caelo will not place it.
 */
export function placeChanges(project, record) {
  const hash = (text) => sha(record.salt + text);
  const files = new Map(record.files.map((f) => [f.file, f]));
  const texts = new Map();
  /** The current text with plain line breaks, and where each of its characters is in the file. */
  const textOf = (file) => {
    if (!texts.has(file)) {
      const raw = project.file(file)?.text;
      const breaks = typeof raw === "string" ? Array.from(raw.matchAll(/\r\n/g), (m, i) => m.index - i) : [];
      const at = (n) => { let low = 0, high = breaks.length; while (low < high) { const mid = (low + high) >> 1; if (breaks[mid] < n) low = mid + 1; else high = mid; } return n + low; };
      texts.set(file, typeof raw === "string" ? { text: lf(raw), eol: breaks.length ? "\r\n" : "\n", at } : null);
    }
    return texts.get(file);
  };
  const placed = new Map();
  const cutsOf = (file) => {
    if (!placed.has(file)) placed.set(file, placeEdits(textOf(file).text, files.get(file), hash));
    return placed.get(file);
  };

  /** The text of an edit. Only called for changes whose parts are all plain text. */
  const whole = (e) => e.parts.join("");

  /** Adds lines at the end of a file, or makes the file. */
  const append = (file, now, lines) => (now
    ? { file, start: now.at(now.text.length), end: now.at(now.text.length), text: (now.text && !now.text.endsWith("\n") ? now.eol : "") + lines.join(now.eol) + now.eol }
    : { file, create: true, start: 0, end: 0, text: lines.join("\n") + "\n" });

  const placeNames = (e, now, name) => {
    const have = (now?.text ?? "").split("\n");
    const named = new Map();
    for (const [i, line] of have.entries()) { const m = ENV_LINE.exec(line); if (m) named.set(m[1], { i, value: m[2] }); } // the last one counts
    const key = (line) => ENV_LINE.exec(line)?.[1];
    const text = whole(e);
    const open = text.split("\n").filter((line) => { const n = key(line); return n && (!named.has(n) || (isEnvFile(e.file) && !named.get(n).value && ENV_LINE.exec(line)[2])); });
    const edits = [];
    const add = [];
    for (const line of text.split("\n")) {
      const m = ENV_LINE.exec(line);
      if (!m) { if (open.length && !have.includes(line)) add.push(line); continue; }
      const old = named.get(m[1]);
      if (!old) { add.push(line); continue; }
      const bare = (v) => v.replace(/^(["'])(.*)\1$/, "$2");
      if (!isEnvFile(e.file) || !m[2] || bare(old.value) === bare(m[2])) continue; // an example only needs the name
      if (old.value) return { blocked: `${name} now has its own value for ${m[1]}, and Caelo does not replace a value you set.`, help: `Remove or rename ${m[1]} in ${name} and apply again, or keep your value and make the code change by hand.` };
      const end = have.slice(0, old.i + 1).join("\n").length;
      edits.push({ file: e.file, start: now.at(end), end: now.at(end), text: m[2] });
    }
    if (add.some((line) => key(line))) edits.push(append(e.file, now, add));
    return edits.length ? { edits } : { made: true };
  };

  const place = (e) => {
    const plan = files.get(e.file);
    const name = clean(e.file);
    const now = textOf(e.file);
    if (!now && (project.exists(e.file) || plan.how === "edit")) return { blocked: `${name} is gone or is no longer an ordinary text file.` };
    if (plan.how === "names") return placeNames(e, now, name);
    const text = whole(e);
    if (plan.how === "rules") {
      // The change is "these rules are in this file". Where they stand does not matter: the rescan and git check them.
      const has = new Set(now?.text.split("\n"));
      const rules = text.split("\n").filter((r) => r.trim() && !has.has(r));
      return rules.length ? { edits: [append(e.file, now, rules)] } : { made: true };
    }
    if (plan.how === "create") {
      if (now?.text === text) return { made: true };
      if (now) return { blocked: `${name} now exists with other text.`, help: `Rename your ${name} and apply again, or add the previewed text to it by hand.` };
      if (plan.beside && JSON.stringify(sqlBeside(project, dirOf(e.file), record.made)) !== JSON.stringify(plan.beside))
        return { blocked: `The SQL files beside ${name} changed since you bought this plan, so its place in their order is no longer certain.`, help: "Add the previewed statements in a new migration by hand." };
      return { edits: [{ file: e.file, create: true, start: 0, end: 0, text }] };
    }
    const cut = plan.cuts[e.cut];
    const at = cutsOf(e.file)[e.cut];
    if (!at) return { blocked: `${name} was edited at the lines of this change, or both above and below them, so Caelo cannot be certain where it belongs or whether it is already made.` };
    if (at.made) return { made: true };
    return { edits: [{ file: e.file, start: now.at(at.start), end: now.at(at.start + cut.length), text }], line: cut.line, shift: lineOf(now.text, at.start) - cut.line };
  };

  return record.changes.map((change) => {
    const base = { ...change, edits: undefined, secrets: [] };
    // An older Caelo moved keys from the code into env files. That change is never made again.
    if (change.edits.some((e) => e.parts.some((part) => typeof part !== "string")))
      return { ...base, blocked: "This change was planned by an older version of Caelo, which moved a key into a file. Caelo no longer makes that change.", help: "Run caelo --fix <path> again to preview the current plan, and follow its steps for the key." };
    const all = change.edits.map(place);
    const stuck = all.find((x) => x.blocked);
    const open = all.filter((x) => x.edits);
    if (stuck) return { ...base, blocked: stuck.blocked, help: stuck.help ?? "Put the file back as it was when you bought the plan, or make the change by hand." };
    if (!open.length) return { ...base, done: true };
    const lineNow = (f) => {
      const near = open.filter((x) => x.line && x.edits[0].file === f.file).sort((a, b) => Math.abs(a.line - f.line) - Math.abs(b.line - f.line))[0];
      return f.line + (near?.shift ?? 0);
    };
    return { ...base, edits: open.flatMap((x) => x.edits), lineNow };
  });
}
