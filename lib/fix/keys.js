// Looks for a key that should be gone, in every file of the project, also those the scanner skips. Only a salted
// hash of the key is kept between the plan and this search, so the search takes every text that starts like the key and
// has its length, and compares hashes.
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { JWT_RE, SECRET_PATTERNS, clean, envStatus, isEnvFile } from "../rules.js";
import { EXCLUDE_DIRS } from "./project.js";

// Work limits. A search that reaches one says so, and then the key does not count as gone.
const MAX_BYTES = 4_000_000_000;
const MAX_ONE = 500_000_000;
const MAX_FILES = 300_000;
const MAX_HASHES = 3_000_000;
const MAX_PAIRS = 100_000; // bound the quadratic search for two separated strings in one file
const MAX_DEEP = 5_000_000; // a larger file is searched for the plain key only
// Other people's code, and caches. They are large, and nobody splits or encodes a key in them, so the plain key is enough.
const INSTALLED = new Set(["node_modules", "vendor", ".venv", "venv", ".yarn", ".pnpm-store", ".tox", "bower_components", "Pods", ".gradle", ".dart_tool", ".terraform",
  ".cache", "cache", ".turbo", ".parcel-cache", ".pytest_cache", ".mypy_cache", "__pycache__"]);

const hashOf = (salt, value) => createHash("sha256").update(`key\0${salt}${value}`).digest("hex").slice(0, 40);
// Without the rule about what stands before the key: a joined or decoded text can have anything there.
const SHAPES = [...SECRET_PATTERNS.filter((p) => p.id !== "private-key").map((p) => ({ id: p.id, re: new RegExp(p.re.source.replace(/^\(\?<![^)]*\)/, ""), "g") })),
  { id: "supabase-service-role", re: new RegExp(JWT_RE.source.replace(/^\(\?<![^)]*\)/, ""), "g") }];
const PEM = SECRET_PATTERNS.find((p) => p.id === "private-key").re;

// What keys of a kind start with. This is public, so it needs no hiding.
const STARTS = { "stripe-secret": ["sk_live_"], "stripe-restricted": ["rk_live_"], openai: ["sk-"], anthropic: ["sk-ant-"], "aws-akia": ["AKIA"], "github-pat": ["ghp_", "github_pat_"],
  "github-oauth": ["gho_"], sendgrid: ["SG."], slack: ["xox"], "google-api": ["AIza"], "supabase-secret": ["sb_secret_"], "supabase-service-role": ["eyJ"] };

/** The contents of every string in a text, in order. Takes one pass, also over text that was made to be slow. */
function stringsIn(text) {
  const out = [];
  const open = {}; // quote -> no string that starts before this place ends
  for (let i = 0; i < text.length; i++) {
    const q = text[i];
    if ((q !== '"' && q !== "'" && q !== "`") || open[q] > i) continue;
    let e = i + 1;
    while (e < text.length && text[e] !== q && (q === "`" || text[e] !== "\n")) e += text[e] === "\\" ? 2 : 1;
    if (text[e] !== q) { open[q] = e; continue; }
    if (e > i + 1) out.push(text.slice(i + 1, e));
    i = e;
  }
  return out;
}

/** The second full line of key material: the first is the same in many keys of one kind. */
function pemPart(text, at) {
  const body = /-----[^-]*-----([\s\S]{0,20000}?)(?:-----|$)/.exec(text.slice(at))?.[1].replace(/\\[rn]|[^A-Za-z0-9+/]/g, "") ?? "";
  return body.length >= 128 ? body.slice(64, 128) : body.slice(0, 64);
}

/** Salted marks of the raw keys behind one finding: [{ id, length, hash }]. `text` is the file of the finding. */
export function keyMarks(text, finding, salt) {
  if (!finding.ruleId.startsWith("secrets.") || typeof text !== "string") return [];
  const kind = finding.provider ?? finding.ruleId.slice("secrets.".length);
  let from = 0;
  for (let n = 1; n < finding.line && from !== -1; n++) from = text.indexOf("\n", from) + 1 || -1;
  if (from === -1) return [];
  const end = text.indexOf("\n", from) === -1 ? text.length : text.indexOf("\n", from);
  const values = new Map();
  if (kind === "private-key") {
    PEM.lastIndex = from;
    for (let m; (m = PEM.exec(text)) && m.index <= end;) values.set(pemPart(text, m.index), "private-key");
    PEM.lastIndex = 0;
  } else {
    const kinds = kind === "public-key" ? ["google-api"] : [kind];
    for (const { id, re } of SHAPES) if (kinds.includes(id)) for (const m of text.slice(from, end).matchAll(re)) values.set(m[0], id);
  }
  return [...values].map(([value, id]) => ({ id, length: value.length, hash: hashOf(salt, value) }));
}

/** Text in the forms a key can be hidden in: as it is, with its strings joined, and decoded from base64 or hex. */
function forms(text, strings) {
  const out = [text];
  if (strings.length > 1) out.push(strings.join(""), text.replace(/(["'`])[\s+.,\\()]{0,200}\1|["'`][\s+.,\\()]{0,200}["'`]/g, ""));
  for (const t of [...out]) {
    const decoded = [];
    for (const [run] of t.matchAll(/[A-Za-z0-9+/_-]{24,}/g)) {
      decoded.push(Buffer.from(run, "base64").toString("latin1"));
      if (/^[0-9a-f]+$/i.test(run)) decoded.push(Buffer.from(run, "hex").toString("latin1"));
    }
    if (decoded.length) out.push(decoded.join("\n"));
  }
  return out;
}

/**
 * Where the keys are now. `marks` come from keyMarks(). Returns { found: Map hash -> [file], skipped: [file or reason] }.
 * An env file that git ignores and does not track is where a key belongs, so it is not searched.
 */
export function findKeys(project, marks, salt) {
  const found = new Map();
  const skipped = [];
  if (!marks.length) return { found, skipped };
  const wanted = new Set(marks.map((m) => m.hash));
  const lengths = new Map();
  for (const m of marks) lengths.set(m.id, new Set([...(lengths.get(m.id) ?? []), m.length]));
  const starts = [...lengths].flatMap(([id, sizes]) => (STARTS[id] ?? []).map((start) => ({ start, sizes: [...sizes] })));
  let hashes = 0;
  let seen;
  const check = (value, hit) => {
    if (seen.has(value) || ++hashes > MAX_HASHES) return;
    seen.add(value);
    const h = hashOf(salt, value);
    if (wanted.has(h)) hit.add(h);
  };

  const searchText = (text) => {
    const hit = new Set();
    let pairs = 0;
    seen = new Set();
    const strings = stringsIn(text);
    for (const t of forms(text, strings)) {
      for (const { start, sizes } of starts) for (let at = t.indexOf(start); at !== -1; at = t.indexOf(start, at + 1)) for (const n of sizes) if (at + n <= t.length) check(t.slice(at, at + n), hit);
      for (const n of lengths.get("private-key") ?? []) {
        for (const [run] of t.replace(/\\[rn]/g, "\n").matchAll(/[A-Za-z0-9+/]{40,}/g)) for (let at = 0; at + n <= run.length && at < n * 100; at += n) check(run.slice(at, at + n), hit);
      }
    }
    // Two parts anywhere in the file, in any order.
    const byLength = new Map();
    for (const s of new Set(strings)) if (/^[\w.+/=-]+$/.test(s)) (byLength.get(s.length) ?? byLength.set(s.length, []).get(s.length)).push(s);
    for (const { start, sizes } of starts) for (const list of byLength.values()) for (const a of list) {
      if (a.startsWith(start) || (a.length > 1 && start.startsWith(a))) for (const n of sizes) for (const b of byLength.get(n - a.length) ?? []) {
        if (++pairs > MAX_PAIRS || hashes > MAX_HASHES) return { hit, limited: true };
        check(a + b, hit);
      }
    }
    return { hit, limited: false };
  };

  /** The plain key in the bytes of a file. */
  const searchBytes = (data) => {
    const hit = new Set();
    seen = new Set();
    for (const { start, sizes } of starts) for (let at = data.indexOf(start); at !== -1; at = data.indexOf(start, at + 1)) for (const n of sizes) if (at + n <= data.length) check(data.toString("latin1", at, at + n), hit);
    if (lengths.has("private-key")) for (let at = data.indexOf("-----BEGIN "); at !== -1; at = data.indexOf("-----BEGIN ", at + 1)) check(pemPart(data.toString("latin1", at, at + 20_000), 0), hit);
    return hit;
  };

  // The project's own files first: with a limit, they matter more than installed packages.
  const own = [""], other = [];
  let bytes = 0;
  let files = 0;
  while (own.length || other.length) {
    const installed = !own.length;
    const dir = own.pop() ?? other.pop();
    let entries;
    try { entries = fs.readdirSync(path.join(project.root, dir), { withFileTypes: true }); } catch { skipped.push(clean(dir || ".")); continue; }
    for (const e of entries) {
      const rel = dir ? dir + "/" + e.name : e.name;
      if (e.isDirectory()) {
        if (e.name !== ".git") (installed || (INSTALLED.has(e.name) && (EXCLUDE_DIRS.has(e.name) || EXCLUDE_DIRS.has(dir.split("/")[0]))) ? other : own).push(rel);
        continue;
      }
      if (!e.isFile()) continue; // a link leads to a file that is searched itself, or out of the project
      if (isEnvFile(rel) && envStatus({ tracked: project.tracked(rel), ignored: project.ignored(rel) }) === "local") continue;
      let data;
      try {
        const full = path.join(project.root, rel);
        const { size } = fs.statSync(full);
        if (size > MAX_ONE || bytes + size > MAX_BYTES || ++files > MAX_FILES || hashes > MAX_HASHES) { skipped.push(clean(rel)); continue; }
        bytes += size;
        data = fs.readFileSync(full);
      } catch { skipped.push(clean(rel)); continue; }
      const hit = searchBytes(data);
      if (!installed && hit.size < wanted.size && data.length <= MAX_DEEP) {
        // Text with two bytes for each character has a zero in every second one.
        const zero = data.indexOf(0);
        const text = zero === -1 ? data.toString("utf8") : zero < 4 ? data.toString("latin1").replace(/\0/g, "") : "";
        const searched = searchText(text);
        for (const h of searched.hit) hit.add(h);
        if (searched.limited) skipped.push(clean(rel));
      }
      for (const h of hit) found.set(h, [...(found.get(h) ?? []), clean(rel)]);
    }
  }
  if (hashes > MAX_HASHES && !skipped.length) skipped.push("part of the project");
  return { found, skipped };
}
