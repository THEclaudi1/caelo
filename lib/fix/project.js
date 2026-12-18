// Reads one project for the fix engine. The folder is untrusted: nothing in it is run, links are never
// followed, and every path is checked against the real folder before it is used. No writes here.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createGitLookup, findGitDir } from "../git.js";
import { createProjectKind } from "../project-kind.js";
import { readOrdinary } from "../quick-fix.js";
import { ODD_BREAK_RE, clean, plainBreaks } from "../rules.js";

/** An error whose message is written for the user and holds no raw project text. */
export function fail(message, extra) {
  throw Object.assign(new Error(message), { fix: true }, extra);
}

export const MAX_FILE = 1_500_000; // the scanner skips anything larger, so a larger result could not be verified

// Copies of the lists in lib/scan.js, which does not export them. A test fails when they drift apart.
export const EXCLUDE_DIRS = new Set([
  "node_modules", ".git", ".next", "dist", "build", "out", "coverage", ".cache",
  ".turbo", ".vercel", ".netlify", "vendor", "__pycache__", ".venv", "venv", ".idea", ".svelte-kit",
  ".nuxt", ".output", ".expo", ".angular", ".parcel-cache", ".wrangler", ".terraform", ".gradle",
  ".dart_tool", ".yarn", ".pnpm-store", ".tox", ".pytest_cache", ".mypy_cache", "bower_components", "Pods",
]);
export const BINARY_EXT = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf", ".zip", ".gz", ".tar", ".mp4",
  ".mov", ".mp3", ".wav", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".wasm", ".exe", ".dll", ".so",
  ".dylib", ".bin", ".node", ".lock", ".map", ".mcpb", ".vsix", ".tgz",
]);
export const SKIP_NAMES = new Set(["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "bun.lockb", "bun.lock"]);
const MAX_WALK = 100_000;

/** The real path of a project folder. Refuses a link, a drive root, a home folder and git's own data. */
export function projectRoot(target) {
  let real;
  try {
    real = fs.realpathSync.native(target);
    if (!fs.statSync(real).isDirectory()) real = null;
  } catch { real = null; }
  if (!real) fail(`Not a directory: ${clean(target, 300)}`);
  let home = path.resolve(os.homedir());
  try { home = fs.realpathSync.native(home); } catch (error) { if (error.code !== "ENOENT") throw error; }
  if (fs.lstatSync(path.resolve(target)).isSymbolicLink() || real === path.parse(real).root || path.relative(real, home) === "" ||
      real.split(path.sep).some((part) => part.toLowerCase() === ".git"))
    fail("Choose the actual project folder, not a link, a drive root or a home folder.");
  return real;
}

const UNSAFE_CHARS = /[\\:\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/;
/** Plain relative paths only. Names that Windows or git would read as something else are refused everywhere. */
function plainPath(rel) {
  return typeof rel === "string" && rel.length > 0 && rel.length <= 400 && !UNSAFE_CHARS.test(rel) &&
    rel.split("/").every((p) => p && !/^\.{1,2}$|[. ]$|^\.git$|^git~\d+$|^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i.test(p));
}

const entry = (full) => {
  try { return fs.lstatSync(full); } catch (error) { if (error.code === "ENOENT" || error.code === "ENOTDIR") return null; throw error; }
};

/**
 * Where a relative path really is: { full, missing: folders that do not exist yet, nested: it is inside
 * another repository }. Null when the path is not plain, or passes through a link or a file.
 */
export function locate(root, rel) {
  if (!plainPath(rel)) return null;
  const parts = rel.split("/");
  const missing = [];
  let nested = false;
  let known = root;
  let at = "";
  for (const [i, part] of parts.entries()) {
    const last = i === parts.length - 1;
    at = at ? `${at}/${part}` : part;
    if (missing.length) { if (!last) missing.push(at); continue; }
    const full = path.join(known, part);
    const st = entry(full);
    if (!st) { if (!last) missing.push(at); continue; }
    if (st.isSymbolicLink() || (!last && !st.isDirectory())) return null;
    if (!last && entry(path.join(full, ".git"))) nested = true;
    known = full;
  }
  // The same spelling as on disk: on a case-insensitive disk one file must not count as two.
  const real = path.relative(root, fs.realpathSync.native(known)).split(path.sep).join("/");
  if (real !== path.relative(root, known).split(path.sep).join("/")) return null;
  return { full: path.join(root, ...parts), missing, nested };
}

/** The bytes and identity of an ordinary file, or null when it does not exist. Throws for anything else. */
export function readFile(root, rel) {
  const place = locate(root, rel);
  if (!place) fail(`${clean(rel)} is no longer an ordinary file in this project.`);
  return place.missing.length ? null : readOrdinary(place.full, MAX_FILE, true);
}

export const isIgnoreFile = (file) => /(?:^|\/)\.gitignore$/.test(file);

/** True when the scanner would open this file, so a change to it can be checked by a rescan. */
export const isScanned = (rel) => {
  const parts = rel.split("/");
  const base = parts.pop();
  return !parts.some((p) => EXCLUDE_DIRS.has(p)) && !SKIP_NAMES.has(base) && !BINARY_EXT.has(path.extname(base).toLowerCase());
};

const strict = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const BOMS = { utf8bom: [0xef, 0xbb, 0xbf], utf16le: [0xff, 0xfe], utf16be: [0xfe, 0xff] };

export function encode(text, encoding) {
  const body = Buffer.from(text, encoding === "utf16le" || encoding === "utf16be" ? "utf16le" : "utf8");
  if (encoding === "utf16be") body.swap16();
  return BOMS[encoding] ? Buffer.concat([Buffer.from(BOMS[encoding]), body]) : body;
}

/** { text, encoding } without the byte order mark. Null when encoding it again gives other bytes, or a line ends in an unusual way. */
export function decode(bytes) {
  const encoding = Object.keys(BOMS).find((k) => BOMS[k].every((b, i) => bytes[i] === b)) || "utf8";
  const body = bytes.subarray(BOMS[encoding]?.length ?? 0);
  try {
    const text = encoding === "utf16be" ? Buffer.from(body).swap16().toString("utf16le") : encoding === "utf16le" ? body.toString("utf16le") : strict.decode(body);
    return !text.includes("\0") && text.search(ODD_BREAK_RE) === -1 && encode(text, encoding).equals(bytes) ? { text, encoding } : null;
  } catch { return null; }
}

/** One consistent view of a project: each file is read once. */
export function openProject(root) {
  const cache = new Map();
  let names = null;
  let lookup = null;
  let kind = null;
  const git = (rel) => {
    const place = locate(root, rel);
    return place && (lookup ??= createGitLookup(root))(place.full);
  };
  const file = (rel) => {
    if (!cache.has(rel)) {
      let found = null;
      try {
        const place = locate(root, rel);
        const data = place && !place.missing.length && readOrdinary(place.full, MAX_FILE, true);
        if (data) found = { ...data, ...decode(data.bytes), nested: place.nested, readOnly: !(fs.statSync(place.full).mode & 0o200) };
      } catch { /* linked, hard-linked, too large or unreadable: not a file a fixer may use */ }
      cache.set(rel, found);
    }
    return cache.get(rel);
  };
  const project = {
    root,
    file,
    read: (rel) => file(rel)?.text ?? null,
    exists(rel) {
      const place = locate(root, rel);
      return Boolean(place && !place.missing.length && entry(place.full));
    },
    files() {
      if (!names) {
        names = [];
        const stack = [""];
        let seen = 0;
        while (stack.length && seen < MAX_WALK) {
          const dir = stack.pop();
          let entries = [];
          try { entries = fs.readdirSync(path.join(root, dir), { withFileTypes: true }); } catch { /* the scan reports it */ }
          for (const e of entries) {
            if (++seen > MAX_WALK) break;
            const rel = dir ? `${dir}/${e.name}` : e.name;
            if (e.isDirectory()) { if (!EXCLUDE_DIRS.has(e.name)) stack.push(rel); }
            else if (e.isFile() && isScanned(rel) && plainPath(rel)) names.push(rel);
          }
        }
        names.sort();
      }
      return names.slice();
    },
    tracked: (rel) => git(rel)?.tracked ?? null,
    // With no repository, only a matching ignore rule says anything.
    ignored(rel) {
      const facts = git(rel);
      return facts ? facts.ignored || (findGitDir(path.dirname(path.join(root, rel)), root) ? false : null) : null;
    },
    /** What the scanner reads in a file, including text that is not valid UTF-8. Null when it reads none. */
    scannedText(rel) {
      const f = file(rel);
      return !f || !isScanned(rel) ? null : f.text ?? (f.bytes.subarray(0, 4096).includes(0) ? null : plainBreaks(f.bytes.toString("utf8")));
    },
    kind() {
      if (!kind) {
        const facts = createProjectKind();
        for (const rel of project.files()) {
          const text = project.scannedText(rel);
          if (text !== null) facts.add(rel, text);
          cache.delete(rel); // a whole project does not stay in memory
        }
        kind = facts.finish();
      }
      return kind;
    },
  };
  return project;
}
