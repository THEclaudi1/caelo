// What a person or an agent sees of a change: the lines that change, with their numbers, and nothing else of the
// file. Values from the project are hidden in those lines too. It is for reading, not for patching.
import { clean } from "../rules.js";
import { lexJs, lexPy } from "./config-lex.js";
import { isIgnoreFile } from "./project.js";

const MASK = "[redacted]";
const MAX_LINE = 2000; // nobody can review a longer changed line, so such an edit is not offered

// The fixer names the secret it handles. These patterns also hide other values. Hiding too much only costs readability.
const PEM = /-----BEGIN [A-Z ]{0,40}PRIVATE KEY[A-Z ]{0,10}-----[\s\S]*?(?:-----END [A-Z ]{0,40}-----|$)/g;
const PREFIXED = /(?<![A-Za-z0-9_-])(?:[sr]k_(?:live|test)_|sk-|AKIA|ASIA|gh[opsur]_|github_pat_|glpat-|npm_|SG\.|xox[a-z]-|AIza|sb_secret_|whsec_|eyJ)[A-Za-z0-9_\-.+/=]{12,}/g;
const URL_PASSWORD = /(:\/\/[^\s:@/"'`]{0,200}:)[^\s@/"'`]{1,500}(?=@)/g;
const NAMED = /((?:secret|passw(?:or)?d|pwd|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|service[_-]?role)[\w-]{0,40}["'`\]]{0,2}\s{0,5}(?:=>|[:=])\s{0,5}(["'`]))[^"'`\n]{8,}(?=\2)/gi;
const LONG = /[A-Za-z0-9_+=-]{24,}/g;
const ENV_NAME = /(?:^|\/)(?:\.env[^/]*|[^/]*\.env)$/i;
const ENV_EXAMPLE = /(?:example|sample|template|dist|defaults?)$/i;

const random = (s) => /^[0-9a-f]{32,}$/i.test(s) || ((s.match(/\d/g) || []).length >= 3 && (s.match(/[A-Z]/g) || []).length >= 2 && /[a-z]/.test(s));
/** The mask keeps the line breaks of what it hides, so masked and raw lines stay in step. */
const hidden = (s) => MASK + s.replace(/[^\n]/g, "");

function envLine(line) {
  const m = /^(\s*(?:#\s*)?(?:export\s+)?[A-Za-z_][\w.]*\s*=\s*)\S/.exec(line);
  if (m) return m[1] + MASK;
  return !line.trim() || /^\s*(?:#|[A-Za-z_][\w.]*\s*=\s*$)/.test(line) ? line : MASK; // the rest of a quoted value
}

/** Returns mask(text, file): `secrets` are the raw values the fixers named. mask.cost is the work for one character. */
export function createMask(secrets) {
  const raw = new Set();
  for (const s of secrets) {
    if (typeof s !== "string" || !s.trim()) continue;
    raw.add(s).add(JSON.stringify(s).slice(1, -1));
    for (const line of s.split(/\r?\n|\\n/)) if (line.trim().length >= 8) raw.add(line.trim());
  }
  const named = [...raw].sort((a, b) => b.length - a.length);
  const mask = (text, file = "") => {
    let out = String(text);
    for (const s of named) out = out.split(s).join(hidden(s));
    out = out.replace(PEM, hidden).replace(PREFIXED, MASK).replace(URL_PASSWORD, `$1${MASK}`).replace(NAMED, `$1${MASK}`).replace(LONG, (s) => (random(s) ? MASK : s));
    return ENV_NAME.test(file) && !ENV_EXAMPLE.test(file) ? out.split("\n").map(envLine).join("\n") : out;
  };
  const seen = new Map();
  /** What may be shown of an original file. Many changes can share one file, so the answer is kept. */
  mask.original = (text, file) => {
    if (!seen.has(file)) seen.set(file, outline(text, file));
    return seen.get(file);
  };
  mask.cost = 30 + named.length;
  return mask;
}

// ---- Which characters of the project may be shown ------------------------------------------------
const X = "￿"; // stands for one hidden character
const hide = (s) => s.replace(/[^\r\n]/g, X);
const NUMBER = /(?<![\w$.])\d[\w.]+/g;
const NAME_PART = /^\s*(?:(?:[-*>]|#+)\s+|#)?(?:export\s+)?["']?[A-Za-z_][\w.-]{0,60}["']?\s*(?:=(?!=)|:(?!\/))\s*/;

/**
 * A text of the same length in which every value is hidden: in code the contents of strings, templates and regular
 * expressions, comments and numbers; in any other file everything except a name before "=" or ":".
 */
function outline(text, file) {
  if (isIgnoreFile(file)) return text;
  const js = /\.(?:[cm]?[jt]sx?|json)$/i.test(file);
  const lex = js ? lexJs(text) : /\.py$/i.test(file) ? lexPy(text) : null;
  if (!lex?.ok) {
    return text.replace(/[^\n]+/g, (line) => {
      const name = NAME_PART.exec(line)?.[0] ?? "";
      return /=\s*$/.test(name) && name.length >= line.trimEnd().length && !/^\s*(?:export\s+)?[A-Z][A-Z0-9_]*\s*=\s*$/.test(name) ? hide(line) : name + hide(line.slice(name.length));
    });
  }
  const out = lex.mask.split("");
  for (let i = 0; i < out.length; i++) if (out[i] !== text[i]) out[i] = X;
  for (const { start, end, quote } of lex.strings) {
    const inside = text.slice(start + quote.length, end - quote.length);
    // A property name in JSON is a name and not a value.
    const isName = /\.json$/i.test(file) && /^[\w.@$/-]{1,60}$/.test(inside) && /^\s*:/.test(text.slice(end, end + 20));
    for (let i = 0; i < inside.length; i++) if (!/[\r\n]/.test(inside[i])) out[start + quote.length + i] = isName ? inside[i] : X;
  }
  let shown = out.join("").replace(/￿[ \t￿]*￿/g, hide).replace(NUMBER, hide);
  if (/\.[jt]sx$/i.test(file)) shown = shown.replace(/(?<=>)[^<>{};=()]*[A-Za-z][^<>{};=()]*(?=<)/g, hide); // text between tags
  return shown;
}

/** What may be shown of the new text of an edit. All of it is the fix, except what it repeats from the project. */
function editOutline(before, original, e) {
  const old = before.slice(e.start, e.end);
  let head = 0;
  while (head < old.length && head < e.text.length && old[head] === e.text[head]) head++;
  let tail = 0;
  while (tail < old.length - head && tail < e.text.length - head && old.at(-1 - tail) === e.text.at(-1 - tail)) tail++;
  const repeats = (s) => {
    if (s.length < 3) return false;
    for (let at = before.indexOf(s); at !== -1; at = before.indexOf(s, at + 1)) if (original.slice(at, at + s.length).includes(X)) return true;
    return false;
  };
  const fix = e.text.slice(head, e.text.length - tail)
    .replace(/(["'`])((?:\\.|(?!\1)[^\\\n])*)\1/g, (all, q, inside) => (repeats(inside) ? q + hide(inside) + q : all))
    .replace(NUMBER, (n) => (repeats(n) ? hide(n) : n))
    .replace(/(=[ \t]*)([^\s"'`=;,(){}]+)(?=\s*$)/gm, (all, sign, value) => (repeats(value) ? sign + hide(value) : all));
  return original.slice(e.start, e.start + head) + fix + original.slice(e.end - tail, e.end);
}

// ---- The diff ------------------------------------------------------------------------------------
const lines = (text) => (text ? text.match(/[^\n]*\n|[^\n]+$/g) : []);
const bare = (line) => line.replace(/\r?\n$/, "");

/** Line blocks that differ: [{ from, removed, added }], with `from` the first old line (0-based) and the lines as shown. */
function blocks(before, original, edits) {
  const out = [];
  let i = 0;
  let line = 0;
  let counted = 0;
  while (i < edits.length) {
    const first = edits[i].start === 0 ? 0 : before.lastIndexOf("\n", edits[i].start - 1) + 1;
    let at = first;
    let text = "";
    let shown = "";
    let end;
    // Edits that share a line belong to one block.
    do {
      text += before.slice(at, edits[i].start) + edits[i].text;
      shown += original.slice(at, edits[i].start) + editOutline(before, original, edits[i]);
      at = edits[i].end;
      const nl = before.indexOf("\n", at);
      end = nl === -1 ? before.length : nl + 1;
      i++;
    } while (i < edits.length && (edits[i].start < end || (edits[i].start === end && before[end - 1] !== "\n")));
    text += before.slice(at, end);
    shown += original.slice(at, end);
    for (; counted < first; counted++) if (before[counted] === "\n") line++;
    const removed = lines(before.slice(first, end)), added = lines(text);
    const same = (a, b) => bare(removed.at(a)) === bare(added.at(b));
    let skip = 0;
    while (skip < removed.length && skip < added.length && same(skip, skip)) skip++;
    let tail = 0;
    while (tail < removed.length - skip && tail < added.length - skip && same(-1 - tail, -1 - tail)) tail++;
    out.push({ from: line + skip, removed: lines(original.slice(first, end)).slice(skip, removed.length - tail), added: lines(shown).slice(skip, added.length - tail) });
  }
  return out.filter((b) => b.removed.length || b.added.length);
}

/**
 * The changed lines of one file, as hunks without context. `before` is null for a new file; `edits` are sorted and do
 * not overlap. Null when a changed line is too long to show.
 */
export function unifiedDiff(file, before, after, edits, mask) {
  const changed = before === null ? [{ from: 0, removed: [], added: lines(after) }] : blocks(before, mask.original(before, file), edits);
  const name = clean(file);
  const out = [before === null ? "--- /dev/null" : `--- a/${name}`, `+++ b/${name}`];
  let tooLong = false;
  const show = (sign, list) => {
    if (!list.length) return;
    for (const line of mask(list.map(bare).join("\n").replace(/￿+/g, MASK), file).split("\n")) {
      const text = line.replace(/\t/g, "    ");
      if (text.length > MAX_LINE) tooLong = true;
      out.push(sign + clean(text, MAX_LINE * 6));
    }
  };
  let shift = 0; // new line number minus old line number
  for (const { from, removed, added } of changed) {
    const at = (start, count) => `${count ? start + 1 : start},${count}`;
    out.push(`@@ -${at(from, removed.length)} +${at(from + shift, added.length)} @@`);
    show("-", removed);
    show("+", added);
    shift += added.length - removed.length;
  }
  return tooLong ? null : out.join("\n");
}
