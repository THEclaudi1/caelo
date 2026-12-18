// Reading JavaScript, TypeScript and Python as text, well enough to place an edit: which characters are
// code, which brackets match, where one argument ends. Anything that does not add up (a string that never
// closes, brackets that do not match) makes parse() return null, and the fixer then proposes no edit.

// A project is untrusted input. Files longer than this are not read (hand-written code is shorter), and
// nothing below may take time that grows with the square of a file's length: no pattern starts with an
// open-ended repeat, and whole-file lookups are indexed once.
export const MAX_CHARS = 300_000;
/** Thrown when code is too long or too tangled to check in full. The fixer then gives steps. */
export const TOO_COMPLEX = new Error("too complex to check");

const memos = new WeakMap();
/** make(), once for each ctx (or parsed file) and key. */
export function memo(owner, key, make) {
  let m = memos.get(owner);
  if (!m) memos.set(owner, (m = new Map()));
  if (!m.has(key)) m.set(key, make());
  return m.get(key);
}

const STR = '"'; // every character of a string literal becomes this in the mask
const REGEX_BEFORE = /(?:^|[(,=:[!&|?{;+\-*%>~^]|\b(?:return|typeof|case|in|of|delete|void|throw|new|else|do|yield|await))$/;
const PAIRS = { "(": ")", "[": "]", "{": "}" };

/** The text with strings turned into quote marks and comments into spaces, same length; or null. */
function maskJs(text) {
  const out = text.split("");
  const plain = text.split("");
  const blank = (from, to) => { for (let k = from; k < to; k++) if (text[k] !== "\n" && text[k] !== "\r") out[k] = plain[k] = " "; };
  const quote = (from, to) => out.fill(STR, from, to);
  const templates = []; // brace depth at each open ${
  let depth = 0;
  let last = ""; // the last few significant characters, to tell a regex from a division
  let i = 0;
  // Reads template text from i up to its closing backtick or the next ${.
  const template = () => {
    const from = i;
    for (; i < text.length; i++) {
      if (text[i] === "\\") i++;
      else if (text[i] === "`") { quote(from, ++i); last = STR; return true; }
      else if (text[i] === "$" && text[i + 1] === "{") {
        quote(from, i + 1);
        templates.push(depth++);
        i += 2;
        last = "{";
        return true;
      }
    }
    return false;
  };
  while (i < text.length) {
    const ch = text[i];
    if (ch === "/" && text[i + 1] === "/") {
      let end = text.indexOf("\n", i);
      if (end === -1) end = text.length;
      blank(i, end);
      i = end;
    } else if (ch === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      if (end === -1) return null;
      blank(i, end + 2);
      i = end + 2;
    } else if (ch === "'" || ch === '"') {
      const from = i++;
      while (i < text.length && text[i] !== ch && text[i] !== "\n") i += text[i] === "\\" ? (text[i + 1] === "\r" ? 3 : 2) : 1;
      if (text[i] !== ch) return null;
      quote(from, ++i);
      last = STR;
    } else if (ch === "`") {
      const from = i++;
      quote(from, i);
      if (!template()) return null;
    } else if (ch === "/" && REGEX_BEFORE.test(last)) {
      const from = i++;
      for (let set = false; i < text.length && (set || text[i] !== "/"); i++) {
        if (text[i] === "\n") return null;
        if (text[i] === "\\") i++;
        else if (text[i] === "[") set = true;
        else if (text[i] === "]") set = false;
      }
      quote(from, ++i);
      last = STR;
    } else {
      if (ch === "{") depth++;
      if (ch === "}") {
        depth--;
        if (templates.length && templates[templates.length - 1] === depth) {
          templates.pop();
          i++;
          if (!template()) return null;
          continue;
        }
      }
      if (!/\s/.test(ch)) last = (/[\w$]/.test(ch) && /\s/.test(text[i - 1] || " ") ? " " : last.slice(-10)) + ch;
      i++;
    }
  }
  return templates.length ? null : { mask: out.join(""), plain: plain.join("") };
}

function maskPy(text) {
  const out = text.split("");
  const plain = text.split("");
  for (let i = 0; i < text.length;) {
    const ch = text[i];
    if (ch === "#") {
      for (; i < text.length && text[i] !== "\n"; i++) if (text[i] !== "\r") out[i] = plain[i] = " ";
    } else if (ch === "'" || ch === '"') {
      const from = i;
      const q = text.startsWith(ch.repeat(3), i) ? ch.repeat(3) : ch;
      i += q.length;
      while (i < text.length && !text.startsWith(q, i)) {
        if (q.length === 1 && text[i] === "\n") return null;
        i += text[i] === "\\" ? (text[i + 1] === "\r" ? 3 : 2) : 1;
      }
      if (i >= text.length) return null;
      i += q.length;
      out.fill(STR, from, i);
    } else i++;
  }
  return { mask: out.join(""), plain: plain.join("") };
}

/**
 * { text, mask, plain, python, eol, close, open } or null. `plain` is the text without its comments;
 * `close` maps an opening bracket's offset to its closing one and `open` the reverse.
 */
export function parse(text, python) {
  const m = typeof text === "string" && text.length <= MAX_CHARS ? (python ? maskPy(text) : maskJs(text)) : null;
  if (!m) return null;
  const close = new Map();
  const open = new Map();
  const parent = new Map(); // an opening bracket's offset -> the one around it, or -1
  const brackets = [];
  const stack = [];
  for (let i = 0; i < m.mask.length; i++) {
    const ch = m.mask[i];
    if (PAIRS[ch]) {
      parent.set(i, stack.length ? stack[stack.length - 1] : -1);
      stack.push(i);
      brackets.push(i);
    } else if (ch === ")" || ch === "]" || ch === "}") {
      brackets.push(i);
      const o = stack.pop();
      if (o === undefined || PAIRS[m.mask[o]] !== ch) return null;
      close.set(o, i);
      open.set(i, o);
    }
  }
  return stack.length ? null : { text, ...m, python, eol: text.includes("\r\n") ? "\r\n" : "\n", close, open, parent, brackets };
}
const latest = new WeakMap();
/** parse() of a project file. The last one is kept, because the findings of one file come together. */
export function parsed(ctx, file) {
  if (latest.get(ctx)?.file !== file) latest.set(ctx, { file, c: parse(ctx.read(file), /\.py$/i.test(file)) });
  return latest.get(ctx).c;
}

/** How many of the sorted offsets in `list` are below `index`. */
function below(list, index) {
  let lo = 0;
  for (let hi = list.length; lo < hi;) {
    const mid = (lo + hi) >> 1;
    if (list[mid] < index) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}
/** Line number (from 1) of an offset in a parsed file. */
export const lineAt = (c, index) => 1 + below(memo(c, "lines", () => {
  const out = [];
  for (let i = c.text.indexOf("\n"); i !== -1; i = c.text.indexOf("\n", i + 1)) out.push(i);
  return out;
}), index);
const lineStart = (text, index) => text.lastIndexOf("\n", index - 1) + 1;
const trimEnd = (mask, from, to) => { while (to > from && /\s/.test(mask[to - 1])) to--; return to; };
const trimStart = (mask, from, to) => { while (from < to && /\s/.test(mask[from])) from++; return from; };

/** The comma-separated items inside the bracket at `open`: [{ start, end }], trimmed, comments left out. */
export function items(c, open) {
  const end = c.close.get(open);
  const out = [];
  let from = open + 1;
  for (let i = open + 1; i <= end; i++) {
    if (i < end && c.close.has(i)) i = c.close.get(i);
    else if (i === end || c.mask[i] === ",") {
      const start = trimStart(c.mask, from, i);
      if (start < i) out.push({ start, end: trimEnd(c.mask, start, i) });
      from = i + 1;
    }
  }
  return out;
}

/** The items of an object literal as { key, start, end, value } (value: { start, end } or null for shorthand). */
export function props(c, open) {
  return items(c, open).map(({ start, end }) => {
    const src = c.text.slice(start, end);
    if (src.startsWith("...")) return { key: "...", start, end, value: null };
    const m = /^(['"]?)([\w$-]+)\1\s*(:?)/.exec(src);
    if (!m) return { key: "[", start, end, value: null };
    return { key: m[2], start, end, value: m[3] ? { start: trimStart(c.mask, start + m[0].length, end), end } : null };
  });
}

/** Python call arguments as { key, start, end, value }: key is "" for a positional one, "**" for unpacking. */
export function kwargs(c, open) {
  return items(c, open).map(({ start, end }) => {
    if (c.mask[start] === "*") return { key: "**", start, end, value: null };
    const m = /^([A-Za-z_]\w*)\s*=(?!=)\s*/.exec(c.mask.slice(start, end));
    return m ? { key: m[1], start, end, value: { start: start + m[0].length, end } } : { key: "", start, end, value: { start, end } };
  });
}

/** True when the range is exactly one object literal. */
export const isObject = (c, r) => c.mask[r.start] === "{" && c.close.get(r.start) === r.end - 1;

/**
 * Edits that add one more item to the bracket at `open`, in the layout the code already uses: on its own
 * line when the closing bracket has one, else after the last item. Null when only a comment is inside.
 */
export function addItem(c, file, open, text) {
  const end = c.close.get(open);
  const list = items(c, open);
  if (!list.length) {
    if (c.text.slice(open + 1, end).trim()) return null;
    return [{ file, start: open + 1, end, text: c.mask[open] === "{" ? ` ${text} ` : text }];
  }
  const last = list[list.length - 1];
  const comma = c.mask[trimStart(c.mask, last.end, end)] === ",";
  const endLine = lineStart(c.text, end);
  if (endLine > last.end && !c.text.slice(endLine, end).trim()) {
    const indent = /^[ \t]*/.exec(c.text.slice(lineStart(c.text, last.start)))[0];
    const line = { file, start: endLine, end: endLine, text: `${indent}${text}${comma ? "," : ""}${c.eol}` };
    return comma ? [line] : [{ file, start: last.end, end: last.end, text: "," }, line];
  }
  return [{ file, start: last.end, end: last.end, text: `, ${text}` }];
}

/** Offset of the innermost bracket around `index`, or -1. */
export function enclosing(c, index) {
  const before = c.brackets[below(c.brackets, index) - 1];
  if (before === undefined) return -1;
  return c.close.has(before) ? before : c.parent.get(c.open.get(before));
}

const GROUP_WORD = /(?:^|[^\w$.])(?:if|while|for|switch|return|await|and|or|not|in|is|else|yield|typeof|void|elif|assert|with|print)$/;
/**
 * The name of the call that the expression at `index` is handed to as an argument (also inside an object
 * or list argument), or null. A function body, a parameter's default value or a callback ends the search.
 */
export function passedTo(c, index) {
  for (let at = index, depth = 0; ; depth++) {
    if (depth > 60) throw TOO_COMPLEX;
    const open = enclosing(c, at);
    if (open === -1) return null;
    const before = c.mask.slice(Math.max(0, open - 120), open).trimEnd();
    // Between the last comma and here: a callback builds the value itself.
    if (/=>|\blambda\b/.test(c.mask.slice(Math.max(open + 1, at - 2000), at).split(",").pop())) return null;
    if (c.mask[open] === "{" && !c.python && !/(?:[(,:=[?|&]|\breturn)$/.test(before)) return null; // a block
    if (c.mask[open] === "(") {
      const after = c.mask.slice(c.close.get(open) + 1, c.close.get(open) + 2000).trimStart();
      if (/\b(?:def|function)\s*[\w$]*$/.test(before) || (!c.python && /^(?:=>|\{)/.test(after))) return null; // parameters
      if (/[\w$)\]>]$/.test(before) && !GROUP_WORD.test(before)) return /([\w$.]*)$/.exec(before)[1] || "a function";
    }
    at = open;
  }
}

/** Local names a JavaScript file binds to a package: name -> { module, imported }. */
export function jsImports(c) {
  const out = new Map();
  const named = (list, sep, module) => {
    for (const part of list.split(",")) {
      const [a, b] = part.trim().replace(/^type\s+/, "").split(sep).map((s) => s.trim());
      if (a) out.set(b || a, { module, imported: a, type: /^\s*type\s/.test(part) });
    }
  };
  for (const m of c.plain.matchAll(/(?<![\w$.])import\s+(type\s+)?([\w$*{][^;'"()]{0,3000}?)(?<![\w$])from\s*['"]([^'"\n]{1,300})['"]/g)) {
    if (c.mask[m.index] !== "i" || m[1]) continue;
    const braces = /\{([^}]*)\}/.exec(m[2]);
    if (braces) named(braces[1], /\s+as\s+/, m[3]);
    for (const part of m[2].replace(/\{[^}]*\}/, "").split(",")) {
      const p = part.trim();
      if (p.startsWith("*")) out.set(p.replace(/^\*\s*as\s+/, ""), { module: m[3], imported: "*" });
      else if (p) out.set(p, { module: m[3], imported: "default" });
    }
  }
  for (const m of c.plain.matchAll(/\b(?:const|let|var)\s+(?:([\w$]+)|\{([^}]{0,3000})\})\s*=\s*(?:\(\s*)?(?:require|await\s+import)\(\s*['"]([^'"\n]{1,300})['"]\s*\)(?:\s*\))?(?:\.([\w$]+))?/g)) {
    if (!/[clv]/.test(c.mask[m.index])) continue;
    if (m[1]) out.set(m[1], { module: m[3], imported: m[4] || "default" });
    else named(m[2], /\s*:\s*/, m[3]);
  }
  return out;
}

/** Local names a Python file binds with `import` and `from ... import`: name -> { module, imported }. */
export function pyImports(c) {
  const out = new Map();
  for (const m of c.mask.matchAll(/^[ \t]*from\s+([\w.]+)\s+import\s+(?:\(([^)]{0,5000})\)|([^\n;]+))/gm)) {
    for (const part of (m[2] || m[3]).split(",")) {
      const [a, b] = part.trim().split(/\s+as\s+/);
      if (a) out.set((b || a).trim(), { module: m[1], imported: a.trim() });
    }
  }
  for (const m of c.mask.matchAll(/^[ \t]*import\s+([^\n;]+)/gm)) {
    for (const part of m[1].split(",")) {
      const [a, b] = part.trim().split(/\s+as\s+/);
      if (a) out.set((b || a.split(".")[0]).trim(), { module: a.trim(), imported: "*" });
    }
  }
  return out;
}

const escapeRe = (s) => s.replace(/[$.*+?^{}()|[\]\\]/g, "\\$&");
/** Offsets where `name` stands as a word in code. */
export const uses = (c, name) => [...c.mask.matchAll(new RegExp(`(?<![\\w$])${escapeRe(name)}(?![\\w$])`, "g"))].map((m) => m.index);

/** The word that ends at `end` (white space skipped) as [start, end], or null. */
function wordBefore(mask, end) {
  const to = trimEnd(mask, Math.max(0, end - 200), end);
  let from = to;
  while (from > 0 && to - from < 100 && /[\w$]/.test(mask[from - 1])) from--;
  return from < to && !/\d/.test(mask[from]) ? [from, to] : null;
}
class Assignment {
  constructor(c, at, start, word) { Object.assign(this, { c, at, start, word }); }
  /** The end of the statement's first expression, worked out when asked for. */
  get end() {
    return (this.to ??= (() => {
      const { c, start } = this;
      let i = start;
      while (i < c.mask.length && !/[;,)\]}\n]/.test(c.mask[i])) i = (c.close.get(i) ?? i) + 1;
      return trimEnd(c.mask, start, i);
    })());
  }
}
/** Every `name = <value>` in the file, also with a type after the name: [{ at, start, end, word }]. */
export function assignments(c, name) {
  return memo(c, "assignments", () => {
    const out = new Map();
    for (const { index } of c.mask.matchAll(/(?<![=!<>+\-*/%&|^?~:@])=(?![=>])/g)) {
      const start = trimStart(c.mask, index + 1, c.mask.length);
      const add = (word) => {
        if (!word) return;
        const key = wordBefore(c.mask, word[0]);
        const kind = key && key[1] < word[0] ? c.mask.slice(...key) : "";
        const declared = /^(?:const|let|var)$/.test(kind);
        const id = c.mask.slice(...word);
        if (!out.has(id)) out.set(id, []);
        out.get(id).push(new Assignment(c, declared ? key[0] : word[0], start, declared ? kind : ""));
      };
      add(wordBefore(c.mask, index));
      for (let i = index - 1; i > 0 && i >= index - 61 && !/[=\n;(){}]/.test(c.mask[i]); i--) if (c.mask[i] === ":" && i < index - 1) add(wordBefore(c.mask, i));
    }
    return out;
  }).get(name) || [];
}
/** True when the file gives an imported name another meaning somewhere. */
export function rebound(c, name) {
  const own = assignments(c, name).filter((a) => !/^\(?\s*(?:require|await\s+import)\s*\(/.test(c.mask.slice(a.start, a.start + 40)));
  return own.length > 0 || new RegExp(`\\b(?:class|def|function)\\s+${escapeRe(name)}(?![\\w$])`).test(c.mask);
}

/** The source of an expression plus the values of the names in it (two steps), for looking up a web address. */
export function resolved(c, r) {
  if (r.end - r.start > 40_000) throw TOO_COMPLEX; // nested calls would each read the same text again
  let all = c.plain.slice(r.start, r.end);
  let names = c.mask.slice(r.start, r.end);
  const seen = new Set();
  for (let step = 0; step < 2; step++) {
    let next = "";
    for (const [name] of names.matchAll(/[A-Za-z_$][\w$]*/g)) {
      if (seen.has(name)) continue;
      seen.add(name);
      if (seen.size > 300) throw TOO_COMPLEX;
      for (const a of assignments(c, name).slice(0, 5)) {
        all += " " + c.plain.slice(a.start, Math.min(a.end, a.start + 600));
        next += " " + c.mask.slice(a.start, Math.min(a.end, a.start + 600));
      }
    }
    names = next;
  }
  return all;
}
