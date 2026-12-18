// Small offset-preserving lexers for JavaScript/TypeScript and Python. They answer one question: is this
// position inside a plain string, a template, a comment or code? They do not parse. Anything they cannot
// read for certain sets ok to false, and the fixers then make no edit.

const blankTo = (out, text, from, to) => { for (let i = from; i < to; i++) out[i] = text[i] === "\n" || text[i] === "\r" ? text[i] : " "; };

const MAX_NESTED = 50;

/**
 * { mask, code, strings, templates, ok }. `mask` and `code` have the length of `text`. In `mask`, comments,
 * string contents, templates and regular expressions are blanked, quotes stay. In `code`, only comments
 * are. `strings` holds { start, end, quote } for plain strings, quotes included, and `templates` the same
 * for outermost templates. Reading stops at the first thing that does not close, with ok false: going on
 * would mean guessing, and would read the rest of the file again for every such place.
 */
export function lexJs(text) {
  const out = text.split("");
  const code = text.split("");
  const strings = [];
  const templates = [];
  const done = (ok) => ({ mask: out.join(""), code: code.join(""), strings, templates, ok });
  // Skips a template from its opening backtick, including nested ${ } code. Returns the index after it, or -1.
  const template = (i, level = 0) => {
    if (level > MAX_NESTED) return -1;
    for (i++; i < text.length; i++) {
      if (text[i] === "\\") i++;
      else if (text[i] === "`") return i + 1;
      else if (text[i] === "$" && text[i + 1] === "{") {
        let depth = 1;
        for (i += 2; i < text.length && depth; i++) {
          const c = text[i];
          if (c === "{") depth++;
          else if (c === "}") depth--;
          else if (c === "`") { const e = template(i, level + 1); if (e === -1) return -1; i = e - 1; }
          else if (c === "/" && text[i + 1] === "/") { while (i < text.length && text[i] !== "\n") i++; }
          else if (c === "/" && text[i + 1] === "*") { const e = text.indexOf("*/", i + 2); if (e === -1) return -1; i = e + 1; }
          else if (c === '"' || c === "'") { for (i++; i < text.length && text[i] !== c; i++) if (text[i] === "\\") i++; }
        }
        i--;
      }
    }
    return -1;
  };
  let last = ""; // the last code character, which decides whether a slash divides or opens a regex
  let from = 0; // where the word that ends at `last` starts
  for (let i = 0; i < text.length;) {
    const c = text[i];
    if (c === "/" && text[i + 1] === "/" || (c === "#" && text[i + 1] === "!" && i === 0)) {
      let e = text.indexOf("\n", i);
      if (e === -1) e = text.length;
      blankTo(out, text, i, e);
      blankTo(code, text, i, e);
      i = e;
    } else if (c === "/" && text[i + 1] === "*") {
      const e = text.indexOf("*/", i + 2);
      if (e === -1) return done(false);
      blankTo(out, text, i, e + 2);
      blankTo(code, text, i, e + 2);
      i = e + 2;
    } else if (c === '"' || c === "'") {
      let e = i + 1;
      while (e < text.length && text[e] !== c && text[e] !== "\n") e += text[e] === "\\" ? (text[e + 1] === "\r" ? 3 : 2) : 1;
      if (text[e] !== c) return done(false);
      strings.push({ start: i, end: e + 1, quote: c });
      blankTo(out, text, i + 1, e);
      i = e + 1;
      last = c;
    } else if (c === "`") {
      const e = template(i);
      if (e === -1) return done(false);
      templates.push({ start: i, end: e });
      blankTo(out, text, i + 1, e - 1);
      i = e;
      last = "`";
    } else if (c === "/" && (!last || /[(,=:[!&|?{};+\-*%<>~^]/.test(last) || (/[a-z]/.test(last) && /^(?:return|typeof|case|in|of|do|else|void|delete|throw|new|await|yield)\s*$/.test(text.slice(from, Math.min(i, from + 20)))))) {
      let e = i + 1;
      let set = false;
      while (e < text.length && text[e] !== "\n" && (set || text[e] !== "/")) {
        if (text[e] === "\\") e++;
        else if (text[e] === "[") set = true;
        else if (text[e] === "]") set = false;
        e++;
      }
      if (text[e] !== "/") return done(false);
      blankTo(out, text, i + 1, e);
      i = e + 1;
      last = ")";
    } else {
      if (/[\w$]/.test(c) && !/[\w$]/.test(text[i - 1] || "")) from = i;
      if (!/\s/.test(c)) last = c;
      i++;
    }
  }
  return done(true);
}

/** The same for Python. A prefix (f, b, r) stays in the mask, right before the quote. */
export function lexPy(text) {
  const out = text.split("");
  const code = text.split("");
  const strings = [];
  const done = (ok) => ({ mask: out.join(""), code: code.join(""), strings, templates: [], ok });
  for (let i = 0; i < text.length;) {
    const c = text[i];
    if (c === "#") {
      let e = text.indexOf("\n", i);
      if (e === -1) e = text.length;
      blankTo(out, text, i, e);
      blankTo(code, text, i, e);
      i = e;
    } else if (c === '"' || c === "'") {
      const q = text[i + 1] === c && text[i + 2] === c ? c + c + c : c;
      let e = i + q.length;
      while (e < text.length && !text.startsWith(q, e) && (q.length === 3 || text[e] !== "\n")) e += text[e] === "\\" ? (text[e + 1] === "\r" ? 3 : 2) : 1;
      if (!text.startsWith(q, e)) return done(false);
      strings.push({ start: i, end: e + q.length, quote: q });
      blankTo(out, text, i + q.length, e);
      i = e + q.length;
    } else i++;
  }
  return done(true);
}

// Longer gaps do not occur in code that people write, and a fixed limit keeps every walk short.
const GAP = 2000;
/** The index of the first character from `i` on that is not white space, or the length. */
export function next(mask, i) {
  for (let n = 0; n < GAP && i < mask.length; n++, i++) if (!/\s/.test(mask[i])) return i;
  return mask.length;
}

export const eolOf = (text) => (/\r\n/.test(text || "") ? "\r\n" : "\n");
export const dirOf = (rel) => (rel.includes("/") ? rel.slice(0, rel.lastIndexOf("/")) : "");
export const inDir = (dir, name) => (dir ? `${dir}/${name}` : name);
/** The folder of a file and every folder above it, nearest first, down to the project root (""). */
export function upFrom(rel) {
  const out = [];
  for (let d = dirOf(rel); ; d = dirOf(d)) { out.push(d); if (!d) return out; }
}
/** An edit that adds whole lines at the end of a file, keeping its line endings and final-newline style. */
export function appendLines(file, text, lines) {
  const eol = eolOf(text);
  const body = lines.join(eol);
  const closed = !text || text.endsWith("\n");
  return { file, start: text.length, end: text.length, text: closed ? body + eol : eol + body };
}
/** One value per project context, computed once. The engine may call a fixer for every finding. */
export function perContext(build) {
  const seen = new WeakMap();
  return (ctx) => { if (!seen.has(ctx)) seen.set(ctx, build(ctx)); return seen.get(ctx); };
}
export const manualOnly = (title, why, steps) => ({ tier: "manual", title, why, edits: [], secrets: [], manual: steps });

const lexCache = perContext(() => new Map());
/** The lexed file with its text, kept per project. Null when it cannot be read. */
export function lexed(ctx, rel) {
  const cache = lexCache(ctx);
  if (!cache.has(rel)) {
    const text = ctx.read(rel);
    cache.set(rel, text === null ? null : Object.assign((/\.py$/i.test(rel) ? lexPy : lexJs)(text), { text }));
  }
  return cache.get(rel);
}
