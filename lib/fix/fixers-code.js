// Fixers for AI code: time limits, cost arithmetic, rate limits and prompt caching. The contract is in
// docs/fix-all.md. Nothing here is ever tier "safe": each edit changes how the app behaves, so a person
// reads it first. Where the right edit is not certain the answer is `manual`, with the steps to take.
import { lineAt, memo, parsed } from "./code-text.js";
import { proposeTimeout } from "./code-timeout.js";
import { proposeCache, proposeRateLimit } from "./code-spend.js";

// ---- accounting.fallback-swallows-math ------------------------------------------------------------
// `??`, `||` and Python's `or` bind more loosely than `*` and `/` (ECMA-262 13.13, Python reference 6.17),
// so `tokens ?? 0 * price` is `tokens ?? (0 * price)`. The fix is brackets round the fallback.
const FALLBACK = /(\?\?|\|\||\bor\b)\s*0(?:\.0+)?(?=\s*([*/])(?![*/]))/g;
const PRICE = /pric|cost|rate|fee|usd|dollar|cents|per_?(?:m|k|1|token|unit|call|request)|mil\b|million|mtok|multiplier/i;
const COUNT = /tokens?|count|qty|quantity|units?\b|calls\b|requests\b|cache_?(?:write|read|creation)|seconds|minutes|chars|characters/i;
const isCount = (s) => COUNT.test(s) && !PRICE.test(s.replace(/per_?token\w*/gi, "price"));
const isPrice = (s) => PRICE.test(s);

const back = (mask, i) => { while (i > 0 && /\s/.test(mask[i - 1])) i--; return i; };
const skip = (mask, i) => { while (i < mask.length && /\s/.test(mask[i])) i++; return i; };

/** Start of the plain value that ends at `end` (a name with its properties, calls and indexes), or -1. */
function valueStart(c, end) {
  let i = end;
  for (;;) {
    while (c.open.has(i - 1) && c.mask[i - 1] !== "}") i = c.open.get(i - 1);
    const name = /[A-Za-z_$][\w$]*$/.exec(c.mask.slice(Math.max(0, i - 80), i));
    if (!name) return -1;
    i -= name[0].length;
    if (/[\w$]/.test(c.mask[i - 1] || " ")) return -1; // a name longer than the 80 characters read
    const dot = /(?:\?\.|\.)$/.exec(c.mask.slice(Math.max(0, i - 2), i));
    if (!dot) return i;
    i -= dot[0].length;
  }
}
/** End of the number, name or bracketed group that starts at `start`, or -1. */
function valueEnd(c, start) {
  const num = /^\d[\d_]*(?:\.\d+)?(?:e[+-]?\d+)?/i.exec(c.mask.slice(start, start + 40));
  if (num) return start + num[0].length;
  let i = start;
  if (c.mask[i] === "(") i = c.close.get(i) + 1;
  else {
    const name = /^[A-Za-z_$][\w$]*/.exec(c.mask.slice(i, i + 80));
    if (!name) return -1;
    i += name[0].length;
  }
  for (;;) {
    if (c.mask[i] === "(" || c.mask[i] === "[") { i = c.close.get(i) + 1; continue; }
    const prop = /^\??\.(?:[A-Za-z_$][\w$]*)?/.exec(c.mask.slice(i, i + 80));
    if (!prop) return i;
    i += prop[0].length;
  }
}

/** One `x ?? 0 * y` as { start, zero, left, right } when the intended grouping is certain, else null. */
function readFallback(c, m) {
  const [op, word] = [m[2], m[1]];
  const zero = m.index + m[0].length;
  // Left: one plain value, or several joined by the same operator (a ?? b ?? 0).
  let start = m.index;
  for (;;) {
    start = valueStart(c, back(c.mask, start));
    if (start === -1) return null;
    const prev = c.mask.slice(0, back(c.mask, start));
    if (!prev.endsWith(word) || (word === "or" && !/\bor$/.test(prev.slice(-3)))) break;
    start = prev.length - word.length;
  }
  const before = c.mask.slice(Math.max(0, start - 200), start).trimEnd();
  const opens = /(?:^|[([{,;]|=>|(?<![=!<>])=|\breturn|[\w$)\]"]\s*\+)$/.test(before) || (!c.python && /[?:]$/.test(before)) || (c.python && /:$/.test(before));
  if (!opens) return null;
  // Right: the whole run of * and / after the zero.
  const from = skip(c.mask, skip(c.mask, zero) + 1);
  let end = from;
  for (;;) {
    end = valueEnd(c, end);
    if (end === -1) return null;
    const next = skip(c.mask, end);
    if (!/^[*/](?![*/])/.test(c.mask.slice(next, next + 2))) break;
    end = skip(c.mask, next + 1);
  }
  const rest = c.mask.slice(end);
  if (!/^\s*(?:$|[)\]},;:]|\+(?!\+))/.test(rest) && !/^[ \t\r]*\n\s*[\w$@]/.test(rest)) return null;
  if (end - start > 400) return null;
  const left = c.text.slice(start, back(c.mask, m.index)).replace(/\s+/g, " ");
  const right = c.text.slice(from, end).replace(/\s+/g, " ");
  const numeric = /^[\d_.\s*/]+$/.test(right);
  if (!(isCount(left) && (isPrice(right) || numeric)) && !(isPrice(left) && isCount(right))) return null;
  return { start, zero, left, right, op, count: isCount(left) };
}

function proposeBrackets(ctx, finding) {
  const text = ctx.read(finding.file);
  if (text === null) return null;
  const python = /\.py$/i.test(finding.file);
  const c = parsed(ctx, finding.file);
  const byLine = c && memo(c, "fallbacks", () => {
    const out = new Map();
    for (const m of c.mask.matchAll(FALLBACK)) if (python || m[1] !== "or") out.set(lineAt(c, m.index), [...(out.get(lineAt(c, m.index)) || []).slice(0, 20), m]);
    return out;
  });
  const hits = byLine?.get(finding.line) || [];
  const read = hits.length > 20 ? [null] : hits.map((m) => readFallback(c, m));
  const title = "Put brackets round the fallback";
  if (!read.length || read.includes(null)) {
    return {
      tier: "manual", title, edits: [], secrets: [],
      why: "The multiplication applies only to the fallback 0, but this line does not show for certain which part was meant to be multiplied.",
      manual: [
        python ? "If the value should be multiplied, write (value or 0) * factor." : "If the value should be multiplied, write (value ?? 0) * factor.",
        "If the value is already a finished total, remove the multiplication after the 0 (it has no effect today).",
        "Check the result with a known value, for example 1,000 tokens at a price you can work out by hand.",
      ],
    };
  }
  const { left, right, op, count } = read[0];
  const [a, b] = count ? [1000, 0.002] : [0.002, 1000];
  const show = (n) => n.toLocaleString("en-US", { maximumFractionDigits: 6 });
  const example = op === "*"
    ? `if ${left} is ${show(a)} and ${right} comes to ${show(b)}, it gives ${show(a)} today and ${show(a * b)} with the brackets`
    : `if ${left} is ${show(a)}, it gives ${show(a)} today, with the division left out`;
  return {
    tier: "review", title, secrets: [],
    why: `The ${op === "*" ? "multiplication" : "division"} applies only to the fallback 0, so a real value is used as it is: ${example}.`,
    edits: read.flatMap((r) => [{ file: finding.file, start: r.start, end: r.start, text: "(" }, { file: finding.file, start: r.zero, end: r.zero, text: ")" }]),
    manual: ["Totals saved before this change were worked out the old way, so recalculate any you rely on."],
  };
}

export const fixers = [
  { id: "code-timeout", rules: ["ai-reliability.no-timeout"], propose: proposeTimeout },
  { id: "code-fallback-math", rules: ["accounting.fallback-swallows-math"], propose: proposeBrackets },
  { id: "code-rate-limit", rules: ["ai-spend.no-rate-limit"], propose: proposeRateLimit },
  { id: "code-prompt-cache", rules: ["ai-spend.no-prompt-cache"], propose: proposeCache },
];
