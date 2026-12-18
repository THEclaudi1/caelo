// Numbers that come out wrong while nothing crashes: LLM token accounting and eval scoring.
// Read-only pattern checks over source text, like every other Caelo rule. Executes nothing.
//
// The token rules are a port of cachecheck 0.2.0 (the same author), whose rules were measured
// against the real merged fixes in Pipecat, LiveKit Agents, Haystack and mcp-use. The eval and
// pricing rules come from the same corpus of reproduced defects (the "wrong numbers" field guide).
//
// Two passes, like the candidate rules: scanAccountingFile runs every rule over one file and keeps a
// few facts about it (does it send prompt caching, does it do arithmetic with a cache counter);
// finishAccounting then drops the findings the project as a whole rules out. A cache-token total is
// only wrong where prompt caching is on, and only where no other file folds the cache counters in.
// Every rule runs in its own try/catch, so one rule throwing on one file never stops the others.

const CODE_FILE = /\.(?:py|[cm]?[jt]sx?|go|rb|java|kt)$/i;
// Fixtures build usage objects and fake scores; they bill and grade nobody. Smoke scripts, docs and
// benchmark suites neither (the binding labelling bar counts them FALSE).
const TEST_PATH = /(?:^|\/)(?:tests?|__tests__|spec|fixtures?|mocks?|examples?|demos?|samples?|e2e|testdata|docs?|benchmarks?)\/|(?:^|\/)(?:test_[^/]*|conftest)\.py$|_test\.(?:py|go)$|\.(?:test|spec|e2e)\.[cm]?[jt]sx?$|(?:^|\/)(?:test[-_][^/]*|[^/]*[-_.]smoke(?:[-_.][^/]*)?)\.(?:[cm]?[jt]sx?|py)$/i;

// The cache counters under every name seen in the wild: the API fields, the names code parks them
// in, and the provider-neutral names of gateways (cached_input_tokens, cachedInputTokens).
const CACHE_READ = /cache_read_input_tokens|cacheReadInputTokens/i;
const CACHE_READ_LOOSE = /\bcache_?read\w*|\bcacheRead\w*|\bcached_?(?:input_?|prompt_?)?tokens?\b|\bcached(?:Input|Prompt)\w*/i;
// Bedrock spells cache creation "write".
const CACHE_READ_NAMED = /\bcache_?read\w*|\bcacheRead\w*/i;
const ESTIMATE = /estimat/i;
const NORMALISED_USAGE = /inputTokenDetails|input_token_details|noCacheTokens|cachedInputTokens|cached_input_tokens/;
// The Vercel AI SDK. From version 6 its usage.inputTokens is gross: cache reads and writes are inside it,
// broken out under inputTokenDetails (noCacheTokens, cacheReadTokens). Code adding it to outputTokens is
// right there, wherever the model runs. Version 6 is known from package.json or from that breakdown.
const IMPORTS_AI_SDK = /\bfrom\s*["'](?:ai|@ai-sdk\/[\w-]+)["']|\brequire\(\s*["'](?:ai|@ai-sdk\/[\w-]+)["']\s*\)/;
const AI_SDK_GROSS_USAGE = /\binputTokenDetails\b|\bnoCacheTokens\b/;
// Findings from rules that assume Anthropic's net input count.
const NET_INPUT_RULES = new Set(["accounting.cache-blind-total", "accounting.cache-read-never-read", "accounting.total-excludes-cache", "accounting.net-input-as-gross"]);

/**
 * What a package.json says about AI SDK usage: "gross" (6 or later), "net" (4 or earlier: Anthropic's cache
 * reads come on top of promptTokens) or "" (version 5, or no version given: not established either way).
 */
function aiSdkManifest(text) {
  let pkg, net = false;
  try { pkg = JSON.parse(text); } catch { return ""; }
  for (const k of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) {
    const v = pkg?.[k]?.ai;
    if (typeof v !== "string") continue;
    if (/^(?:latest|beta|canary|next)$/i.test(v.trim())) return "gross";
    const major = /(\d+)/.exec(v);
    if (!major || /^(?:workspace|catalog|link|file):/i.test(v)) continue;
    if (Number(major[1]) >= 6) return "gross";
    if (Number(major[1]) <= 4) net = true;
  }
  return net ? "net" : "";
}
const CACHE_WRITE = /cache_creation_input_tokens|cacheCreationInputTokens|cache_write_input_tokens|cacheWriteInputTokens/i;
const CACHE_WRITE_LOOSE = /\bcache_?(?:write|creation)\w*|\bcache(?:Write|Creation)\w*/i;
const CACHE_COUNTER = new RegExp(`(?:${CACHE_READ_LOOSE.source})|(?:${CACHE_WRITE_LOOSE.source})`, "i");

// Prompt caching that is really on: Anthropic and Bedrock breakpoints, with the AI SDK's spelling.
// Supabase's upload option `cacheControl: "3600"` and HTTP Cache-Control headers are not this.
export const SENDS_PROMPT_CACHE = /\bcache_?control["']?\s*\]?\s*[:=]\s*(?:\{[^}]{0,160}?ephemeral|[\w.]*(?:ephemeral|EPHEMERAL|CACHE_CONTROL|CACHE_BREAKPOINT))|\bcachePoint["']?\s*[:=]\s*\{/i;

const ACC = String.raw`(?:[A-Za-z_]\w*\s*(?:\.\s*|\?\.\s*|\[\s*['"]?\w+['"]?\s*\]\s*))*`;
const sum = (a, b) => new RegExp(a + String.raw`\s*\+\s*` + ACC + b);
const SUMS = [
  sum("input_tokens", "output_tokens"), sum("output_tokens", "input_tokens"),
  sum("prompt_tokens", "completion_tokens"), sum("completion_tokens", "prompt_tokens"),
  sum("inputTokens", "outputTokens"), sum("outputTokens", "inputTokens"),
  sum("promptTokens", "completionTokens"),
];
const ANTHROPIC_HINT = /anthropic|claude-[0-9a-z]|bedrock|input_tokens|inputTokens/i;
const ANTHROPIC_NAMED = /anthropic|claude|bedrock/i;
// OpenAI usage is gross: prompt_tokens and the Responses API's input_tokens already hold the cached
// tokens. Code on that path is right to add input and output.
const OPENAI_PATH = /prompt_tokens_details|promptTokensDetails|input_tokens_details|inputTokensDetails|\bresponses\.(?:create|stream|parse)\s*\(|\/v1\/responses|chat\.completions|ChatCompletion|\bopenai\b|OpenAI/;
const NET_TO_GROSS = /(?:prompt_tokens|promptTokens)['"]?\s*\]?\s*=\s*(?!=)([^\n;]{0,200})/g;
const NET_FIELD = /input_tokens|inputTokens/;
const NET_AS_CONTAINER = /(?:input_tokens|inputTokens)\s*(?:\.\s*get\s*\(|\[)/;
// Dict keys too: crewAI wrote `"total_tokens": input_tokens + output_tokens`.
const TOTAL_LHS = /\b(?:total_tokens|totalTokens|total_token_count|totalTokenCount)['"]?\s*[=:]\s*(?!=)/g;
const OUTPUT_FIELD = /output_tokens|outputTokens|completion_tokens|completionTokens/i;
const INPUT_FIELD = /^(?:input_tokens|inputTokens|prompt_tokens|promptTokens)$/i;
const INPUT_FIELD_ANY = /input_tokens|inputTokens|prompt_tokens|promptTokens/i;
const READS_INPUT = /input_tokens|inputTokens/;
// Arithmetic on the input count: an operator right next to it.
const USES_ARITHMETICALLY = /\b(?:input_tokens|inputTokens)\s*\)?\s*[-+*/](?![=+])|[-+*/]\s*(?:[\w.?]*\.)?(?:input_tokens|inputTokens)\b/;
const CACHEISH = /cache/i;
// A line that only prints: a log, a debug print, a formatted message. It derives no number.
const DISPLAY_ONLY = /\b(?:console|logger|logging|log|debugLog\w*|fmt|System\.out)\s*\.\s*\w+\s*\(|\b(?:print|printf|println|puts|debugLog\w*|log(?:Debug|Info|Warn)?)\s*\(/;

/** Blank comments and docstrings, keeping offsets and line numbers. They name fields without computing. */
function stripNoise(text, rel) {
  const blank = (m) => m.replace(/[^\n]/g, " ");
  let t = text.replace(/\/\*[\s\S]*?\*\//g, blank).replace(/^[ \t]*(?:\/\/|#).*$/gm, blank);
  if (/\.py$/i.test(rel)) t = t.replace(/("""|''')[\s\S]*?\1/g, blank);
  return t;
}

/** The right-hand side from `start` to the end of its bracketed expression. */
function expressionAfter(text, start, limit = 800) {
  let depth = 0, out = "";
  for (const ch of text.slice(start, start + limit)) {
    if ("([{".includes(ch)) depth++;
    else if (")]}".includes(ch)) { if (depth === 0) break; depth--; }
    else if (depth === 0 && (ch === "," || ch === ";" || ch === "\n")) break;
    out += ch;
  }
  return out;
}

/** The arguments of a call whose "(" ends just before `start`, up to its matching ")". */
function argsAfter(text, start, limit = 2000) {
  let depth = 0;
  for (let i = start; i < Math.min(text.length, start + limit); i++) {
    const ch = text[i];
    if ("([{".includes(ch)) depth++;
    else if (")]}".includes(ch)) { if (depth === 0) return text.slice(start, i); depth--; }
  }
  return text.slice(start, start + limit);
}

function foldsCacheIn(code, name) {
  const re = new RegExp(String.raw`\b${name}\s*(?:[-+*]?=)\s*(?!=)`, "g");
  for (const m of code.matchAll(re)) if (CACHEISH.test(expressionAfter(code, m.index + m[0].length))) return true;
  return false;
}

function near(text, offset, radius = 8) {
  const lines = text.split("\n");
  const i = text.slice(0, offset).split("\n").length - 1;
  return lines.slice(Math.max(0, i - radius), i + radius + 1).join("\n");
}

const lineAt = (text, index) => text.slice(0, index).split("\n").length;
const lineText = (text, index) => text.slice(text.lastIndexOf("\n", index - 1) + 1, (text.indexOf("\n", index) + 1 || text.length + 1) - 1);
// Quoted text can hold a key or customer data, so a finding shows code with its string literals blanked.
// Only a token field name stays readable. An unclosed quote blanks the rest.
const hideStrings = (s) => s.replace(/(["'`])((?:\\[\s\S]|(?!\1)[^\\])*)(\1|$)/g, (m, q, body, end) => (end && /^[a-z_]*tokens?(?:_[a-z]+)*$/i.test(body) ? m : `${q}...${q}`));
const snippet = (s) => hideStrings(s.slice(0, 4000)).replace(/\s+/g, " ").trim().slice(0, 120);
// String literals blanked, so a quoted "+" or a field name in a message does not count as arithmetic.
const unquote = (line) => line.replace(/(["'`])(?:\\.|(?!\1)[^\\\n])*\1/g, '""');
// The same, but a quoted field name stays: getattr(u, "cache_read_input_tokens", 0) reads the counter.
const unquoteKeepNames = (line) => line.replace(/(["'`])((?:\\.|(?!\1)[^\\\n])*)\1/g, (m, q, body) => (/^\w+$/.test(body) ? body : '""'));

/** True when some line, outside a log call, does arithmetic with a cache counter (folds or prices it). */
function doesCacheMath(code) {
  return code.split("\n").some((line) => {
    if (!CACHE_COUNTER.test(line) || DISPLAY_ONLY.test(line)) return false;
    const bare = unquoteKeepNames(line);
    for (const m of bare.matchAll(new RegExp(CACHE_COUNTER.source, "gi"))) {
      const before = bare.slice(Math.max(0, m.index - 40), m.index), after = bare.slice(m.index + m[0].length, m.index + m[0].length + 40);
      // An operator, then only a call chain (`+ int(getattr(u, `) before the counter, or right after it.
      if (/(?:[-+*/]|[-+]=)\s*[\w.?([\]'", ]*$/.test(before) || /^[\w.?)\]'"]*\s*(?:,\s*[\w.'"]+\s*)?\)*\s*[-+*/](?![+-])/.test(after)) return true;
    }
    return false;
  });
}

/** True when the window around `offset` is on an OpenAI-shaped path and names no Anthropic or Bedrock. */
function openaiPathAt(code, offset) {
  const ctx = near(code, offset, 15);
  return OPENAI_PATH.test(ctx) && !ANTHROPIC_NAMED.test(ctx);
}

// ---- Which functions a project uses, and which files count net input --------------------------------
// Anthropic's own API: input_tokens leaves out cache reads and writes (its SDK documents total input as
// input_tokens + cache_creation_input_tokens + cache_read_input_tokens). No other source is assumed net:
// OpenAI, Gemini and AI SDK 6+ counts are gross, and Bedrock Converse is not established either way.
const NATIVE_ANTHROPIC = /["']@anthropic-ai\/(?:sdk|bedrock-sdk|vertex-sdk)["']|^[ \t]*(?:from|import)[ \t]+anthropic\b|api\.anthropic\.com|anthropic-version/m;
// Usage whose input count holds the cached tokens, with the cached part reported beside it.
const GROSS_USAGE = /prompt_tokens_details|promptTokensDetails|prompt_cache_hit_tokens|\bcached_tokens\b|cachedContentTokenCount/;
// Files that can import a function though no rule reads them.
const IMPORTING_FILE = /\.(?:vue|svelte|astro|mdx)$/i;
const FRAMEWORK_CALLED = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|handler|main|loader|action|middleware|load|setup|run|execute|handle|call|invoke|lifespan|startup|shutdown|fetch|scheduled|queue|email|get(?:ServerSide|Static)\w+|generate(?:Metadata|StaticParams)|on[_A-Z]\w*|[A-Z]\w*)$/;
const MAX_REFS = 20000;
/** A name as a 32-bit number: facts outlive the file's text, and a substring would keep all of it in memory. */
function nameId(name) {
  let h = 2166136261;
  for (let i = 0; i < name.length; i++) h = Math.imul(h ^ name.charCodeAt(i), 16777619);
  return h >>> 0;
}

/** Names this file takes from elsewhere: imported, or reached through an object or module. A re-export is not a use. */
function referencedNames(code) {
  const ids = new Set();
  const list = (s) => { for (const part of s.split(",")) { const n = /^\s*(?:type\s+)?([A-Za-z_$][\w$]*)/.exec(part); if (n) ids.add(nameId(n[1])); } };
  for (const m of code.matchAll(/\bimport\s+(?:type\s+)?(?:[\w$]+\s*,\s*)?\{([^{}]*)\}|\b(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*(?:await\s+)?(?:require|import)\s*\(|^[ \t]*from[ \t]+[\w.]+[ \t]+import[ \t]+(?:\(([^()]*)\)|([^\n(]+))/gm)) list(m[1] ?? m[2] ?? m[3] ?? m[4] ?? "");
  for (const m of code.matchAll(/\bexport\s*\{([^{}]*)\}\s*from\b/g)) list(m[1].split(",").filter((x) => /\sas\s/.test(x)).join(","));
  for (const m of code.matchAll(/\.\s*([A-Za-z_$][\w$]*)\s*(?=[(,)\]};])/g)) {
    if (ids.size >= MAX_REFS) return null;
    ids.add(nameId(m[1]));
  }
  return ids;
}
const IMPORTS_LOCAL = /\b(?:from|import|require)\s*\(?\s*["'](?:\.{1,2}\/|[@~#]\/)|^[ \t]*from[ \t]+\./m;
/** The last part of each Python module this file imports: local when the project has a file of that name. */
const pythonModules = (code) => [...code.matchAll(/^[ \t]*(?:from|import)[ \t]+(?:\w+\.)*(\w+)/gm)].slice(0, 500).map((m) => nameId(m[1]));

/** Top-level functions of a JavaScript or Python file, each up to the next top-level statement. */
function topLevelFunctions(code, rel) {
  const python = /\.py$/i.test(rel);
  if (!python && !/\.[cm]?[jt]sx?$/i.test(rel)) return [];
  const starts = [...code.matchAll(/^[A-Za-z_$@(\["'`{]/gm)].map((m) => m.index);
  const out = [];
  const decl = python ? /^(?:async[ \t]+)?def[ \t]+(\w+)/ : /^(?:export\s+)?(?:(default)\s+)?(?:async\s+)?function\s*\*?\s*([\w$]+)|^(?:export\s+)?(?:const|let|var)\s+([\w$]+)[^=\n]*=\s*(?:async\s*)?(?:function\b|\([^;]{0,600}?=>|[\w$]+\s*=>)/;
  starts.forEach((start, i) => {
    const end = starts[i + 1] ?? code.length;
    const m = decl.exec(code.slice(start, Math.min(end, start + 1200)));
    if (!m) return;
    const decorated = python && i > 0 && code[starts[i - 1]] === "@";
    const name = python ? m[1] : m[2] || m[3];
    out.push({ name, start, end, live: decorated || Boolean(!python && m[1]) || FRAMEWORK_CALLED.test(name) });
  });
  return out;
}

/**
 * Who must be used elsewhere for the code at `index` to run: null when it runs anyway (module level, a class,
 * a framework entry, or called from one), else the ids of the top-level functions that lead to it.
 */
function entriesTo(code, fns, index) {
  const at = (i) => fns.find((f) => f.start <= i && i < f.end);
  const first = at(index);
  if (!first) return null;
  if (first.entries === undefined) first.entries = callersOf(code, at, first);
  return first.entries;
}
function callersOf(code, at, first) {
  // Listing a function as an export is not a use, unless it goes out under another name we could not follow.
  const uses = code.replace(/\bexport\s*\{[^{}]*\}|\bmodule\.exports\s*=\s*\{[^{}]*\}/g, (m) => (/\bas\b|:/.test(m) ? m : m.replace(/[^\n]/g, " ")));
  const seen = new Set([first]);
  for (const fn of seen) {
    if (fn.live || seen.size > 100) return null;
    for (const m of uses.matchAll(new RegExp(String.raw`(?<![\w$])${fn.name.replace(/\$/g, "\\$")}(?![\w$])`, "g"))) {
      if (m.index >= fn.start && m.index < fn.end) continue;
      const caller = at(m.index);
      if (!caller) return null;
      seen.add(caller);
    }
  }
  return [...seen].map((f) => nameId(f.name));
}

const CACHE_FIX = "Count cache_read_input_tokens and cache_creation_input_tokens alongside input_tokens: on Anthropic the input count is net of the prompt cache, and the cache counters are billed on top. Test it with a usage object like input_tokens=100, cache_read_input_tokens=2000 and assert the total is 2,150 tokens, not 150.";
const BASE = { severity: "medium", confidence: "likely", category: "accounting", fix: CACHE_FIX };

/** What the token rules need to know about one file. */
function tokenFacts(raw, code) {
  const hasRead = CACHE_READ.test(code) || CACHE_READ_LOOSE.test(code);
  return {
    // Normalised usage (the AI SDK's inputTokenDetails, gateways' cached_input_tokens) reports a gross
    // input with the cache as a breakdown, like OpenAI, so the Anthropic net-input rules do not apply.
    anthropic: ANTHROPIC_HINT.test(raw) && READS_INPUT.test(code) && ANTHROPIC_NAMED.test(raw) && !NORMALISED_USAGE.test(code),
    hasRead,
    // Read under an Anthropic-style name; cachedInputTokens and kin are normalised usage with a gross input.
    namedRead: CACHE_READ.test(code) || CACHE_READ_NAMED.test(code),
    hasWrite: CACHE_WRITE.test(code) || CACHE_WRITE_LOOSE.test(code),
    openaiOnly: /prompt_tokens_details|promptTokensDetails|input_tokens_details|cached_tokens/i.test(code) && !hasRead,
    cacheMath: doesCacheMath(code),
    // A file that makes the call itself, without cache_control, is not caching that call: its cache counters are zero.
    // The Bedrock SDK's command form (new ConverseCommand(...), new InvokeModelCommand(...)) is such a call too.
    uncachedCall: /messages\.(?:create|stream|parse)\s*\(|\.converse(?:Stream)?\s*\(|\bnew\s+(?:Converse|ConverseStream|InvokeModel|InvokeModelWithResponseStream)Command\s*\(/.test(code) && !SENDS_PROMPT_CACHE.test(code),
    aiSdk: IMPORTS_AI_SDK.test(code),
  };
}

// Project gates, applied by finishAccounting: "caching" needs prompt caching sent somewhere in the
// project; "unaccounted" also needs no product file doing arithmetic with a cache counter (a total
// assembled in another file); "noWrite" needs no product file reading the cache-write counter.
function cacheBlindTotal(rel, raw, code, add, t) {
  if (!t.anthropic || t.hasRead || t.openaiOnly || t.uncachedCall) return;
  let offset = 0;
  code.split("\n").forEach((line, i) => {
    const at = offset;
    offset += line.length + 1;
    if (!SUMS.some((rx) => rx.test(line)) || DISPLAY_ONLY.test(line) || openaiPathAt(code, at)) return;
    add({ ...BASE, gate: "unaccounted", index: at, ruleId: "accounting.cache-blind-total", title: "Token total leaves out prompt-cache tokens", line: i + 1, value: snippet(line),
      why: "Totals input plus output, and no file in this project adds the cache counters to the input count, while prompt caching is on. On Anthropic those tokens are billed and are not inside input_tokens, so the count is lower than the bill." });
  });
}

function cacheReadNeverRead(rel, raw, code, add, t) {
  if (!t.anthropic || t.hasRead || t.openaiOnly || t.uncachedCall) return;
  if (SUMS.some((rx) => rx.test(code))) return; // cache-blind-total covers it
  for (const m of code.matchAll(new RegExp(USES_ARITHMETICALLY.source, "g"))) {
    if (DISPLAY_ONLY.test(lineText(code, m.index)) || openaiPathAt(code, m.index)) continue;
    const priced = PRICED.test(near(code, m.index, 2));
    add({ ...BASE, gate: "unaccounted", index: m.index, priced, severity: "low", confidence: "needs_review", ruleId: "accounting.cache-read-never-read", title: "Token accounting never reads the prompt-cache counter", line: lineAt(code, m.index), value: snippet(lineText(code, m.index)),
      why: "Computes with input_tokens while prompt caching is on, and no file in this project reads cache_read_input_tokens into a number, so every token served from the cache is invisible to this count." });
    return;
  }
}

// A cost computed in this file: a price or cost multiplied or divided.
const PRICED = /\b\w*(?:price|pricing|cost|rate)\w*\s*[*/]|[*/]\s*[\w.?]*(?:price|pricing|cost|rate)\w*/i;
function totalExcludesCache(rel, raw, code, add, t) {
  // A file that adds or prices the cache counters itself keeps them apart from an input-plus-output total on purpose.
  if (!t.anthropic || !t.namedRead || t.cacheMath) return;
  // Anthropic named only in comments ("mirrors the anthropic client"): an OpenAI-shaped adapter, whose
  // input count is gross, so input plus output is the right total.
  if (!ANTHROPIC_NAMED.test(code)) return;
  // A screen component that shows the breakdown and prices nothing: its total is a display figure next
  // to the cache counts the same screen reads, not a number a bill or budget is computed from.
  if (/\.[jt]sx$/i.test(rel) && /<\/[A-Za-z][\w.]*>|\/>/.test(code) && !PRICED.test(code)) return;
  for (const m of code.matchAll(TOTAL_LHS)) {
    const expr = expressionAfter(code, m.index + m[0].length);
    if (!expr.trim() || CACHEISH.test(expr) || DISPLAY_ONLY.test(lineText(code, m.index))) continue;
    // A local total that only travels next to the cache counters (one usage event or record holds them
    // all) drops nothing: the reader sees every count.
    if (/(?:const|let|var)\s+$/.test(code.slice(Math.max(0, m.index - 10), m.index))) {
      const name = /\w+/.exec(m[0])[0];
      const uses = [...code.slice(m.index + m[0].length).matchAll(new RegExp(String.raw`\b${name}\b`, "g"))].map((u) => m.index + m[0].length + u.index);
      if (uses.length && uses.every((u) => /\bcache\w*['"]?\s*[:,]/i.test(near(code, u, 3)))) continue;
    }
    const inputs = (expr.match(/[A-Za-z_]\w*/g) || []).filter((w) => INPUT_FIELD.test(w));
    if (inputs.some((w) => foldsCacheIn(code, w))) continue;
    // A gross name (prompt_tokens) is net only where this file fills it from input_tokens.
    const first = (expr.match(/[A-Za-z_]\w*/g) || []).find((w) => INPUT_FIELD_ANY.test(w)) || "";
    if (/prompt/i.test(first) && !new RegExp(String.raw`\b${first}['"]?\s*\]?\s*[:=]\s*(?!=)[^\n;,]*(?:input_tokens|inputTokens)`).test(code)) continue;
    if (!INPUT_FIELD_ANY.test(expr) || !OUTPUT_FIELD.test(expr) || openaiPathAt(code, m.index)) continue;
    // A sum that only stands in when the provider reports no total (`total ?? a + b`, `max(total, a + b)`),
    // or a sum of estimated counts, is not the billed usage.
    if (/total/i.test(expr) || ESTIMATE.test(near(code, m.index, 5))) continue;
    add({ ...BASE, gate: "caching", index: m.index, ruleId: "accounting.total-excludes-cache", title: "Token total leaves out the cache counters this file reads", line: lineAt(code, m.index), value: snippet(expr),
      why: "The breakdown reads the cache counters, but the total is input plus output only. The total is the number dashboards and budgets use." });
  }
}

function netInputAsGross(rel, raw, code, add, t) {
  if (!t.anthropic) return;
  for (const m of code.matchAll(NET_TO_GROSS)) {
    const rhs = m[1];
    if (!NET_FIELD.test(rhs) || CACHEISH.test(rhs) || NET_AS_CONTAINER.test(rhs)) continue;
    if (CACHEISH.test(near(code, m.index)) || openaiPathAt(code, m.index)) continue;
    add({ ...BASE, gate: "unaccounted", index: m.index, ruleId: "accounting.net-input-as-gross", title: "Net input count stored as gross prompt_tokens", line: lineAt(code, m.index), value: snippet(m[0]),
      why: "prompt_tokens includes cached tokens; Anthropic's input_tokens excludes them. Copying one into the other keeps the name and drops the cache." });
  }
}

function cacheCreationIgnored(rel, raw, code, add, t) {
  if (!t.anthropic || !t.namedRead || t.hasWrite) return;
  // The strict field when present, otherwise the name the code parks the counter in. Provider-neutral
  // names (cachedInputTokens, cached_input_tokens) come from normalised usage whose input is gross.
  const m = CACHE_READ.exec(code) || CACHE_READ_NAMED.exec(code);
  if (!m) return;
  add({ ...BASE, gate: "noWrite", index: m.index, severity: "low", confidence: "needs_review", ruleId: "accounting.cache-creation-ignored", title: "Cache writes are not counted", line: lineAt(code, m.index), value: m[0],
    why: "Reads the cache-read counter but no file in this project reads cache_creation_input_tokens, while prompt caching is on. Cache writes are billed above the base input rate." });
}

// A streamed OpenAI Chat Completions call sends no usage unless asked, so code that reads
// usage afterwards gets None and counts the call as free.
const STREAM_CALL = /chat\.completions\.create\s*\(/g;
// Usage that comes back empty is counted another way: a tokenizer, or a length estimate.
const STREAM_COUNT_FALLBACK = /tiktoken|encoding_for_model|count_?tokens|countTokens|estimat\w*\s*(?:\(|=)|\.length\s*\/\s*4\b/i;
// chunk.usage, not a provider's own envelope such as Groq's chunk.x_groq.usage, which always arrives.
const READS_USAGE = /(?<!x_\w{1,20}\??)\.usage\b|\[\s*['"]usage['"]\s*\]/;
function streamUsageRule(rel, raw, code, add) {
  if (!/openai/i.test(code) || !READS_USAGE.test(code) || /include_usage|includeUsage/.test(code)) return;
  for (const m of code.matchAll(STREAM_CALL)) {
    const args = argsAfter(code, m.index + m[0].length);
    if (!/\bstream\s*[=:]\s*(?:True|true)\b/.test(args)) continue;
    // The usage this call never sends must actually be read, in the loop over its chunks: before the
    // next model call, whose own usage is another matter.
    const from = m.index + m[0].length + args.length;
    let after = code.slice(from, from + 1500);
    const next = after.search(/chat\.completions\.create\s*\(/);
    if (next >= 0) after = after.slice(0, next);
    if (!READS_USAGE.test(after)) continue;
    // Usage that comes back empty is counted another way (tokenizer or length estimate): not zero.
    if (STREAM_COUNT_FALLBACK.test(code.slice(from, from + 4000))) continue;
    add({ index: m.index, ruleId: "accounting.stream-usage-missing", title: "Streamed calls send no token usage", severity: "medium", confidence: "likely", category: "accounting",
      line: lineAt(code, m.index), value: snippet("chat.completions.create(" + args),
      why: "A streamed Chat Completions call returns no usage unless stream_options={\"include_usage\": True} is set, and this file reads usage. Streamed calls are counted as zero tokens.",
      fix: "Pass stream_options={\"include_usage\": True} and read usage from the final chunk." });
    return;
  }
}

// A price lookup that falls back to zero turns an unknown model into a free one. The zero must be a
// whole zero: `|| 0.00001` is a non-zero default.
const ZERO = String.raw`0(?:\.0+)?(?![\d.])`;
const PRICE_ZERO = new RegExp(String.raw`\b\w*(?:price|pricing|cost|rate)s?\w*\s*\.get\(\s*[^,()]+(?:\([^)]*\))?\s*,\s*${ZERO}\s*\)|\b\w*(?:price|pricing|cost)s?\w*\s*\[[^\]\n]+\]\s*(?:\?\?|\|\|)\s*${ZERO}`, "gi");
function priceZeroRule(rel, raw, code, add) {
  if (!/token/i.test(code) || !/model/i.test(code)) return;
  for (const m of code.matchAll(PRICE_ZERO)) {
    // Only a price lookup keyed by the model. rate.get("n", 0) or cost.get("demo", 0) is a tally.
    if (!/model|\bm\b/i.test(m[0]) || !/pric|model_?cost/i.test(m[0])) continue;
    // A running total per model (`costs[model] = (costs[model] || 0) + cost`): the zero starts a tally.
    const target = /^\s*[\w.]*?(\w+)\s*\[[^\]\n]+\]\s*=/.exec(lineText(code, m.index));
    const rest = code.slice(m.index + m[0].length, m.index + m[0].length + 20);
    if (target && target[1] === /^\w+/.exec(m[0])[0] && /^\s*\)?\s*\+/.test(rest)) continue;
    add({ index: m.index, ruleId: "accounting.unknown-price-is-free", title: "Unknown model prices as zero", severity: "low", confidence: "likely", category: "accounting",
      line: lineAt(code, m.index), value: snippet(m[0]),
      why: "When a model is missing from the price table this lookup returns 0, so its calls cost nothing in every report instead of failing loudly.",
      fix: "Raise, or return None and report the cost as unknown, when a model has no price. A missing price is not a zero price." });
  }
}

// `count ?? 0 * price` parses as `count ?? (0 * price)`: the multiplier lands on the fallback, so a
// present count is never multiplied. Python's `count or 0 * price` has the same precedence.
const FALLBACK_MATH = /(?:\?\?|\|\||\bor\b)\s*0(?:\.0+)?\s*[*/]\s*[\w(]/g;
const MONEY_LINE = /token|cost|price|pric|usage|credit|bill|spend|fee/i;
function fallbackPrecedenceRule(rel, raw, code, add) {
  for (const m of code.matchAll(FALLBACK_MATH)) {
    const line = lineText(code, m.index);
    if (/\bor\b/.test(m[0]) && !/\.py$/i.test(rel)) continue;
    if (!MONEY_LINE.test(line) || !new RegExp(FALLBACK_MATH.source).test(unquote(line))) continue;
    add({ ruleId: "accounting.fallback-swallows-math", title: "A fallback swallows the arithmetic meant for the value", severity: "medium", confidence: "likely", category: "accounting",
      line: lineAt(code, m.index), value: snippet(line),
      why: "`x ?? 0 * y` is read as `x ?? (0 * y)`: the multiplication only ever applies to the fallback zero. When x is present it goes through unmultiplied, so the cost or count is off by the whole factor.",
      fix: "Bracket the fallback: `(x ?? 0) * y` (Python: `(x or 0) * y`). Prove it with x = 1,000,000 and check the result is y times larger than before." });
  }
}

// A cache write is billed above the input rate (Anthropic and Bedrock: 1.25x for five minutes, 2x for
// an hour), and a cache read below it. A table that prices writes below input has swapped or mistyped them.
const WRITE_PRICE = /\b(?:cache_?writes?|cacheWrites?|cache_?creation)\w*["']?\s*:\s*(\d+(?:\.\d+)?(?:e-?\d+)?)/gi;
const INPUT_PRICE = /\b(?:input|input_?price|inputPrice|input_?cost\w*|inputCost\w*|prompt|prompt_?price|promptPrice)["']?\s*:\s*(\d+(?:\.\d+)?(?:e-?\d+)?)/i;
function cacheWritePriceRule(rel, raw, code, add) {
  if (!ANTHROPIC_NAMED.test(code)) return;
  for (const m of code.matchAll(WRITE_PRICE)) {
    const write = Number(m[1]);
    const open = code.lastIndexOf("{", m.index), close = code.indexOf("}", m.index);
    if (!(write > 0) || open < 0 || close < 0 || code.slice(open, m.index).includes("}")) continue;
    const input = INPUT_PRICE.exec(code.slice(open, close));
    if (!input || !(write < Number(input[1]))) continue;
    // Claude's own prices: a third-party model behind an Anthropic-compatible endpoint prices its own way.
    if (!/claude/i.test(code.slice(Math.max(0, open - 400), close))) continue;
    add({ ruleId: "accounting.cache-write-underpriced", title: "Cache writes priced below plain input", severity: "low", confidence: "likely", category: "accounting",
      line: lineAt(code, m.index), value: snippet(code.slice(open, close + 1)),
      why: "This price table charges a prompt-cache write less than an ordinary input token. Anthropic and Bedrock bill a cache write at 1.25 times the input price (2 times for the one-hour cache), so every cached prompt is under-billed.",
      fix: "Set the cache-write price to 1.25 times the input price (and the cache-read price to 0.1 times). Prove it: a row with input 3.00 has cache write 3.75 and cache read 0.30." });
  }
}

// Eval scoring: a sample that could not be scored becomes a real score of zero.
const SCORE_NAME = String.raw`\w*(?:score|accuracy|acc|grade|rating|correct|pass_rate|f1|precision|recall)\w*`;
const PARSE_FAIL_ZERO = new RegExp(String.raw`\b(${SCORE_NAME})\s*=\s*[^\n]*?\bif\s+\w+(?:\s+is\s+not\s+None)?\s+else\s+0(?:\.0+)?\b`, "gi");
const EMPTY_MEAN_ZERO = new RegExp(String.raw`(?:/\s*len\(\s*(\w+)\s*\)\s*if\s+\1\s+else\s+0(?:\.0+)?\b)|(?:if\s+(?:not\s+(\w+)|len\(\s*(\w+)\s*\)\s*==\s*0)\s*:\s*\n?\s*return\s+0(?:\.0+)?\s*$)`, "gm");
// Where an empty set really is a zero: ranking, similarity, overlap, OCR and match heuristics.
const HEURISTIC_NAME = /similar|overlap|match|relevan|rank|ocr|keyword|coverage|priority|weight|reputation|title|domain|snippet|term|jaccard|distance|confidence|fuzzy|search/i;
// An eval, benchmark or metric module, by path or by the function's own name.
const EVAL_PATH = /(?:^|\/)(?:evals?|evaluations?|evaluators?|benchmarks?|bench|metrics?|scorers?|scoring|graders?|grading|judges?|calibration|leaderboard)(?:\/|[_.-])|(?:eval|metric|benchmark|grader|judge|scorer)\w*\.py$/i;
const EVAL_FN = /accuracy|pass_?rate|precision|recall|\bf1|win_?rate|success_?rate|eval|benchmark|metric|grade|judge/i;
function enclosingDef(code, offset) {
  const before = code.slice(0, offset);
  const all = [...before.matchAll(/^[ \t]*(?:async\s+)?def\s+(\w+)/gm)];
  return all.length ? all[all.length - 1][1] : "";
}
function evalContext(rel, code, offset) {
  const fn = enclosingDef(code, offset);
  if (HEURISTIC_NAME.test(fn)) return false;
  return EVAL_PATH.test(rel) || EVAL_FN.test(fn);
}
function unscorableRule(rel, raw, code, add) {
  if (!/\.py$/i.test(rel) || !/score|metric|eval|accuracy|benchmark|grader|judge/i.test(code)) return;
  for (const m of code.matchAll(PARSE_FAIL_ZERO)) {
    // `1.0 if ok else 0.0` is a real binary score, and `x / n if n else 0` is the empty-mean rule.
    const value = m[0].slice(m[0].indexOf("=") + 1).split(/\bif\b/)[0];
    if (!/float\(|int\(|\.group\(|parse|loads\(|extract/i.test(value) || value.includes("/")) continue;
    if (!evalContext(rel, code, m.index) || HEURISTIC_NAME.test(m[1])) continue;
    add({ index: m.index, ruleId: "evals.unscorable-as-zero", title: "A sample that could not be scored counts as zero", severity: "low", confidence: "likely", category: "evals",
      line: lineAt(code, m.index), value: snippet(m[0]),
      why: "When the value cannot be read, the score falls back to 0, which is a real score on the metric's own scale. A parse failure and a wrong answer become the same number.",
      fix: "Return None or NaN for unscorable samples and report how many there were, separately from the score." });
  }
}
const SINGLE_TEXT_NAME = /^(?:text|txt|s|string|str|content|answer|response|output|prompt|query|word|line|sentence|doc|document|reply|message|msg|html|code|passage|chunk)$/i;
function emptyMeanRule(rel, raw, code, add) {
  if (!/\.py$/i.test(rel) || !/score|metric|eval|accuracy|benchmark|grader|judge/i.test(code)) return;
  for (const m of code.matchAll(EMPTY_MEAN_ZERO)) {
    const name = m[1] || m[2] || m[3] || "";
    // One piece of text being empty (if not text: return 0) scores that text, not a mean over a set.
    if (SINGLE_TEXT_NAME.test(name)) continue;
    const ctx = near(code, m.index, 6);
    if (!new RegExp(SCORE_NAME, "i").test(name) && !/def\s+\w*(?:score|accuracy|metric|rate)\w*\s*\(/i.test(ctx)) continue;
    if (HEURISTIC_NAME.test(name) || !evalContext(rel, code, m.index)) continue;
    // `if not x: return 0` guards a mean only when the rest of the function treats x as a set (counts,
    // sums, averages or loops over it); a guard on one value (`if not publication_date: return 0.0`)
    // scores that value.
    if (!m[1]) {
      const rest = code.slice(m.index + m[0].length, m.index + m[0].length + 1500).split(/\n[ \t]*(?:async\s+)?def\s/)[0];
      if (!new RegExp(String.raw`\b(?:len|sum|mean|fmean|median|average)\s*\(\s*${name}\b|\bin\s+${name}\b`).test(rest)) continue;
    }
    add({ index: m.index, ruleId: "evals.empty-mean-is-zero", title: "An empty result set reports a score of zero", severity: "low", confidence: "needs_review", category: "evals",
      line: lineAt(code, m.index), value: snippet(m[0]),
      why: "With nothing to average, this returns 0, a real score. A run where nothing was scored looks like a run where everything failed.",
      fix: "Return None or NaN, or raise, when there is nothing to average." });
  }
}

const TOKEN_RULES = [cacheBlindTotal, cacheReadNeverRead, totalExcludesCache, netInputAsGross, cacheCreationIgnored];
const OTHER_RULES = [streamUsageRule, priceZeroRule, fallbackPrecedenceRule, cacheWritePriceRule, unscorableRule, emptyMeanRule];

export const ACCOUNTING_RULES = Object.freeze([
  "accounting.cache-blind-total", "accounting.cache-read-never-read", "accounting.total-excludes-cache",
  "accounting.net-input-as-gross", "accounting.cache-creation-ignored", "accounting.stream-usage-missing",
  "accounting.unknown-price-is-free", "accounting.fallback-swallows-math", "accounting.cache-write-underpriced",
  "evals.unscorable-as-zero", "evals.empty-mean-is-zero",
]);
// Kept on: every labelled hit TRUE on the tune split and the older corpus after the 9 Dec 2026 fix
// (cache-blind-total 2 of 2, fallback-swallows-math 2 of 2; scripts/accounting-precision.mjs). Small
// samples: the held-out check decides whether they stay. The rest are candidates, off unless selected.
// Fresh-5 gate of 10 Dec 2026: cache-blind-total scored 0 of 10 on unseen repos and left this list
// (ops/reports/precision-fresh5/score-fresh5.md). fallback-swallows-math had no hits: not proven, stays.
export const ACCOUNTING_DEFAULT = Object.freeze([
  "accounting.fallback-swallows-math",
]);
export const ACCOUNTING_CANDIDATES = Object.freeze(ACCOUNTING_RULES.filter((r) => !ACCOUNTING_DEFAULT.includes(r)));

/**
 * Which accounting candidates a scan runs: null for none, or a Set of ids. Same option and
 * CAELO_CANDIDATE_RULES grammar as candidateSelection in lib/candidate-rules.js ("1", "all", a
 * comma list of ids, or a family prefix such as "accounting" or "evals").
 */
export function accountingSelection(option, env = process.env.CAELO_CANDIDATE_RULES) {
  const raw = option === undefined || option === null ? env : option;
  if (raw === undefined || raw === null || raw === false || raw === "" || raw === "0") return null;
  if (raw === true || raw === "1" || raw === "all" || raw === "true") return new Set(ACCOUNTING_CANDIDATES);
  const picked = new Set();
  for (const id of (Array.isArray(raw) ? raw : String(raw).split(",")).map((s) => String(s).trim()).filter(Boolean)) {
    if (id === "all") return new Set(ACCOUNTING_CANDIDATES);
    for (const r of ACCOUNTING_CANDIDATES) if (r === id || r.startsWith(id + ".")) picked.add(r);
  }
  return picked.size ? picked : null;
}

/**
 * Pass one: every rule over one file, each in its own try/catch (onError(ruleName, error) is told of a
 * failure), plus the project facts the gates need. Test paths and non-code files yield nothing.
 */
export function scanAccountingFile(rel, text, onError) {
  const fail = (name, e) => { try { onError?.(name, e); } catch {} };
  const out = { file: rel, findings: [], facts: { sendsCache: false, cacheMath: false, readsWrite: false, aiSdkGross: false, aiSdkNet: false, grossUsage: false, importsLocal: false, native: false, aiSdk: false, refsUnknown: false, modules: [], refs: null, defs: [], cacheSites: [] } };
  if (TEST_PATH.test(rel)) return out;
  if (/(?:^|\/)package\.json$/.test(rel)) {
    try { const v = aiSdkManifest(text); out.facts.aiSdkGross = v === "gross"; out.facts.aiSdkNet = v === "net"; } catch (e) { fail("facts", e); }
    return out;
  }
  if (!CODE_FILE.test(rel) && !IMPORTING_FILE.test(rel)) return out;
  let code;
  try { code = stripNoise(text, rel); } catch (e) { fail("stripNoise", e); return out; }
  // Listed only for a file with a finding or a caching site: most files need neither.
  let fns = null;
  const entriesAt = (index) => entriesTo(code, (fns ??= topLevelFunctions(code, rel)), index);
  try {
    out.facts.refs = referencedNames(code);
    out.facts.refsUnknown = out.facts.refs === null;
    out.facts.importsLocal = IMPORTS_LOCAL.test(code);
    if (!CODE_FILE.test(rel)) return out;
    if (/\.py$/i.test(rel)) out.facts.modules = pythonModules(code);
  } catch (e) { out.facts.refsUnknown = true; fail("references", e); }
  if (!CODE_FILE.test(rel)) return out;
  try {
    out.facts.sendsCache = SENDS_PROMPT_CACHE.test(code);
    out.facts.readsWrite = CACHE_WRITE.test(code) || CACHE_WRITE_LOOSE.test(code);
    // Arithmetic with a cache counter, outside a log line: the project folds or prices the cache somewhere.
    out.facts.cacheMath = doesCacheMath(code);
    out.facts.aiSdkGross = AI_SDK_GROSS_USAGE.test(code);
    out.facts.grossUsage = GROSS_USAGE.test(code);
    out.facts.native = NATIVE_ANTHROPIC.test(code) && READS_INPUT.test(code);
    out.facts.aiSdk = IMPORTS_AI_SDK.test(code) && ANTHROPIC_NAMED.test(code);
    if (out.facts.sendsCache) out.facts.cacheSites = [...code.matchAll(new RegExp(SENDS_PROMPT_CACHE.source, "gi"))].slice(0, 50).map((m) => entriesAt(m.index));
  } catch (e) { fail("facts", e); }
  let t = null;
  try { t = tokenFacts(text, code); } catch (e) { fail("tokenFacts", e); }
  // A finding from a net-input rule in a file that takes usage from the AI SDK: dropped when the project is on version 6+.
  const add = ({ index, ...f }) => {
    // A failure to work out who calls the code must not lose the finding: it then counts as used.
    let entries = null;
    if (index !== undefined) { try { entries = entriesAt(index); } catch (e) { fail("references", e); } }
    out.findings.push({ file: rel, ...f, entries, ...(t?.aiSdk && NET_INPUT_RULES.has(f.ruleId) ? { aiSdk: true } : {}) });
  };
  if (t) for (const rule of TOKEN_RULES) { try { rule(rel, text, code, add, t); } catch (e) { fail(rule.name, e); } }
  for (const rule of OTHER_RULES) { try { rule(rel, text, code, add); } catch (e) { fail(rule.name, e); } }
  if (fns && out.findings.length) out.facts.defs = fns.map((f) => nameId(f.name));
  return out;
}

/** True when pass two needs this file's result: it has a finding or a fact about the project. */
export const keepAccounting = (r) => r.findings.length > 0 || Object.values(r.facts).some((v) => v === true || (v instanceof Set && v.size > 0));

const OVERSTATED = {
  title: "Cached input priced at the full rate",
  why: "Prices every input token at the full rate. This project's usage counts include the tokens served from the provider's prompt cache, which are billed at a lower rate, so the cost comes out higher than the bill whenever a prompt is reused.",
  fix: "Read the cached part of the input count and price it at the cached rate: (input - cached) * input price + cached * cached price. Test it with 2,000 input tokens of which 1,500 are cached.",
};

/** Pass two: drop the findings the project rules out, and return the rest. */
export function finishAccounting(perFile) {
  const p = { sendsCache: false, cacheMath: false, readsWrite: false, aiSdkGross: false, aiSdkNet: false, grossUsage: false, importsLocal: false };
  for (const r of perFile) for (const k of Object.keys(p)) p[k] ||= Boolean(r.facts?.[k]);
  if (!p.importsLocal) {
    // services/anthropic.py importing the anthropic package does not import itself: another file must.
    const own = (r) => nameId(r.file.split("/").pop().replace(/[.]py$/i, ""));
    const modules = new Set(perFile.flatMap((r) => (r.facts?.modules ?? []).filter((id) => id !== own(r))));
    p.importsLocal = perFile.some((r) => /\.py$/i.test(r.file) && modules.has(own(r)));
  }
  // Every name some file takes from elsewhere. A file whose names could not be listed could use anything.
  const used = new Set();
  let unknownUse = !p.importsLocal;
  for (const r of perFile) {
    if (r.facts?.refs) for (const id of r.facts.refs) used.add(id);
    if (r.facts?.refsUnknown) unknownUse = true;
  }
  const runs = (entries) => unknownUse || !entries || entries.some((id) => used.has(id));
  // Caching helpers that run, and the files that count Anthropic's net input with caching on: they set it
  // themselves or call a helper that does.
  const helpers = new Set();
  let cachingOn = false;
  for (const r of perFile) for (const site of r.facts?.cacheSites ?? []) if (runs(site)) { cachingOn = true; for (const id of site ?? []) helpers.add(id); }
  const net = perFile.filter((r) => (r.facts?.native || (r.facts?.aiSdk && p.aiSdkNet && !p.aiSdkGross))
    && (r.facts.cacheSites.some(runs) || [...helpers].some((id) => r.facts.refs?.has(id))));
  const out = [];
  for (const r of perFile) {
    const countsNet = net.includes(r) || (r.facts?.defs ?? []).some((id) => net.some((n) => n.facts.refs?.has(id)));
    for (const { gate, aiSdk, entries, priced, ...f } of r.findings) {
      if (!runs(entries)) continue; // nothing in the product calls this code
      if (aiSdk && p.aiSdkGross) continue;
      if (gate && !p.sendsCache) continue;
      if (gate === "unaccounted" && p.cacheMath) continue;
      if (gate === "noWrite" && (p.readsWrite || !cachingOn)) continue;
      if (NET_INPUT_RULES.has(f.ruleId) && !countsNet) {
        // Not a net count. The one error left is the opposite: a gross count, all of it priced as uncached.
        if (f.ruleId === "accounting.cache-read-never-read" && priced && (p.aiSdkGross || p.grossUsage)) out.push({ ...f, ...OVERSTATED });
        continue;
      }
      out.push(f);
    }
  }
  return out;
}

/** Accounting and eval findings for one source file, treated as a whole project. */
export function scanAccounting(rel, text, onError) {
  return finishAccounting([scanAccountingFile(rel, text, onError)]);
}
