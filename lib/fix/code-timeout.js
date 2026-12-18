// ai-reliability.no-timeout: put an explicit time limit on every model call in the file.
//
// The scanner goes quiet as soon as one timeout appears anywhere in a file, so a half-fixed file would
// look fixed. Every model client and call in the file is therefore edited, or none is.
//
// Option names, units and behaviour were read in each package's source on 10 Dec 2026; the note beside
// each edit names the version and file.
import { fileImports, importerIndex, importersOf, moduleKey } from "../rules.js";
import { PROVIDER_GEN_RE, PROVIDER_URL_RE } from "../candidate-rules.js";
import { MAX_CHARS, TOO_COMPLEX, addItem, isObject, items, jsImports, kwargs, lineAt, memo, parse, parsed, passedTo, props, pyImports, rebound, resolved } from "./code-text.js";

// 60 seconds: the longest wait the rule accepts, so the limit least likely to cut off a good answer.
const MS = 60000;
const SEC = 60;
/** A reason not to edit, with steps when the usual ones do not fit. */
const no = (why, steps) => ({ why, steps });

// ---- Work that can take longer than a minute ------------------------------------------------------
const SLOW = [
  [/\bimages?\s*\.\s*(?:generate|edit|create)|images\/(?:generations|edits)|\bgenerate_?(?:Images?|Videos?)\b|\bvideos?\s*\.\s*(?:create|generate)|response_?modalities|gpt-image|dall-e|\bimagen-|\bveo-|\bsora-|flash(?:-lite)?(?:-preview)?-image|image-(?:preview|generation)/i, "makes images or video"],
  [/\baudio\s*\.\s*(?:speech|transcriptions|translations)|audio\/(?:speech|transcriptions|translations)|\bwhisper-|-tts\b|\btts-1|transcri(?:be|ption)|['"`](?:audio|video)\/(?:[a-z*]|\$)/i, "works on audio or video"],
  [/\bfiles\s*\.\s*(?:create|upload)\s*\(|\bbatches\s*\.\s*create|\bfine_?tuning\b/i, "uploads files or runs batch jobs"],
  [/(?:o3|o4-mini|sonar|gemini\S{0,40})-deep-research|['"](?:web_search|code_interpreter|code_execution|computer)\w{0,40}['"]|\bwebSearch\w*\s*\(|\b(?:google_?search|code_?execution)['"]?\s*[:=]/i, "lets the model search the web or run code"],
  [/@shared_task\b|@\w{1,60}\.task\b|['"](?:bullmq|bull|inngest|@trigger\.dev\/sdk[\w/]{0,40})['"]|\.createFunction\s*\(/, "runs as a background job"],
  [/\b(?:generate|create|write|produce)\s+(?:exactly\s+|up to\s+)?\$?\{[\w.]{0,60}(?:count|num|number|amount)\w{0,30}\}/i, "asks for as many items as the caller wants"],
  [/long-form|\bin-depth\b|(?:comprehensive|detailed|full)\s+(?:report|article|chapter|guide|essay)|\b[1-9],?\d{3}\+?[- ]words?\b/i, "asks for a long text"],
  [/(?:reasoning_?effort|\beffort)['"]?\s*[:=]\s*['"](?:medium|high|xhigh|max)['"]|\bthinking['"]?\s*[:=]\s*\{\s*['"]?type['"]?\s*:\s*['"](?:enabled|adaptive)|budget_?tokens['"]?\s*[:=]\s*[1-9]|thinking_?budget['"]?\s*[:=]\s*(?:-1|[1-9])|thinking_?level['"]?\s*[:=]\s*['"]?(?:\w+\.)*(?:medium|high)/i, "asks the model to think at length first"],
  [/['"`/]o[134](?:-[\w-]+)?['"`]|\bgpt-[5-9][\w.]{0,20}-(?:pro|codex)|gemini-[\w.]{1,20}-pro|deepseek-(?:reasoner|r1)|\bsonar-reasoning|\bgrok-4(?!\S{0,40}(?:fast|non-reasoning))|\bqwq\b|-thinking\b/i, "uses a slow reasoning model"],
];
// GPT-5 models think before they answer unless told not to; 5.1 to 5.4 and the chat models do not, and nano is quick.
const GPT5 = /\bgpt-(?:5(?:\.[5-9])?|[6-9](?:\.\d+)?)(?![\w.])(?!-(?:nano|chat))/;
const LOW_EFFORT = /(?:reasoning_?effort|\beffort)['"]?\s*[:=]\s*['"](?:none|minimal|low)['"]/i;
const FAST_MODEL = /flash|(?<!gpt-[^ ]{1,6})mini\b|nano|haiku|instant|lite\b/i;
const FULL_MODEL = /sonnet|gpt-4o(?!-mini)|gpt-4(?:-|['"`])|gpt-4\.1(?!-)|-large\b|\b(?:70|405)b\b/i;

/** Why a normal answer in this text may need more than a minute, or null. */
function slowReason(text) {
  const hit = SLOW.find(([re]) => re.test(text));
  if (hit) return hit[1];
  if (GPT5.test(text) && !LOW_EFFORT.test(text)) return "uses a reasoning model at its normal effort";
  // Many fields of "60-90 words" add up to a long answer, and lists of them to a longer one.
  const words = [...text.matchAll(/\b\d{2,4}\s*(?:-|to|\u2013)\s*(\d{2,4})\s+words\b/gi)].reduce((n, m) => n + Number(m[1]), 0);
  if (words > 800) return "asks for a long text";
  // Roughly what each kind of model writes in a minute.
  const limit = /opus/i.test(text) ? 2500 : FAST_MODEL.test(text) && !FULL_MODEL.test(text) ? 8192 : 4096;
  for (const m of text.matchAll(/max_?(?:output_?|completion_?)?tokens['"]?\s*[:=]\s*(\d[\d_]*)/gi)) {
    const n = Number(m[1].replace(/_/g, ""));
    if (n > limit) return `allows answers of up to ${n} tokens`;
  }
  const d = /\bmaxDuration['"]?\s*[:=]\s*(\d+)/.exec(text);
  return d && Number(d[1]) > 60 ? `is set to run for up to ${d[1]} seconds` : null;
}

/** Who imports what in this project. Building it reads every source file, so it is done once. */
const importIndex = (ctx) => memo(ctx, "imports", () => {
  const edges = [];
  const python = new Map(); // a word on an import line -> the files that have it
  const large = []; // not read for imports; see importers()
  for (const rel of ctx.files()) {
    if (/(?:^|\/)node_modules\/|\.(?:test|spec)\.|(?:^|\/)(?:tests?|__tests__)\//.test(rel)) continue;
    const py = /\.py$/i.test(rel);
    if (!py && !/\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i.test(rel)) continue;
    const text = ctx.read(rel) || "";
    if (text.length > MAX_CHARS) large.push(text);
    else if (py) {
      const words = new Set();
      for (const [line] of text.matchAll(/^[ \t]*(?:from|import)[ \t]+[^\n(]{0,500}(?:\([^)]{0,3000}\))?/gm)) for (const [w] of line.matchAll(/\w+/g)) words.add(w);
      for (const w of words) python.has(w) ? python.get(w).push(rel) : python.set(w, [rel]);
    } else {
      const e = fileImports(rel, text);
      if (e.resolved.length || e.tails.length) edges.push({ rel, ...e });
    }
  }
  return { js: importerIndex(edges), python, large };
});
/** Files that import `file`, up to two steps away. */
function importers(ctx, file) {
  const idx = importIndex(ctx);
  const name = moduleKey(file).split("/").pop();
  if (idx.large.some((t) => [`/${name}"`, `/${name}'`, `/${name}.js`, `import ${name}`, `${name} import`].some((s) => t.includes(s)))) throw TOO_COMPLEX;
  const direct = (rel) => memo(ctx, `importers ${rel}`, () => (/\.py$/i.test(rel) ? idx.python.get(moduleKey(rel).split("/").pop()) || [] : importersOf(moduleKey(rel), idx.js).map((e) => e.rel)));
  const out = new Set(direct(file));
  for (const one of [...out]) {
    for (const two of direct(one)) out.add(two);
    if (out.size > 400) throw TOO_COMPLEX;
  }
  out.delete(file);
  return [...out];
}

/** The names of model settings in a text (CHAT_MODEL, OPENAI_MODEL_FAST), as matches. */
const modelNames = (text) => [...text.matchAll(/(?<!\w)[A-Z][A-Z0-9_]{0,79}(?!\w)/g)].filter(([n]) => /MODELS?(?:_[A-Z0-9_]+)?$/.test(n));
/** What the checks below need to know about one file that takes part, worked out once. */
const facts = (ctx, file) => memo(ctx, `facts ${file}`, () => {
  const raw = ctx.read(file) || "";
  if (raw.length > MAX_CHARS) throw TOO_COMPLEX;
  const text = parse(raw, /\.py$/i.test(file))?.plain ?? raw;
  return { file, text, slow: slowReason(text), streams: STREAMS.test(text), models: [...new Set(modelNames(text).map((m) => m[0]))] };
});
/** Where the model names this code refers to are set, with the reason when that model is slow. */
function modelSettings(ctx, scope) {
  const all = memo(ctx, "models", () => {
    const out = new Map();
    for (const file of ctx.files()) {
      if (!/(?:^|\/)\.env\.\w*(?:example|sample|template)$|\.(?:[cm]?[jt]s|py)$/i.test(file) || /\.(?:test|spec)\./.test(file)) continue;
      const text = ctx.read(file) || "";
      if (text.length > MAX_CHARS) continue;
      for (const m of modelNames(text).slice(0, 200)) {
        const at = m.index + m[0].length;
        const value = /^[^=:\n]{0,40}[=:]\s*(?:[{[][\s\S]{0,600}|[^\n]{1,600})/.exec(text.slice(at, at + 700));
        const slow = value && slowReason(value[0]);
        if (slow) out.has(m[0]) ? out.get(m[0]).push({ file, slow }) : out.set(m[0], [{ file, slow }]);
      }
    }
    return out;
  });
  return [...new Set(scope.flatMap((s) => s.models))].flatMap((n) => all.get(n) || []).filter((x) => !scope.some((s) => s.file === x.file));
}
const json = (ctx, file) => memo(ctx, `json ${file}`, () => { try { return JSON.parse(ctx.read(file) || "null"); } catch { return null; } });
/** Entries of vercel.json that let a file in scope run for longer than a minute. */
function hostSettings(ctx, scope) {
  const functions = json(ctx, "vercel.json")?.functions || {};
  return scope.flatMap((s) => (functions[s.file]?.maxDuration ? [{ file: s.file, slow: slowReason(`maxDuration: ${functions[s.file].maxDuration}`) }] : []));
}

// ---- Versions -------------------------------------------------------------------------------------
/** The lowest version package.json allows: [major, minor, patch], null when unreadable, undefined when not declared. */
function floorVersion(ctx, file, name) {
  for (let dir = file; dir;) {
    dir = dir.includes("/") ? dir.slice(0, dir.lastIndexOf("/")) : "";
    const pkg = json(ctx, dir ? `${dir}/package.json` : "package.json"); // null when broken: the next one up decides
    const range = pkg && { ...pkg.devDependencies, ...pkg.dependencies }[name];
    if (typeof range === "string") {
      const m = /^[\^~]?(\d+)\.(\d+)\.(\d+)$/.exec(range.trim());
      return m ? m.slice(1).map(Number) : null;
    }
  }
  return undefined;
}
const atLeast = (v, want) => { const i = v.findIndex((n, k) => n !== want[k]); return i === -1 || v[i] > want[i]; };

// ---- Shared checks --------------------------------------------------------------------------------
const STREAMS = /\bstream['"]?\s*[:=]\s*(?!false\b)[\w'"!(]|[{,]\s*stream\s*[,}]|streamGenerateContent|generate_?content_?stream|send_?message_?stream|\.(?:chat|fim|agents)\s*\.\s*stream\b|getReader\s*\(|text\/event-stream/i;
const LOCAL = /localhost|127\.0\.0\.1|0\.0\.0\.0|host\.docker\.internal|ollama|lm-?studio|vllm|llama\.?cpp/i;
const variable = (what) => no(`The options of ${what} come from a variable, so the right place for a time limit is outside this call.`);
const already = (what, key) => no(`${what} already has its own ${key} setting, which decides how long it waits.`, [`Make that limit ${SEC} seconds or less, unless you have measured that good answers take longer.`]);
const twice = (what, name) => no(`This file defines ${name} more than once, so Caelo cannot tell what ${what} calls.`);
const spreads = (c, args) => args.some((a) => c.mask.startsWith("...", a.start));
const spread = (what) => no(`The options of ${what} include a spread (...), which may already set or override a time limit.`);
const unpacked = (what) => no(`The options of ${what} are unpacked from a variable (**), which may already set a time limit.`);
const wrapped = (what, by) => no(`${what} is wrapped by ${by}, which may handle time limits itself.`);
const unknownImport = (what, module) => no(`${what} is not a plain import from the ${module} package in this file, so its options are not known.`);
const onOwnMachine = (what) => no(`${what} can point at a model on your own machine, where a slow answer is normal.`);
const streamed = (what) => no(`${what} may stream its answer here, and one overall time limit would cut off a long but healthy stream.`, [
  `Stop the call when no new data arrives for ${SEC} seconds, not after a fixed total time: pass an abort signal to the call and restart a ${SEC} second timer each time a chunk arrives.`,
]);
/** The call a client is handed to, unless it is used on the spot (new X().chat...). */
const wrapper = (c, index, open) => (/^\s*[.?]/.test(c.mask.slice(c.close.get(open) + 1, c.close.get(open) + 40)) ? null : passedTo(c, index));
/** Add an option to an object literal whose keys can all be read, or say why not. */
function addOption(c, file, range, what, option, taken) {
  if (!range || !isObject(c, range)) return variable(what);
  const keys = props(c, range.start).map((p) => p.key);
  if (keys.includes("...") || keys.includes("[")) return spread(what);
  const set = keys.find((k) => taken.test(k));
  if (set) return already(what, set);
  const edits = addItem(c, file, range.start, option);
  return edits ? { edits } : variable(what);
}

// ---- JavaScript SDK clients -----------------------------------------------------------------------
// openai 7.72.0 client.js and @anthropic-ai/sdk 1.19.0 client.js: `timeout` in milliseconds, 10 minutes by
// default, per attempt. The timer is cleared when the response starts and the body is timed only when it
// is not a stream, so a long stream is not cut. @anthropic-ai/bedrock-sdk 1.3.0 and vertex-sdk 1.2.0 hand
// their options to the same base client.
const TEN_MINUTES = "waits up to 10 minutes on each try by default";
const JS_CLIENTS = {
  OpenAI: { module: "openai", names: ["OpenAI", "default"] },
  AzureOpenAI: { module: "openai", names: ["AzureOpenAI"] },
  Anthropic: { module: "@anthropic-ai/sdk", names: ["Anthropic", "default"] },
  AnthropicBedrock: { module: "@anthropic-ai/bedrock-sdk", names: ["AnthropicBedrock", "default"] },
  AnthropicVertex: { module: "@anthropic-ai/vertex-sdk", names: ["AnthropicVertex", "default"] },
  // @google/genai 3.9.0 and 1.0.0: httpOptions.timeout in milliseconds, none by default. It is also sent to
  // Google as the server's deadline and covers the whole body, so it is not for streams.
  GoogleGenAI: { module: "@google/genai", names: ["GoogleGenAI"], option: `httpOptions: { timeout: ${MS} }`, min: [1, 0, 0], whole: true },
  // @google/generative-ai 0.24.1: the constructor takes only the key; { timeout } is the second argument of
  // getGenerativeModel (since 0.2.0). Its timer is never cleared, so it is not for streams.
  GoogleGenerativeAI: { module: "@google/generative-ai", names: ["GoogleGenerativeAI"], min: [0, 2, 0], whole: true, onModel: true },
  // @mistralai/mistralai 4.1.0: timeoutMs on the client becomes one AbortSignal for headers and body.
  Mistral: { module: "@mistralai/mistralai", names: ["Mistral"], option: `timeoutMs: ${MS}`, min: [1, 0, 0], whole: true },
  // groq-sdk 1.6.0, together-ai 1.3.0 and @cerebras/cerebras_cloud_sdk 1.92.0 already use 60 seconds: the
  // same number again would change nothing.
  Groq: { minute: true }, Together: { minute: true }, Cerebras: { minute: true },
};
const JS_CTOR = new RegExp(`(?<![\\w$.])new\\s+(${Object.keys(JS_CLIENTS).join("|")})\\s*\\(`, "g");
const alreadyMinute = (name, example) => no(`The ${name} client already gives up on each try after 60 seconds, so adding that number would change nothing.`, [
  `Choose how long a visitor should wait in total, then set both on the client, for example ${example}.`,
]);

function jsClient(c, ctx, file, m, imports, scope) {
  const name = m[1];
  const spec = JS_CLIENTS[name];
  const what = `new ${name}()`;
  if (spec.minute) return alreadyMinute(name, `new ${name}({ timeout: 20000, maxRetries: 1 })`);
  const from = imports.get(name);
  if (!from || from.type || from.module !== spec.module || !spec.names.includes(from.imported)) return unknownImport(name, spec.module);
  if (rebound(c, name)) return twice(what, name);
  const open = m.index + m[0].length - 1;
  const by = wrapper(c, m.index, open);
  if (by) return wrapped(what, by);
  const version = spec.min && floorVersion(ctx, file, spec.module);
  if (version === null || (version && !atLeast(version, spec.min))) return no(`The version of ${spec.module} in package.json may be older than its timeout option.`);
  if (spec.whole && scope.some((s) => s.streams)) return streamed(what);
  if (name === "GoogleGenAI" && scope.some((s) => /\.interactions\s*\./.test(s.text))) return no("The Interactions API can continue one answer over several requests, so a limit on the client may stop it halfway.");
  if (LOCAL.test(resolved(c, { start: open, end: c.close.get(open) }))) return onOwnMachine(what);
  const done = { what, now: spec.whole ? "sets no time limit at all" : TEN_MINUTES, retries: !spec.whole, client: true };
  if (spec.onModel) {
    if (scope.slice(1).some((s) => /\.getGenerativeModel\s*\(/.test(s.text))) return no("Other files create models from this client, and the limit belongs on each model.");
    const edits = [];
    for (const g of c.mask.matchAll(/\.getGenerativeModel\s*\(/g)) {
      const at = g.index + g[0].length - 1;
      const list = items(c, at);
      if (list.length !== 1 || c.mask.startsWith("...", list[0].start)) return variable("getGenerativeModel()");
      edits.push(...addItem(c, file, at, `{ timeout: ${MS} }`));
    }
    return edits.length ? { ...done, edits } : no("The limit belongs on getGenerativeModel(), which this file does not call.");
  }
  const option = spec.option || `timeout: ${MS}`;
  const args = items(c, open);
  if (args.length > 1) return variable(what);
  if (args.length) return { ...done, ...addOption(c, file, args[0], what, option, /^(?:fetch|httpClient|httpOptions|timeout|timeoutMs)$/) };
  const edits = addItem(c, file, open, `{ ${option} }`);
  return edits ? { ...done, edits } : variable(what);
}

// ---- fetch, axios and the AI SDK ------------------------------------------------------------------
/** "model", "other" (an address that is not a model's) or "unknown". */
function target(c, url, call) {
  const address = resolved(c, url);
  if (PROVIDER_GEN_RE.test(address)) return "model";
  if (/https?:\/\/[\w[]|^['"`]\//.test(address) || PROVIDER_URL_RE.test(address)) return "other";
  return /\b(?:messages|model|prompt|contents)\b/.test(c.plain.slice(call.start, call.end)) ? "model" : "unknown";
}

// WHATWG fetch: `signal` in the options. AbortSignal.timeout(ms) (Node 17.3 and later, Deno, Bun, Workers)
// covers the headers and the body, so it is not for streams. It is created inside the call, so a retry
// loop gets a new one each time.
function jsFetch(c, file, m) {
  const open = m.index + m[0].length - 1;
  const args = items(c, open);
  if (!args.length || target(c, args[0], { start: open, end: c.close.get(open) }) !== "model") return null;
  const what = "fetch()";
  if (spreads(c, args)) return spread(what);
  if (LOCAL.test(resolved(c, args[0]))) return onOwnMachine(what);
  if (STREAMS.test(c.plain)) return streamed(what);
  const name = /(?<![\w$.])([\w$]+)\s*(?::[^=\n;]{1,40})?=\s*await\s+$/.exec(c.mask.slice(Math.max(0, m.index - 160), m.index))?.[1];
  // A response that is returned, passed on, or read through .body may be a stream.
  const n = name?.replace(/\$/g, "\\$");
  if (!name || new RegExp(`(?<![\\w$.])${n}\\s*[?!]?\\.\\s*body\\b|\\breturn\\s+${n}\\s*[;\\n}]|[(,]\\s*${n}\\s*[,)]`).test(c.mask)) return streamed(what);
  return { what, now: "sets no time limit of its own", ...addOption(c, file, args[1], what, `signal: AbortSignal.timeout(${MS})`, /^signal$/) };
}

// axios 1.22.0 lib/defaults/index.js: `timeout` in the request config, in milliseconds, 0 (none) by default.
function jsAxios(c, file, m, imports) {
  const open = m.index + m[0].length - 1;
  const call = { start: open, end: c.close.get(open) };
  const args = items(c, open);
  const post = /post/.test(m[0]);
  if (!args.length || target(c, post || args.length > 1 ? args[0] : call, call) !== "model") return null;
  const what = post ? "axios.post()" : "axios()";
  if (imports.get("axios")?.module !== "axios") return unknownImport("axios", "axios");
  if (rebound(c, "axios")) return twice(what, "axios");
  if (spreads(c, args)) return spread(what);
  if (args.length > (post ? 3 : 2)) return variable(what);
  if (LOCAL.test(resolved(c, args[0]))) return onOwnMachine(what);
  if (STREAMS.test(c.plain) || /responseType['"]?\s*:\s*['"]stream/.test(c.plain)) return streamed(what);
  const done = { what, now: "sets no time limit by default" };
  if (post && args.length === 2) return { ...done, edits: addItem(c, file, open, `{ timeout: ${MS} }`) };
  return { ...done, ...addOption(c, file, args[post ? 2 : args.length - 1], what, `timeout: ${MS}`, /^(?:timeout|signal|cancelToken|adapter)$/) };
}

// ai 7.1.4 docs/03-ai-sdk-core/25-settings.mdx: abortSignal: AbortSignal.timeout(ms) limits the whole call,
// retries and every step included. For streams, timeout.firstChunkMs (7.0.35) and chunkMs limit silence;
// from 7.0.136 they stop when the model's response ends, so a slow tool does not set them off.
const AI_CALL = /(?<![\w$.])(generateText|generateObject|streamText|streamObject)(?:\s*<[^()]{1,80}>)?\s*\(/g;
function jsAiSdk(c, ctx, file, m, imports) {
  const fn = m[1];
  const what = `${fn}()`;
  const from = imports.get(fn);
  if (from?.module !== "ai" || from.imported !== fn) return unknownImport(what, "ai");
  const args = items(c, m.index + m[0].length - 1);
  if (args.length !== 1) return variable(what);
  const add = (option) => ({ what, now: "sets no time limit unless you pass one", ...addOption(c, file, args[0], what, option, /^(?:abortSignal|timeout)$/) });
  if (fn.startsWith("stream")) {
    const v = floorVersion(ctx, file, "ai");
    if (fn === "streamText" && v && atLeast(v, [7, 0, 136])) return { ...add(`timeout: { firstChunkMs: ${MS}, chunkMs: ${MS} }`), silence: true };
    return no(`${what} streams its answer, and one overall time limit would cut off a long but healthy stream.`, [
      fn === "streamText"
        ? `With version 7.0.136 or later of the ai package, add timeout: { firstChunkMs: ${MS}, chunkMs: ${MS} } to streamText(): it stops only when nothing arrives for ${SEC} seconds.`
        : `Create an AbortController, pass its signal as abortSignal, and abort it when no new part arrives for ${SEC} seconds.`,
      "Pass the request's own abort signal as well, so the call stops when the visitor leaves.",
    ]);
  }
  if (isObject(c, args[0]) && props(c, args[0].start).some((p) => /^(?:tools|stopWhen|maxSteps|experimental_\w*steps)$/i.test(p.key))) return no(`${what} can take several steps with tools, so one limit on the whole run could stop good work halfway.`, [
    "Measure how long a normal run takes, then add abortSignal: AbortSignal.timeout(milliseconds) with a number above that.",
    `With version 6.0.23 or later of the ai package you can limit each step instead: timeout: { stepMs: ${MS} }. A step includes the time your own tools take.`,
  ]);
  return add(`abortSignal: AbortSignal.timeout(${MS})`);
}

/** Runs fn on each match of re in the code. More calls than any real file has are not all checked: give up. */
function each(c, out, re, fn) {
  let n = 0;
  for (const m of c.mask.matchAll(re)) {
    if (++n > 200) throw TOO_COMPLEX;
    const r = fn(m);
    if (r) out.push({ line: lineAt(c, m.index), ...r });
  }
}

const OTHER_JS = /(?<![\w$.])new\s+((?:Azure)?Chat(?:OpenAI|Anthropic|Google\w*|Vertex\w*|Groq|Mistral\w*|Ollama|Bedrock\w*)|Replicate|Cohere\w*|HfInference|InferenceClient|Ollama|BedrockRuntimeClient|VertexAI|Portkey)\s*\(/g;
function jsTargets(c, ctx, file, scope) {
  const imports = jsImports(c);
  const out = [];
  each(c, out, JS_CTOR, (m) => jsClient(c, ctx, file, m, imports, scope));
  each(c, out, /(?<![\w$.])fetch\s*\(/g, (m) => jsFetch(c, file, m));
  each(c, out, /(?<![\w$.])axios(?:\s*\.\s*post)?(?:\s*<[^()]{1,80}>)?\s*\(/g, (m) => jsAxios(c, file, m, imports));
  each(c, out, AI_CALL, (m) => jsAiSdk(c, ctx, file, m, imports));
  each(c, out, OTHER_JS, (m) => no(`This file also calls a model through ${m[1]}, whose time limit Caelo does not know how to set.`));
  each(c, out, /(?<![\w$.])axios\s*\.\s*(create|request)\s*\(/g, (m) => no(`This file also makes requests through axios.${m[1]}(), which needs its own time limit.`));
  // A fetch that is not the built-in one: a package, a parameter or the project's own function.
  if (out.some((t) => t.what === "fetch()") && (imports.has("fetch") || /\bfunction\s+fetch\b|(?<![\w$.])fetch\s*[,}=)]/.test(c.mask))) out.unshift(no("fetch in this file is not only the built-in one, so it may not accept an abort signal."));
  for (const [local, i] of imports) if (i.module === "ai" && i.imported !== local && /^(?:generate|stream)(?:Text|Object)$/.test(i.imported)) out.unshift(no(`This file imports ${i.imported} under another name.`));
  return out;
}

// ---- Python ---------------------------------------------------------------------------------------
// openai 3.66.0 and anthropic 2.19.0 _base_client.py: `timeout` on the client, in seconds, 10 minutes by
// default, per attempt. The limit is on the wait for the next piece of data, so a healthy stream goes on.
const PY_CTOR = /(?<![\w.])(?:([A-Za-z_]\w*)\s*\.\s*)?((?:Async)?(?:Azure)?OpenAI|(?:Async)?Anthropic(?:Bedrock|Vertex)?|(?:Async)?Groq)\s*\(/g;
function pyClient(c, file, m, imports) {
  const [, prefix, name] = m;
  const what = `${name}()`;
  const module = /OpenAI/.test(name) ? "openai" : /Groq/.test(name) ? "groq" : "anthropic";
  if (module === "groq") return alreadyMinute(name, `${name}(timeout=20, max_retries=1)`); // groq 1.7.0 _constants.py
  const from = imports.get(prefix || name);
  if (!from || from.module !== module || from.imported !== (prefix ? "*" : name)) return unknownImport(what, module);
  if (rebound(c, prefix || name)) return twice(what, prefix || name);
  const open = m.index + m[0].length - 1;
  const by = wrapper(c, m.index, open);
  if (by) return wrapped(what, by);
  const args = kwargs(c, open);
  if (args.some((a) => a.key === "**" || !a.key)) return unpacked(what);
  if (args.some((a) => a.key === "timeout")) return already(what, "timeout");
  if (args.some((a) => a.key === "http_client")) return no(`${what} is given its own http_client, which has its own time limits.`);
  if (LOCAL.test(resolved(c, { start: open, end: c.close.get(open) }))) return onOwnMachine(what);
  const edits = addItem(c, file, open, `timeout=${SEC}`);
  return edits ? { what, now: TEN_MINUTES, retries: true, silence: true, client: true, edits } : variable(what);
}

// google-genai 3.9.0 and 1.0.0 types.py HttpOptions: timeout in milliseconds (a dict is accepted), none by
// default, also sent to Google as the server's deadline. 0.3.0 has no such option.
function pyGenai(c, ctx, file, m, imports, scope) {
  const what = `genai.${m[1]}()`;
  if (m[1] === "GenerativeModel") return no("The older google.generativeai package takes its time limit on each call, not on the model.", [
    `Add request_options={"timeout": ${SEC}} to each generate_content() and send_message() call (seconds).`,
    "Google has replaced this package with google-genai, where one setting on the client covers every call.",
  ]);
  const from = imports.get("genai");
  if (from?.module !== "google" || from.imported !== "genai") return unknownImport("genai", "google-genai");
  if (rebound(c, "genai")) return twice(what, "genai");
  const open = m.index + m[0].length - 1;
  const by = wrapper(c, m.index, open);
  if (by) return wrapped(what, by);
  const args = kwargs(c, open);
  if (args.some((a) => a.key === "**" || !a.key)) return unpacked(what);
  if (args.some((a) => a.key === "http_options")) return no(`${what} already has http_options.`, [`Add a timeout to those http_options, in milliseconds: "timeout": ${MS}.`]);
  if (memo(ctx, "old genai", () => ctx.files().some((f) => /(?:^|\/)(?:requirements[\w.-]*\.txt|pyproject\.toml)$/.test(f) && /google-genai[^\n]{0,80}(?:(?:==|~=|<=?)\s{0,5}0\.|<\s{0,5}1\b(?!\.\d{0,5}[1-9]))/.test(ctx.read(f) || "")))) return no("The pinned google-genai version may be older than its timeout option.");
  if (scope.some((s) => s.streams)) return streamed(what);
  const edits = addItem(c, file, open, `http_options={"timeout": ${MS}}`);
  return edits ? { what, now: "sets no time limit at all", client: true, edits } : variable(what);
}

// requests 2.34.2 api.py and the standard library's urllib.request.urlopen: timeout= on each call, in
// seconds, none by default. It limits the wait for the next piece of data, not the whole answer.
// post(url, data=None, json=None, **kwargs) takes it by name only; urlopen(url, data=None, timeout=...)
// also takes it as the third argument, where a second one by name is a TypeError.
function pyRequest(c, file, m, imports) {
  const open = m.index + m[0].length - 1;
  const call = { start: open, end: c.close.get(open) };
  const args = kwargs(c, open);
  const url = args.find((a) => a.key === "url") || args.find((a) => !a.key);
  if (target(c, url ? url.value : call, call) !== "model") return null;
  const callee = m[0].replace(/[\s(]/g, "");
  const what = `${callee}()`;
  const positional = args.filter((a) => !a.key).length;
  if (args.some((a) => a.key === "timeout") || (/urlopen/.test(callee) && positional > 2)) return already(what, "timeout");
  if (positional > 3) return no(`${what} gets more arguments than it accepts, so this call fails with or without a time limit.`);
  if (/^(?:requests|urllib)/.test(callee) && rebound(c, callee.split(".")[0])) return twice(what, callee.split(".")[0]);
  if (/^session/.test(m[0])) {
    const makers = memo(c, "sessions", () => [...c.mask.matchAll(/\bsession\s*(?::[^=\n]{1,60})?=\s*([\w.]+)\s*\(|(?<![\w.])([\w.]{1,80})\s{0,5}\([^\n]{0,300}\)\s{1,5}as\s{1,5}session\b/g)].map((s) => s[1] || s[2]));
    if (makers.some((s) => /^httpx\./.test(s))) return no("This session is an httpx client, which already gives up after 5 seconds without data.", ["Decide how long a model may stay silent and set it when you create the client, for example httpx.Client(timeout=30)."]);
    if (makers.some((s) => /ClientSession$/.test(s)) || imports.has("aiohttp")) return no("This session is an aiohttp session, which waits up to 5 minutes for a whole answer by default.", [`Create it with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=${SEC})), or use sock_read=${SEC} in place of total when the answer is streamed.`]);
    if (!makers.length || !makers.every((s) => s === "requests.Session" || s === "requests.session" || (s === "Session" && imports.get("Session")?.module === "requests"))) return no("This file does not show what kind of session this is, so its options are not known.");
  } else if (/^requests/.test(m[0]) && imports.get("requests")?.module !== "requests") return unknownImport("requests", "requests");
  if (args.some((a) => a.key === "**")) return unpacked(what);
  if (url && LOCAL.test(resolved(c, url.value))) return onOwnMachine(what);
  const edits = addItem(c, file, open, `timeout=${SEC}`);
  return edits ? { what, now: "sets no time limit by default", silence: true, edits } : variable(what);
}

const OTHER_PY = /(?<![\w.])(Chat(?:OpenAI|Anthropic|Google\w*|Groq|Ollama|Bedrock)|AzureChatOpenAI|litellm\s*\.\s*a?completion|aiohttp\s*\.\s*ClientSession|replicate\s*\.\s*run|cohere\s*\.\s*\w{0,40}Client\w{0,40})\s*\(|\bopenai\s*\.\s*(?:chat|ChatCompletion|Completion|responses|images)\b/g;
function pyTargets(c, ctx, file, scope) {
  const imports = pyImports(c);
  const out = [];
  each(c, out, /\b(?:requests|session)\s*\.\s*post\s*\(|\burllib\.request\.urlopen\s*\(/g, (m) => pyRequest(c, file, m, imports));
  each(c, out, PY_CTOR, (m) => pyClient(c, file, m, imports));
  each(c, out, /\bgenai\s*\.\s*(GenerativeModel|Client)\s*\(/g, (m) => pyGenai(c, ctx, file, m, imports, scope));
  each(c, out, OTHER_PY, (m) => no(`This file also calls a model through ${(m[1] || m[0]).replace(/\s/g, "")}, which needs its own time limit.`));
  each(c, out, /\brequests\s*\.\s*request\s*\(/g, () => no("This file also makes requests through requests.request(), which needs its own time limit."));
  for (const [local, i] of imports) if (/^(?:requests|urllib\.request)$/.test(i.module) && /^(?:post|request|urlopen)$/.test(i.imported)) out.push(no(`This file also makes requests through ${local}(), which needs its own time limit.`));
  for (const [local, i] of imports) if (local !== i.imported && /^(?:openai|anthropic)$/.test(i.module) && /^(?:Async)?(?:Azure)?(?:OpenAI|Anthropic)/.test(i.imported)) out.push(no(`This file imports ${i.imported} under another name.`));
  return out;
}

// ---- The proposal ---------------------------------------------------------------------------------
const PLACE_JS = [
  [/OpenAI|Anthropic/, (n) => `Set it where the client is created, in milliseconds: new ${n}({ timeout: ${MS} }).`],
  [/GoogleGenAI/, () => `Set it where the client is created, in milliseconds: new GoogleGenAI({ httpOptions: { timeout: ${MS} } }).`],
  [/GoogleGenerativeAI/, () => `Set it as the second argument, in milliseconds: getGenerativeModel({ model }, { timeout: ${MS} }).`],
  [/Mistral/, () => `Set it where the client is created, in milliseconds: new Mistral({ timeoutMs: ${MS} }).`],
  [/axios/, () => `Add timeout: ${MS} (milliseconds) to the axios request config.`],
  [/fetch/, () => `Add signal: AbortSignal.timeout(${MS}) (milliseconds) to the fetch options.`],
  [/Text|Object/, () => "Pass abortSignal: AbortSignal.timeout(milliseconds) to the AI SDK call."],
];
const PLACE_PY = [
  [/OpenAI|Anthropic/, (n) => `Set it where the client is created, in seconds: ${n}(timeout=${SEC}).`],
  [/genai/, () => `Set it where the client is created, in milliseconds: genai.Client(http_options={"timeout": ${MS}}).`],
  [/requests|session|urlopen/, () => `Add timeout=${SEC} (seconds) to the call.`],
];
const CATCH = "Catch the timeout error around the call and show a clear message, such as 'The AI is busy, please try again'.";

function manual(finding, python, why, steps, after = []) {
  const called = /^(?:new )?([\w.]+)\(\)/.exec(finding.value || "")?.[1] || "";
  const place = (python ? PLACE_PY : PLACE_JS).find(([re]) => re.test(called));
  const usual = [place ? place[1](called) : "Set an explicit time limit on the model call, using the option your library documents."];
  return { tier: "manual", title: "Give the model call a time limit", why, edits: [], secrets: [], manual: [...(steps || usual), ...after, CATCH] };
}

// A time limit passed with one call replaces the client's, in all of these SDKs. Only calls on the client
// count: a web route's .post() or a prompt that says "timeout" sets no limit on the model.
const CALL = /\.\s*(?:create|parse|stream|complete|request|post|generate_?[cC]ontent\w*|send_?[mM]essage\w*|with_?[oO]ptions)\s*\(/g;
// timeout or timeoutMs as an option key ({ timeout: 1 }, { timeout }) or keyword (timeout=1), in code.
const LIMIT_KEY = /(?<![\w$.])timeout(?:Ms)?\s*(?:[:=](?!=)|[,})])/;
// The same key written as a string, in a dict or object literal ({"timeout": 1}).
const QUOTED_KEY = /['"]timeout(?:Ms)?['"]\s*:/;
const SDK_START = /^(?:new\s*)?(?:[A-Za-z_][\w$]*\.)?(?:(?:Async)?(?:Azure)?OpenAI|(?:Async)?Anthropic(?:Bedrock|Vertex)?|GoogleGenAI|GoogleGenerativeAI|Mistral|(?:Async)?Groq|Together|Cerebras)\(|^genai\.Client\(/;
const ASSIGN = /(?<![\w$.])((?:this|self)\s*\.\s*[\w$]+|[\w$]+)\s*(?::[^=\n;]{1,80})?=(?![=>])\s*(?:await\s+)?([^\n;]{1,200})/g;
const squash = (s) => s.replace(/\s+|\?(?=\.)/g, "");
const onName = (chain, names) => [...names].some((n) => chain === n || chain.startsWith(`${n}.`));
/** Names in this file that hold the model client, or something made from it (client.getGenerativeModel()). */
function clientBindings(c, start) {
  const names = new Set(start);
  const found = [...c.mask.matchAll(ASSIGN)].slice(0, 2000).map((m) => [squash(m[1]), squash(m[2])]);
  for (let pass = 0; pass < 3; pass++) for (const [name, rhs] of found) if (SDK_START.test(rhs) || onName(rhs.split("(")[0], names)) names.add(name);
  return names;
}
/** The names the client file gives its clients, as other files import them. */
const exportedClients = (ctx, file) => memo(ctx, `clients ${file}`, () => {
  const c = parsed(ctx, file);
  if (!c) return new Set();
  const out = new Set([...clientBindings(c, [])].filter((n) => !n.includes(".")));
  if (/\bexport\s+default\s+new\s/.test(c.mask)) out.add("default");
  return out;
});
function limitsCalls(ctx, { file }, clientFile) {
  const c = parsed(ctx, file);
  if (!c) return false;
  if (!LIMIT_KEY.test(c.mask) && !QUOTED_KEY.test(c.plain) && !/\bwith_?[oO]ptions\s*\(/.test(c.mask)) return false;
  const exported = exportedClients(ctx, clientFile);
  const start = [];
  if (file !== clientFile) {
    for (const [local, i] of c.python ? pyImports(c) : jsImports(c)) {
      if (exported.has(i.imported)) start.push(local);
      if (i.imported === "*") for (const n of exported) start.push(`${local}.${n}`, `${i.module}.${n}`);
    }
  }
  const names = clientBindings(c, start);
  if (!names.size) return false;
  return [...c.mask.matchAll(CALL)].some((m) => {
    const chain = squash(/((?:[\w$]+\s*\??\.\s*)*[\w$]+)\s*$/.exec(c.mask.slice(Math.max(0, m.index - 300), m.index))?.[1] || "");
    if (!onName(chain, names)) return false;
    const args = items(c, m.index + m[0].length - 1);
    if (args.some((a) => LIMIT_KEY.test(c.mask.slice(a.start, a.end)) || QUOTED_KEY.test(c.plain.slice(a.start, a.end)))) return true;
    // Options that are unpacked or named come from elsewhere in the file, where the limit may be.
    const code = args.map((a) => c.mask.slice(a.start, a.end));
    return c.python ? code.some((a) => a.startsWith("**")) : code.slice(1).some((a) => !a.startsWith("{") || a.includes("..."));
  });
}

export function proposeTimeout(ctx, finding) {
  if (ctx.read(finding.file) === null) return null;
  try { return timeoutEdit(ctx, finding); } catch (error) {
    if (error !== TOO_COMPLEX) throw error;
    return manual(finding, /\.py$/i.test(finding.file), "This code is too long, or used in too many places, for Caelo to check every call that a limit would touch.");
  }
}

function timeoutEdit(ctx, finding) {
  const { file } = finding;
  const python = /\.py$/i.test(file);
  const c = parsed(ctx, file);
  if (!c) return manual(finding, python, "Caelo could not read the structure of this file with certainty, so it will not edit it.");
  // The file itself comes first; the files that use it show what its client is used for.
  const scope = [file, ...importers(ctx, file)].map((rel) => facts(ctx, rel));
  const found = (python ? pyTargets : jsTargets)(c, ctx, file, scope);
  const refusal = found.find((t) => !t.edits);
  if (refusal) return manual(finding, python, refusal.why, refusal.steps);
  const first = found.find((t) => t.line === finding.line);
  if (!first) return manual(finding, python, "Caelo could not tie this finding to one call it knows how to change.");
  const own = found.some((t) => t.client) && scope.find((s) => limitsCalls(ctx, s, file));
  if (own) return manual(finding, python, `${own.file} sets its own time limit on each call, which replaces the one on the client.`, [`Make the limit on those calls ${SEC} seconds or less, unless you have measured that good answers take longer.`]);
  for (const { file: where, slow } of [...scope, ...modelSettings(ctx, scope), ...hostSettings(ctx, scope)]) {
    if (slow) return manual(finding, python, `A good answer here can take longer than a minute (${where} ${slow}), so a ${SEC} second limit could cut it off.`, null, [`Use a number above the longest normal answer you have measured, not the ${SEC} seconds shown here.`]);
  }
  // Two old Google clients in one file name the same getGenerativeModel() calls: keep one edit per place.
  const edits = [...new Map(found.flatMap((t) => t.edits).map((e) => [e.start, e])).values()];
  return {
    tier: "review",
    title: `Give ${[...new Set(found.map((t) => t.what))].join(" and ")} a ${SEC} second time limit`,
    why: `${first.what} ${first.now}, so a stuck provider can hang your app; this gives up after ${SEC} seconds${first.silence ? " without data" : ""}${first.retries ? " on each try" : ""}.`,
    edits,
    secrets: [],
    manual: [
      `Check that your longest normal answer arrives within ${SEC} seconds, and raise the number if it does not.`,
      CATCH,
      ...(found.some((t) => t.retries) ? [`The client still retries twice, so the worst case is about 3 minutes; set ${python ? "max_retries=1" : "maxRetries: 1"} next to the timeout if that is too long for your host.`] : []),
      ...(STREAMS.test(c.plain) ? ["A stream that keeps sending data is not cut off by this limit."] : []),
    ],
  };
}
