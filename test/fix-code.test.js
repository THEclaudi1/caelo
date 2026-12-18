// The AI-code fixers (lib/fix/fixers-code.js): timeouts, swallowed arithmetic, rate limits and prompt
// caching. The harness does what the engine does: build ctx, ask for a proposal, apply the edits in
// memory, write them to a temp copy and rescan. Every edit must clear its finding, add no other and leave
// valid syntax (parsed, never run). The negative twins are code where an edit would be a guess: the answer
// has to be `manual`, with steps and no edit.
import { test } from "node:test";
import assert from "node:assert/strict";
import module from "node:module";
import vm from "node:vm";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";
import { fixers } from "../lib/fix/fixers-code.js";

process.env.GIT_CEILING_DIRECTORIES = tmpdir();
delete process.env.CAELO_CANDIDATE_RULES;

const NT = "ai-reliability.no-timeout";
const FM = "accounting.fallback-swallows-math";
const RL = "ai-spend.no-rate-limit";
const PC = "ai-spend.no-prompt-cache";

// ---- Harness ---------------------------------------------------------------------------------------
const made = [];
test.after(() => { for (const d of made) rmSync(d, { recursive: true, force: true }); });
function write(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "fix-code-"));
  made.push(dir);
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), text);
  }
  return dir;
}
const scan = (files) => scanDir(write(files), { candidates: true }).findings;
const makeCtx = (files, findings) => ({
  root: "/x", findings,
  read: (rel) => (Object.hasOwn(files, rel) ? files[rel] : null),
  exists: (rel) => Object.hasOwn(files, rel),
  files: () => Object.keys(files),
  tracked: () => null, ignored: () => null,
});
function applyEdits(files, edits) {
  const out = { ...files };
  const byFile = new Map();
  for (const e of edits) {
    assert.ok(!e.create, "these fixers never create files");
    assert.ok(Number.isInteger(e.start) && Number.isInteger(e.end) && e.start <= e.end && e.end <= files[e.file].length);
    byFile.set(e.file, [...(byFile.get(e.file) || []), e]);
  }
  for (const [file, list] of byFile) {
    list.sort((a, b) => b.start - a.start);
    for (let i = 1; i < list.length; i++) assert.ok(list[i].end <= list[i - 1].start && list[i].start !== list[i - 1].start, "edits overlap or share a position");
    for (const e of list) out[file] = out[file].slice(0, e.start) + e.text + out[file].slice(e.end);
  }
  return out;
}
const PYTHON = ["python3", "python"].find((p) => spawnSync(p, ["-I", "-c", "import ast"]).status === 0);
const emitWarning = process.emitWarning;
process.emitWarning = (w, ...a) => (/stripTypeScriptTypes/.test(String(w)) ? undefined : emitWarning.call(process, w, ...a));
function assertSyntax(rel, text) {
  if (/\.py$/.test(rel)) {
    if (!PYTHON) return;
    const r = spawnSync(PYTHON, ["-I", "-c", "import ast,sys; ast.parse(sys.stdin.buffer.read())"], { input: text });
    assert.equal(r.status, 0, `${rel}: ${r.stderr}`);
    return;
  }
  let js = text;
  if (/\.[cm]?ts$/.test(rel)) {
    if (!module.stripTypeScriptTypes) return; // Node before 22.13 cannot read TypeScript
    js = module.stripTypeScriptTypes(text);
  }
  js = js.replace(/^import\b[^;'"]*['"][^'"]+['"];?/gm, "").replace(/^export default\s+/gm, "").replace(/^export\s+/gm, "");
  new vm.Script(`(async function () {\n${js}\n})`, { filename: rel }); // compiled, never called
}
const key = (f) => `${f.ruleId}|${f.file}`;

/** Scan, then ask the fixer about the first finding of `rule`. Checks what holds for every proposal. */
function run(rule, files) {
  const before = scan(files);
  const finding = before.find((f) => f.ruleId === rule);
  assert.ok(finding, `fixture must trigger ${rule}; got ${before.map((f) => f.ruleId)}\n${Object.values(files).join("\n")}`);
  const proposal = fixers.find((f) => f.rules.includes(rule)).propose(makeCtx(files, before), finding);
  assert.ok(["review", "manual"].includes(proposal?.tier), "these fixes are never safe to apply unseen");
  for (const s of [proposal.title, proposal.why, ...proposal.manual]) {
    assert.ok(typeof s === "string" && s.length > 10);
    assert.doesNotMatch(s, /[\u2013\u2014]|undefined|\[object|NaN/);
  }
  assert.deepEqual(proposal.secrets, []);
  if (proposal.tier === "manual") { assert.deepEqual(proposal.edits, []); assert.ok(proposal.manual.length > 0); }
  else assert.ok(proposal.edits.length > 0);
  return { before, proposal };
}
/** The edit clears the finding, adds nothing and parses. */
function fixed(rule, files) {
  const { before, proposal } = run(rule, files);
  assert.equal(proposal.tier, "review", [proposal.why, ...proposal.manual].join("\n"));
  const after = applyEdits(files, proposal.edits);
  for (const rel of new Set(proposal.edits.map((e) => e.file))) assertSyntax(rel, after[rel]);
  const found = scan(after);
  assert.deepEqual(found.filter((f) => f.ruleId === rule).map(key), []);
  const old = new Set(before.map(key));
  assert.deepEqual(found.filter((f) => !old.has(key(f))).map(key), [], "no new finding");
  return { after, proposal };
}
function refused(rule, files, reason) {
  const { proposal } = run(rule, files);
  assert.equal(proposal.tier, "manual", JSON.stringify(proposal.edits));
  if (reason) assert.match([proposal.why, ...proposal.manual].join("\n"), reason);
}
const lines = (...l) => l.join("\n") + "\n";
/** For code the scanner does not flag today: the fixer itself must still make no edit. `at` is text on the finding's line. */
function noEdit(rule, files, at, reason, value = "1 AI route") {
  const file = Object.keys(files).find((f) => files[f].includes(at));
  const finding = { ruleId: rule, file, line: files[file].slice(0, files[file].indexOf(at)).split("\n").length, value, title: "t" };
  const proposal = fixers.find((f) => f.rules.includes(rule)).propose(makeCtx(files, [finding]), finding);
  assert.equal(proposal?.tier, "manual", JSON.stringify(proposal?.edits));
  if (reason) assert.match([proposal.why, ...proposal.manual].join("\n"), reason);
}
const R = "app/api/chat/route.ts";

// ---- Timeouts: OpenAI and Anthropic SDKs, JavaScript ------------------------------------------------
const sdkRoute = (ctor, { imp = 'import OpenAI from "openai";', model = "gpt-4o-mini", extra = "", call } = {}) => lines(
  imp,
  `const client = ${ctor};`,
  "export async function POST(req: Request) {",
  "  const { messages } = await req.json();",
  call || `  const r = await client.chat.completions.create({ model: "${model}", messages${extra} });`,
  "  return Response.json(r);",
  "}",
);
const ANTHROPIC = { imp: 'import Anthropic from "@anthropic-ai/sdk";', call: '  const r = await client.messages.create({ model: "claude-haiku-4-5", max_tokens: 500, messages });' };
const KEY = "apiKey: process.env.OPENAI_API_KEY";

test("timeout, OpenAI JS: the option goes on the client, in milliseconds, whatever the layout", () => {
  for (const [ctor, want] of [
    ["new OpenAI()", "new OpenAI({ timeout: 60000 })"],
    ["new OpenAI({})", "new OpenAI({ timeout: 60000 })"],
    [`new OpenAI({ ${KEY} })`, `new OpenAI({ ${KEY}, timeout: 60000 })`],
    [`new OpenAI({${KEY}})`, `new OpenAI({${KEY}, timeout: 60000})`],
    [`new OpenAI({ ${KEY}, })`, `new OpenAI({ ${KEY}, timeout: 60000, })`],
    [`new OpenAI({\n  ${KEY},\n})`, `new OpenAI({\n  ${KEY},\n  timeout: 60000,\n})`],
    [`new OpenAI({\n  ${KEY} // from the host, not {here}\n})`, `new OpenAI({\n  ${KEY}, // from the host, not {here}\n  timeout: 60000\n})`],
    [`new OpenAI({\n  ${KEY}, // key\n  /* last, } */\n})`, `new OpenAI({\n  ${KEY}, // key\n  /* last, } */\n  timeout: 60000,\n})`],
  ]) {
    const { after, proposal } = fixed(NT, { [R]: sdkRoute(ctor) });
    assert.ok(after[R].includes(want), after[R]);
    assert.match(proposal.why, /60 seconds/);
  }
});

test("timeout, OpenAI JS: CRLF files stay CRLF", () => {
  const { after } = fixed(NT, { [R]: sdkRoute(`new OpenAI({\n  ${KEY},\n})`).replace(/\n/g, "\r\n") });
  assert.doesNotMatch(after[R], /[^\r]\n/);
  assert.match(after[R], /\r\n {2}timeout: 60000,\r\n\}\)/);
});

test("timeout, Anthropic and Azure JS clients, require() and lazy clients", () => {
  fixed(NT, { [R]: sdkRoute("new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY })", ANTHROPIC) });
  fixed(NT, { [R]: sdkRoute("new AzureOpenAI({ apiVersion: '2024-10-21' })", { imp: 'import { AzureOpenAI } from "openai";' }) });
  fixed(NT, { "server.js": lines(
    "const express = require('express');", "const OpenAI = require('openai');", "const app = express();", "let client = null;",
    "function getClient() {", "  if (!client) client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });", "  return client;", "}",
    "app.post('/chat', async (req, res) => {", "  const r = await getClient().chat.completions.create({ model: 'gpt-4o-mini', messages: req.body.messages });", "  res.json(r);", "});", "app.listen(3000);",
  ) });
});

test("timeout, SDK streaming: the JS client timer stops at the response headers, so a stream is safe", () => {
  const { proposal } = fixed(NT, { [R]: sdkRoute("new OpenAI()", { extra: ", stream: true" }) });
  assert.match(proposal.manual.join(" "), /stream/i);
});

test("timeout, every model client in the file is fixed, or none", () => {
  const two = (second) => lines(
    'import OpenAI from "openai";', 'import Anthropic from "@anthropic-ai/sdk";',
    "const openai = new OpenAI();", `const claude = ${second};`,
    "export async function POST(req: Request) {", "  const { q } = await req.json();",
    '  const a = await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [{ role: "user", content: q }] });',
    '  const b = await claude.messages.create({ model: "claude-haiku-4-5", max_tokens: 300, messages: [{ role: "user", content: q }] });',
    "  return Response.json({ a, b });", "}",
  );
  const { after } = fixed(NT, { [R]: two("new Anthropic()") });
  assert.equal(after[R].match(/timeout: 60000/g).length, 2);
  refused(NT, { [R]: two("new Anthropic(shared)") }, /variable/);
});

test("timeout, SDK clients it must refuse", () => {
  const OA = 'import OpenAI from "openai";\n';
  refused(NT, { [R]: sdkRoute("wrapOpenAI(new OpenAI())", { imp: OA + 'import { wrapOpenAI } from "langsmith/wrappers";' }) }, /wrap/);
  refused(NT, { [R]: sdkRoute("new OpenAI({ apiKey: k(), fetch: myFetch })", { imp: OA + 'import { myFetch, k } from "./f";' }) }, /fetch/);
  // The scanner is quiet about a client whose options are spread in, so this one sits behind a plain client.
  refused(NT, { [R]: sdkRoute("new OpenAI();\nconst second = new OpenAI({ ...shared })", { imp: OA + 'import { shared } from "./f";' }) }, /spread/);
  // Another package's class, or another class, under the official name.
  refused(NT, { [R]: sdkRoute("new OpenAI()", { imp: 'import { observeOpenAI as OpenAI } from "langfuse";\nimport type Types from "openai";' }) }, /import/);
  refused(NT, { [R]: sdkRoute("new OpenAI()", { imp: 'import { Other as OpenAI } from "openai";' }) }, /import/);
});

test("timeout, SDKs that already give up after a minute get steps, not a no-op edit", () => {
  refused(NT, { [R]: sdkRoute("new Groq({ apiKey: process.env.GROQ_API_KEY })", { imp: 'import Groq from "groq-sdk";' }) }, /already/);
});

test("timeout, work that can run past a minute is never capped at one", () => {
  for (const o of [
    { model: "o3" }, { model: "gpt-5-pro" }, { model: "gpt-5" },
    { model: "gpt-5-mini" }, { extra: ', reasoning_effort: "high"' }, { extra: ", max_tokens: 16000" }, { extra: ", max_tokens: 6000" },
    { extra: ', tools: [{ type: "web_search_preview" }]' }, { extra: "}); const prompt = ({ p: 'Write a long-form report'" },
    { extra: "}); const audio = ({ mimeType: 'audio/webm'" },
    { call: '  const r = await client.images.generate({ model: "gpt-image-1", prompt: messages });' },
  ]) refused(NT, { [R]: sdkRoute("new OpenAI()", o) }, /longer than a minute/);
  // Work nobody waits for, and answers whose length the caller picks.
  refused(NT, { ...py("from openai import OpenAI", "client = OpenAI()", 'r = client.responses.create(model="gpt-4o", input=body["text"])'), "tasks.py": "from celery import shared_task\nfrom main import chat\n@shared_task\ndef chat_task(body):\n    return chat(body)\n" }, /tasks\.py runs as a background job/);
  refused(NT, { [R]: sdkRoute("new OpenAI()", { extra: "}); const ask = ({ p: `Generate ${questionCount} questions`" }) }, /as many items/);
  // The model's name set in another file, and the host's own limit for this route.
  refused(NT, { "lib/config.ts": 'export const CHAT_MODEL = "o3";\n', [R]: sdkRoute("new OpenAI()", { imp: 'import OpenAI from "openai";\nimport { CHAT_MODEL } from "@/lib/config";' }).replace('"gpt-4o-mini"', "CHAT_MODEL") }, /lib\/config\.ts uses a slow/);
  fixed(NT, { "lib/config.ts": 'export const CHAT_MODEL = "gpt-4o-mini";\n', [R]: sdkRoute("new OpenAI()", { imp: 'import OpenAI from "openai";\nimport { CHAT_MODEL } from "@/lib/config";' }).replace('"gpt-4o-mini"', "CHAT_MODEL") });
  refused(NT, { "vercel.json": JSON.stringify({ functions: { [R]: { maxDuration: 300 } } }), [R]: sdkRoute("new OpenAI()") }, /300 seconds/);
  refused(NT, { [R]: "export const maxDuration = 300;\n" + sdkRoute("new OpenAI()") }, /300 seconds/);
  refused(NT, { [R]: sdkRoute("new Anthropic()", { ...ANTHROPIC, call: '  const r = await client.messages.create({ model: "claude-sonnet-4-5", max_tokens: 4000, thinking: { type: "enabled", budget_tokens: 2000 }, messages });' }) }, /longer than a minute/);
});

test("timeout, a shared client is judged by the files that use it", () => {
  const lib = lines('import OpenAI from "openai";', `export const openai = new OpenAI({ ${KEY} });`);
  const user = (body) => lines('import { openai } from "@/lib/openai";', "export async function POST(req: Request) {", "  const { q } = await req.json();", `  const r = await ${body};`, "  return Response.json(r);", "}");
  const chat = 'openai.chat.completions.create({ model: "gpt-4o-mini", messages: [{ role: "user", content: q }] })';
  fixed(NT, { "lib/openai.ts": lib, [R]: user(chat) });
  refused(NT, { "lib/openai.ts": lib, [R]: user(chat), "app/api/img/route.ts": user('openai.images.generate({ model: "gpt-image-1", prompt: q })') }, /app\/api\/img\/route\.ts/);
});

// ---- Timeouts: Google -------------------------------------------------------------------------------
const gem = (call) => lines('import { GoogleGenAI } from "@google/genai";', "const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });", "export async function POST(req: Request) {", "  const { q } = await req.json();", `  const r = await ${call};`, "  return Response.json(r);", "}");
test("timeout, Google Gen AI JS: httpOptions.timeout on the client; streams are refused", () => {
  const one = 'ai.models.generateContent({ model: "gemini-2.5-flash", contents: q })';
  const { after } = fixed(NT, { [R]: gem(one) });
  assert.match(after[R], /new GoogleGenAI\(\{ apiKey: process\.env\.GEMINI_API_KEY, httpOptions: \{ timeout: 60000 \} \}\)/);
  refused(NT, { [R]: gem(one.replace("generateContent(", "generateContentStream(")) }, /stream/);
  refused(NT, { [R]: gem(one.replace("2.5-flash", "2.5-flash-image")) }, /longer than a minute/);
});

test("timeout, legacy Google SDK: the option belongs on getGenerativeModel, not the constructor", () => {
  const t = (arg) => lines('import { GoogleGenerativeAI } from "@google/generative-ai";', "const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY!);", "export async function POST(req: Request) {", "  const { q } = await req.json();", `  const model = genAI.getGenerativeModel(${arg});`, "  const r = await model.generateContent(q);", "  return Response.json({ t: r.response.text() });", "}");
  const { after } = fixed(NT, { [R]: t('{ model: "gemini-2.0-flash" }') });
  assert.match(after[R], /getGenerativeModel\(\{ model: "gemini-2\.0-flash" \}, \{ timeout: 60000 \}\)/);
  assert.match(after[R], /new GoogleGenerativeAI\(process\.env\.GEMINI_API_KEY!\)/);
  refused(NT, { [R]: t('{ model: "gemini-2.0-flash" }, opts') }, /variable/);
});

test("timeout, Mistral JS: timeoutMs on the client; streams are refused", () => {
  const t = (call) => ({ [R]: lines('import { Mistral } from "@mistralai/mistralai";', "const client = new Mistral({ apiKey: process.env.MISTRAL_API_KEY });", "export async function POST(req: Request) {", "  const { messages } = await req.json();", `  const r = await client.chat.${call}({ model: "mistral-small-latest", messages });`, "  return Response.json(r);", "}") });
  assert.match(fixed(NT, t("complete")).after[R], /MISTRAL_API_KEY, timeoutMs: 60000 \}\)/);
  refused(NT, t("stream"), /stream/);
});

// ---- Timeouts: fetch and axios ----------------------------------------------------------------------
const URL1 = '"https://api.openai.com/v1/chat/completions"';
const fetchRoute = ({ url = URL1, opts, pre = "", head = "const res = await", tail = "  const data = await res.json();\n  return Response.json(data);", body = 'JSON.stringify({ model: "gpt-4o-mini", messages })' } = {}) => lines(
  ...(pre ? [pre] : []),
  "export async function POST(req: Request) {",
  "  const { messages } = await req.json();",
  `  ${head} fetch(${url}, ${opts || `{\n    method: "POST",\n    headers: { Authorization: \`Bearer \${process.env.OPENAI_API_KEY}\`, "Content-Type": "application/json" },\n    body: ${body},\n  }`});`,
  tail, "}",
);
test("timeout, fetch: an abort signal in the request options", () => {
  const { after } = fixed(NT, { [R]: fetchRoute() });
  assert.match(after[R], /\n {4}body: [^\n]+,\n {4}signal: AbortSignal\.timeout\(60000\),\n {2}\}\);/);
  fixed(NT, { [R]: fetchRoute({ opts: '{ method: "POST", body: JSON.stringify({ model: "gpt-4o-mini", messages }) }' }) });
  fixed(NT, { [R]: fetchRoute({ opts: '{\n    method: "POST", // don\'t ) close {\n    body: JSON.stringify({ model: "gpt-4o-mini", messages })\n  }' }) });
});

test("timeout, fetch: every provider call in a file is fixed, an unrelated fetch is left alone", () => {
  const text = lines("export async function POST(req: Request) {", "  const { messages } = await req.json();",
    '  const prefs = await fetch("https://example.com/prefs");', "  const p = await prefs.json();",
    ...["a", "b"].flatMap((v) => [`  const ${v} = await fetch(${URL1}, {`, '    method: "POST",', '    body: JSON.stringify({ model: "gpt-4o-mini", messages }),', "  });"]),
    "  return Response.json([await a.json(), await b.json(), p]);", "}");
  const { after } = fixed(NT, { [R]: text });
  assert.equal(after[R].match(/AbortSignal\.timeout/g).length, 2);
  assert.match(after[R], /fetch\("https:\/\/example\.com\/prefs"\);/);
});

test("timeout, fetch: shapes it must refuse", () => {
  refused(NT, { [R]: fetchRoute({ body: 'JSON.stringify({ model: "gpt-4o-mini", stream: true, messages })', tail: "  return new Response(res.body);" }) }, /stream/);
  refused(NT, { [R]: fetchRoute({ tail: "  return new Response(res.body);" }) }, /stream/);
  refused(NT, { [R]: fetchRoute({ opts: "options" }) }, /variable/);
  refused(NT, { [R]: fetchRoute({ opts: '{ ...base, method: "POST", body: JSON.stringify({ messages }) }' }) }, /spread/);
  refused(NT, { [R]: fetchRoute({ opts: '{ method: "POST", signal, body: JSON.stringify({ messages }) }' }) }, /signal/);
  refused(NT, { [R]: fetchRoute({ pre: 'import fetch from "node-fetch";' }) }, /fetch/);
  refused(NT, { [R]: fetchRoute({ head: "return", tail: "" }) });
  refused(NT, { [R]: fetchRoute({ head: "const res = await retry(() =>" }).replace("\n  });", "\n  }));") }); // a nested call
  refused(NT, { [R]: fetchRoute({ pre: "const OPENAI = process.env.LOCAL ? 'http://localhost:11434/v1' : 'https://api.openai.com/v1';", url: "`${OPENAI}/chat/completions`" }) }, /own machine/);
});

test("timeout, axios: timeout in the config argument, in milliseconds", () => {
  const t = (call) => ({ "server.js": lines("const express = require('express');", "const axios = require('axios');", "const app = express();", "app.post('/chat', async (req, res) => {", `  const r = await ${call};`, "  res.json(r.data);", "});", "app.listen(3000);") });
  const U = "'https://api.openai.com/v1/chat/completions'";
  const H = "{ headers: { Authorization: `Bearer ${process.env.OPENAI_API_KEY}` } }";
  const B = "{ model: 'gpt-4o-mini', messages: req.body.messages }";
  assert.match(fixed(NT, t(`axios.post(${U}, ${B}, ${H})`)).after["server.js"], /` \}, timeout: 60000 \}\)/);
  assert.match(fixed(NT, t(`axios.post(${U}, ${B})`)).after["server.js"], /messages \}, \{ timeout: 60000 \}\)/);
  assert.match(fixed(NT, t(`axios({ method: 'post', url: ${U}, data: ${B} })`)).after["server.js"], /messages \}, timeout: 60000 \}\)/);
  refused(NT, t(`axios.post(${U}, ${B}, config)`), /variable/);
  refused(NT, t(`axios.post(${U}, ${B}, { ...config })`), /spread/);
  refused(NT, t(`axios.post(${U}, ${B}, { responseType: 'stream' })`), /stream/);
});

// ---- Timeouts: Vercel AI SDK ------------------------------------------------------------------------
const aiRoute = (fn, opts, imp = `import { ${fn} } from "ai";`) => lines(imp, 'import { openai } from "@ai-sdk/openai";', "export async function POST(req: Request) {", "  const { messages } = await req.json();", `  const result = await ${fn}(${opts});`, "  return Response.json(result);", "}");
const pkg = (v) => JSON.stringify({ dependencies: { ai: v, next: "15.0.0" } });
test("timeout, AI SDK: abortSignal for one-step calls", () => {
  for (const fn of ["generateText", "generateObject"]) {
    const { after } = fixed(NT, { [R]: aiRoute(fn, '{ model: openai("gpt-4o-mini"), messages }') });
    assert.match(after[R], /messages, abortSignal: AbortSignal\.timeout\(60000\) \}\)/);
  }
});
test("timeout, AI SDK streams: first-chunk and between-chunk limits, only where the version has them", () => {
  const s = aiRoute("streamText", '{ model: openai("gpt-4o-mini"), messages }');
  const { after } = fixed(NT, { "package.json": pkg("^7.0.136"), [R]: s });
  assert.match(after[R], /timeout: \{ firstChunkMs: 60000, chunkMs: 60000 \}/);
  for (const v of ["^5.0.0", "^6.0.30", "^7.0.0", "latest", "workspace:*"]) refused(NT, { "package.json": pkg(v), [R]: s }, /stream/);
  refused(NT, { [R]: s }, /stream/);
});
test("timeout, AI SDK: agent runs, spreads, variables and other imports are refused", () => {
  refused(NT, { [R]: aiRoute("generateText", '{ model: openai("gpt-4o-mini"), messages, tools, stopWhen: stepCountIs(8) }') }, /step/);
  refused(NT, { [R]: aiRoute("generateText", '{ model: openai("gpt-4o-mini"), ...rest }') }, /spread/);
  refused(NT, { [R]: aiRoute("generateText", "params") }, /variable/);
  refused(NT, { [R]: aiRoute("generateText", '{ model: openai("gpt-4o-mini"), messages }', 'import { generateText, streamText as run } from "ai";') }, /another name/);
  refused(NT, { [R]: aiRoute("generateText", '{ model: openai("gpt-4o-mini"), messages }', 'import { generateText } from "./traced";\nimport { tool } from "ai";') }, /import/);
});

// ---- Timeouts: Python -------------------------------------------------------------------------------
const py = (imp, setup, call) => ({ "main.py": lines("from fastapi import FastAPI", imp, "", "app = FastAPI()", setup, "", '@app.post("/chat")', "def chat(body: dict):", ...call.split("\n").map((l) => "    " + l), "    return r") });
const OA = 'r = client.chat.completions.create(model="gpt-4o-mini", messages=body["messages"])';
test("timeout, OpenAI and Anthropic Python: timeout= on the client, in seconds", () => {
  const ENV = 'api_key=os.environ["OPENAI_API_KEY"]';
  for (const [setup, want] of [
    ["client = OpenAI()", "OpenAI(timeout=60)"],
    [`client = OpenAI(${ENV})`, `OpenAI(${ENV}, timeout=60)`],
    [`client = OpenAI(\n    ${ENV},  # (key\n)`, `OpenAI(\n    ${ENV},  # (key\n    timeout=60,\n)`],
    [`client = OpenAI(\n    ${ENV}  # key\n)`, `OpenAI(\n    ${ENV},  # key\n    timeout=60\n)`],
  ]) assert.ok(fixed(NT, py("import os\nfrom openai import OpenAI", setup, OA)).after["main.py"].includes(want), want);
  fixed(NT, py("from anthropic import AsyncAnthropic", "client = AsyncAnthropic()", 'r = client.messages.create(model="claude-haiku-4-5", max_tokens=500, messages=body["messages"])'));
  // A read timeout counts the silence between chunks, so a normal stream is not cut.
  fixed(NT, py("from openai import OpenAI", "client = OpenAI()", OA.replace(")", ", stream=True)")));
});
test("timeout, Python SDK clients it must refuse", () => {
  refused(NT, py("from langfuse.openai import OpenAI\nimport openai", "client = OpenAI()", OA), /import/);
  refused(NT, py("import instructor\nfrom openai import OpenAI", "client = instructor.from_openai(OpenAI())", OA), /wrap/);
  refused(NT, py("from openai import OpenAI", "client = OpenAI(**settings)", OA), /\*\*/);
  refused(NT, py("from openai import OpenAI", "client = OpenAI(http_client=shared)", OA), /http_client/);
  refused(NT, py("from openai import OpenAI", "client = OpenAI()", OA.replace("gpt-4o-mini", "o3")), /longer than a minute/);
});
test("timeout, Google Gen AI Python: http_options timeout, in milliseconds", () => {
  const call = 'r = client.models.generate_content(model="gemini-2.5-flash", contents=body["q"]).text';
  const { after } = fixed(NT, py("from google import genai", "client = genai.Client(api_key=KEY)", call));
  assert.match(after["main.py"], /genai\.Client\(api_key=KEY, http_options=\{"timeout": 60000\}\)/);
  refused(NT, py("from google import genai", "client = genai.Client(api_key=KEY, http_options=opts)", call), /http_options/);
  refused(NT, py("from google import genai", "client = genai.Client(api_key=KEY)", call.replace("generate_content(", "generate_content_stream(")), /stream/);
  refused(NT, py("import google.generativeai as genai", 'model = genai.GenerativeModel("gemini-2.0-flash")', 'r = model.generate_content(body["q"]).text'), /request_options/);
});
const post = (args, fn = "requests.post") => `resp = ${fn}(${args})\nr = resp.json()`;
test("timeout, requests: timeout= on the call, in seconds", () => {
  const one = fixed(NT, py("import requests", "", post(`${URL1}, headers=H, json={"model": "gpt-4o-mini", "messages": body["messages"]}`)));
  assert.match(one.after["main.py"], /body\["messages"\]\}, timeout=60\)/);
  const two = fixed(NT, py("import requests", "", post(`\n    ${URL1},\n    headers=H,\n    json={"model": "gpt-4o-mini", "messages": []},\n`)));
  assert.match(two.after["main.py"], /\n {8}json=\{[^\n]+\},\n {8}timeout=60,\n {4}\)/);
  fixed(NT, py("import requests", "session = requests.Session()", post(`${URL1}, json={"messages": []}`, "session.post")));
  refused(NT, py("import requests", "", post(`${URL1}, **kwargs`)), /\*\*/);
});
test("timeout, urllib: timeout= on urlopen, in seconds", () => {
  const { after } = fixed(NT, py("import urllib.request", "", `req = urllib.request.Request(${URL1}, data=b"{}")\nr = urllib.request.urlopen(req).read()`));
  assert.match(after["main.py"], /urlopen\(req, timeout=60\)/);
});
test("timeout, httpx and aiohttp sessions are told apart from requests", () => {
  refused(NT, py("import httpx", "session = httpx.Client()", post(`${URL1}, json={"messages": []}`, "session.post")), /httpx.*5 seconds/);
  refused(NT, py("import aiohttp", "session = aiohttp.ClientSession()", post(`${URL1}, json={"messages": []}`, "session.post")), /ClientTimeout/);
});

// ---- Accounting: a fallback that swallows the arithmetic --------------------------------------------
test("fallback math: brackets go round the fallback when one side is a count and the other a price", () => {
  for (const [file, from, to] of [
    ["cost.ts", "const cost = (u: any) =>\n  (u.inputTokens * inputMil) / 1_000_000 +\n  (u.cacheCreationInputTokens ?? 0 * inputMil * 1.25) / 1_000_000;\n", "((u.cacheCreationInputTokens ?? 0) * inputMil * 1.25) / 1_000_000"],
    ["cost.js", "const c = usage?.output_tokens || 0 * pricePerToken;\r\n", "(usage?.output_tokens || 0) * pricePerToken;\r\n"],
    ["cost.js", "const c = (u.inputTokens ?? 0 * p.inputPrice) + (u.outputTokens ?? 0 * p.outputPrice);\n", "((u.inputTokens ?? 0) * p.inputPrice) + ((u.outputTokens ?? 0) * p.outputPrice)"],
    ["cost.js", "const c = u.inputTokens ?? 0 * p.inputPrice + u.outputTokens ?? 0 * p.outputPrice;\n", "(u.inputTokens ?? 0) * p.inputPrice + (u.outputTokens ?? 0) * p.outputPrice"],
    ["cost.js", "const c = u.a_tokens ?? u.b_tokens ?? 0 * price;\n", "(u.a_tokens ?? u.b_tokens ?? 0) * price"],
    ["billing.py", 'def cost(usage, price):\n    return usage.get("cache_write_tokens") or 0 * price\n', '(usage.get("cache_write_tokens") or 0) * price'],
  ]) {
    const { after } = fixed(FM, { [file]: from });
    assert.ok(after[file].includes(to), after[file]);
  }
});
test("fallback math: the worked example is arithmetically right", () => {
  const { proposal } = fixed(FM, { "cost.js": "const cost = (tokens, price) => tokens ?? 0 * price * 1.25;\n" });
  const num = (re) => Number(re.exec(proposal.why)[1].replace(/,/g, ""));
  const tokens = num(/tokens is ([\d,]+)/), rest = num(/price \* 1\.25 comes to ([\d.]+)/);
  assert.equal(num(/gives ([\d,.]*\d) today/), tokens);
  assert.equal(num(/and ([\d,.]*\d) with the brackets/), tokens * rest);
});
test("fallback math: an unclear grouping is refused", () => {
  for (const [file, text] of [
    ["cost.js", "const c = row.totalCost ?? 0 * quantityCost;\n"], // a total may need no multiplier
    ["cost.js", "const c = base - u.tokens ?? 0 * price;\n"],
    ["cost.js", "const over = u.tokens ?? 0 * price > budget;\n"],
    ["cost.js", "const c = n * u.tokens ?? 0 * price;\n"],
    ["billing.py", "cost = not tokens or 0 * price\n"],
    ["billing.py", "cost = tokens or 0 * price if tokens else base_price\n"],
  ]) refused(FM, { [file]: text }, /\(/);
});

// ---- Rate limits ------------------------------------------------------------------------------------
const LIMITER = (shared) => lines(
  'import { NextResponse } from "next/server";', ...(shared ? ['import { redis } from "./redis";'] : ["const hits = new Map();"]),
  "export async function limitByUser(req: Request, bucket: string, max: number) {",
  '  const id = `${bucket}:${req.headers.get("x-forwarded-for")}`;',
  shared ? "  const n = await redis.incr(id);" : "  const n = (hits.get(id) || 0) + 1; hits.set(id, n);",
  '  if (n > max) return NextResponse.json({ error: "Slow down" }, { status: 429 });', "  return null;", "}",
);
const handler = (guard, sig = "req: Request") => lines(
  'import OpenAI from "openai";', ...(guard ? ['import { limitByUser } from "@/lib/rate-limit";'] : []),
  `const openai = new OpenAI({ ${KEY}, timeout: 30000 });`, "",
  `export async function POST(${sig}) {`, ...(guard ? [`  const tooMany = await limitByUser(req, "ai", ${guard});`, "  if (tooMany) return tooMany;"] : []),
  `  const body = await ${/^\w+/.exec(sig)?.[0] || "json"}.json();`,
  '  const r = await openai.chat.completions.create({ model: "gpt-4o-mini", messages: body.messages });', "  return Response.json(r);", "}",
);
const project = ({ shared = true, sig, files } = {}) => ({ "lib/rate-limit.ts": LIMITER(shared), "app/api/a/route.ts": handler(20), "app/api/b/route.ts": handler(20), [R]: handler(0, sig), ...files });
test("rate limit: copies the project's own shared limiter when its other AI routes use one pattern", () => {
  const { after, proposal } = fixed(RL, project());
  assert.match(after[R], /import \{ limitByUser \} from "@\/lib\/rate-limit";\n/);
  assert.match(after[R], /POST\(req: Request\) \{\n {2}const tooMany = await limitByUser\(req, "ai", 20\);\n {2}if \(tooMany\) return tooMany;\n/);
  assert.match(proposal.title, /limiter/);
  assert.match(fixed(RL, project({ sig: "request: Request" })).after[R], /limitByUser\(request, "ai", 20\)/);
});
test("rate limit: no edit for a memory counter, one other use, or a different handler shape", () => {
  refused(RL, project({ shared: false }), /memory/);
  refused(RL, project({ files: { "app/api/b/route.ts": "export const GET = () => new Response();\n" } }));
  refused(RL, project({ sig: "{ json }: Request" }));
  refused(RL, { [R]: handler(0) }, /@upstash\/ratelimit/);
});
test("rate limit: two open routes are not half fixed", () => {
  refused(RL, project({ files: { "app/api/c/route.ts": handler(0) } }));
});
test("rate limit: steps name the framework in use", () => {
  refused(RL, { "server.js": lines("const express = require('express');", "const OpenAI = require('openai');", `const client = new OpenAI({ timeout: 30000, ${KEY} });`, "const app = express();", "app.post('/chat', async (req, res) => {", "  res.json(await client.chat.completions.create({ model: 'gpt-4o-mini', messages: req.body.messages }));", "});", "app.listen(3000);") }, /express-rate-limit/);
});

// ---- Prompt caching ---------------------------------------------------------------------------------
const RULES = "Always check the order number before you answer, and never promise a refund date. ".repeat(160);
const loop = ({ prompt = `const SYSTEM = \`${RULES}\`;`, ctor = "new Anthropic({ timeout: 30000 })", extra, more } = {}) => ({ "src/agent.js": lines(
  'import Anthropic from "@anthropic-ai/sdk";', `const client = ${ctor};`, prompt, ...(more ? [more] : []),
  "export async function agent(messages) {", "  while (true) {",
  "    const r = await client.messages.create({", '      model: "claude-sonnet-4-6",', "      max_tokens: 1000,", "      system: SYSTEM,", ...(extra ? [`      ${extra},`] : []), "      messages,", "    });",
  '    messages.push({ role: "assistant", content: r.content });', '    if (r.stop_reason !== "tool_use") return r;', '    messages.push({ role: "user", content: await runTools(r) });', "  }", "}",
) });
test("prompt cache: a long fixed system prompt in a tool loop gets a breakpoint", () => {
  const { after, proposal } = fixed(PC, loop());
  assert.match(after["src/agent.js"], /system: \[\{ type: "text", text: SYSTEM, cache_control: \{ type: "ephemeral" \} \}\],/);
  assert.doesNotMatch([proposal.why, ...proposal.manual].join(" "), /[$]\s?\d|\d+%/); // no saving the code cannot prove
});
test("prompt cache, Python: the same breakpoint as a dict", () => {
  const { after } = fixed(PC, { "src/agent.py": lines("import anthropic", "client = anthropic.Anthropic(timeout=30)", `SYSTEM = """${RULES}"""`, "def agent(messages):", "    while True:", "        r = client.messages.create(", '            model="claude-sonnet-4-6",', "            max_tokens=1000,", "            system=SYSTEM,", "            messages=messages,", "        )", '        messages.append({"role": "assistant", "content": r.content})', '        if r.stop_reason != "tool_use":', "            return r", '        messages.append({"role": "user", "content": run_tools(r)})') });
  assert.match(after["src/agent.py"], /system=\[\{"type": "text", "text": SYSTEM, "cache_control": \{"type": "ephemeral"\}\}\],/);
});
test("prompt cache: refuses prompts that change, calls it cannot read and projects that meter input_tokens", () => {
  refused(PC, loop({ prompt: `let SYSTEM = \`${RULES}\`;`, more: "export const setPrompt = (s) => { SYSTEM = s; };" }));
  refused(PC, loop({ extra: "tools: buildTools(messages)" }), /tools/);
  refused(PC, loop({ more: "export const cost = (u) => u.input_tokens * 3;" }), /input_tokens/);
  refused(PC, loop({ ctor: 'new Anthropic({ timeout: 30000, baseURL: "https://gateway.example.com" })' }), /baseURL/);
});
test("prompt cache: a prompt near the model's minimum is not called long enough", () => {
  const files = loop({ prompt: `const SYSTEM = \`${RULES.slice(0, 5000)}\`;` });
  const p = fixers.find((f) => f.rules.includes(PC)).propose(makeCtx(files, []), { ruleId: PC, file: "src/agent.js", line: 6, value: "a tool loop", title: "t" });
  assert.equal(p.tier, "manual");
  assert.match([p.why, ...p.manual].join(" "), /long enough/);
});

// ---- Adversarial review, 10 Dec 2026 -----------------------------------------------------------------
const GEN = '"https://api.openai.com/v1/chat/completions"';
test("timeout, Python: a positional time limit is never given a second one", () => {
  const url = (args) => py("import urllib.request", `URL = ${GEN}`, `r = urllib.request.urlopen(${args})`);
  for (const args of ["URL, body, 30", "URL, body, LIMIT", "URL, None, 600"]) noEdit(NT, url(args), "urlopen", /already|time limit/);
  for (const args of ["URL, *rest", "URL, data=body, **options"]) noEdit(NT, url(args), "urlopen", /unpacked/);
  assert.match(fixed(NT, url("URL, body")).after["main.py"], /urlopen\(URL, body, timeout=60\)/);
  // requests.post(url, data, json) takes three; a fourth is already an error, and not one to build on.
  noEdit(NT, py("import requests", "", `r = requests.post(${GEN}, None, body, 30)`), "requests.post", /already|time limit/);
});
test("timeout: an option that is already there is never written twice, for any client", () => {
  const route = (imp, setup, call) => ({ [R]: lines(imp, setup, "export async function POST(req: Request) {", "  const { messages } = await req.json();", `  const r = await ${call};`, "  return Response.json(await r.json());", "}") });
  const B = '{ model: "gpt-4o-mini", messages }';
  const chat = `client.chat.completions.create(${B})`;
  for (const t of ["timeout: 600000", "'timeout': 600000", "timeout", "timeout: undefined"]) {
    noEdit(NT, route('import OpenAI from "openai";', `const client = new OpenAI({ ${t} });`, chat), "new OpenAI", /already/);
    noEdit(NT, route('import axios from "axios";', "", `axios.post(${GEN}, ${B}, { ${t} })`), "axios.post", /already/);
    noEdit(NT, route('import axios from "axios";', "", `axios({ url: ${GEN}, data: ${B}, ${t} })`), "axios({", /already/);
  }
  noEdit(NT, route('import { Mistral } from "@mistralai/mistralai";', "const client = new Mistral({ timeoutMs: 600000 });", "client.chat.complete({ messages })"), "new Mistral", /already/);
  noEdit(NT, route('import { GoogleGenAI } from "@google/genai";', "const client = new GoogleGenAI({ httpOptions: {} });", "client.models.generateContent({ contents: messages })"), "new GoogleGenAI", /already/);
  noEdit(NT, route("", "", `fetch(...args, { body: JSON.stringify({ u: ${GEN}, messages }) })`), "fetch(");
  noEdit(NT, route('import axios from "axios";', "", `axios(...args, { url: ${GEN}, messages })`), "axios(");
  for (const t of ["timeout=600", "timeout=None"]) {
    noEdit(NT, py("from openai import OpenAI", `client = OpenAI(${t})`, OA), "OpenAI(", /already/);
    noEdit(NT, py("import requests", "", `r = requests.post(${GEN}, json=body, ${t})`), "requests.post", /already/);
    noEdit(NT, py("import urllib.request", "", `r = urllib.request.urlopen(${GEN}, ${t})`), "urlopen", /already/);
  }
});
test("timeout: a limit set on each call, in this file or one that uses the client, wins over the client's", () => {
  const files = { "lib/ai.ts": 'import OpenAI from "openai";\nexport const client = new OpenAI();\n' };
  const user = (options) => lines('import { client } from "@/lib/ai";', "export async function POST(req: Request) {", "  const { messages } = await req.json();", `  return Response.json(await client.chat.completions.create({ model: "gpt-4o-mini", messages }${options}));`, "}");
  noEdit(NT, { ...files, [R]: user(", { timeout: 600000 }") }, "new OpenAI", /each call/);
  const p = fixers[0].propose(makeCtx({ ...files, [R]: user("") }, []), { ruleId: NT, file: "lib/ai.ts", line: 2, value: "new OpenAI() client", title: "t" });
  assert.equal(p.tier, "review");
  noEdit(NT, { ...files, [R]: user(", { headers: { a: f({ b: 1 }) }, timeout: 600000 }") }, "new OpenAI", /each call/);
  noEdit(NT, { ...files, [R]: user(", options") + "const options = { timeout: 600000 };\n" }, "new OpenAI", /each call/);
  for (const last of ["max_tokens=f(g(1)), timeout=None", "**options"])
    noEdit(NT, py("from openai import OpenAI", 'options = {"timeout": None}\nclient = OpenAI()', `r = client.chat.completions.create(model="gpt-4o-mini", messages=build(clean(q)), ${last})`), "OpenAI(", /each call/);
});
test("timeout: routes, prose and comments that say timeout are not a limit on the model call", () => {
  const propose = (files, file, line) => fixers[0].propose(makeCtx(files, []), { ruleId: NT, file, line, value: "new OpenAI() client", title: "t" });
  const ai = { "server/ai.js": 'import OpenAI from "openai";\nexport const client = new OpenAI();\nexport const ask = (messages) => client.chat.completions.create({ model: "gpt-4o", messages });\n' };
  // An Express route is not a model call, and an error body that says "timeout" sets nothing.
  const route = lines('import express from "express";', 'import { ask } from "./server/ai.js";', "const app = express();", 'app.post("/chat", async (req, res) => {', "  try { res.json(await ask(req.body.messages)); }", '  catch (e) { res.status(504).json({ error: "timeout" }); }', "});");
  assert.equal(propose({ ...ai, "server.js": route }, "server/ai.js", 2).tier, "review");
  // A prompt that mentions a timeout is text, not an option.
  const prompt = lines('import express from "express";', 'import { client } from "./server/ai.js";', "const app = express();", 'app.get("/chat", async (req, res) => {', '  res.json(await client.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: "Explain what a timeout is." }] }));', "});");
  assert.equal(propose({ ...ai, "server.js": prompt }, "server/ai.js", 2).tier, "review");
  // The same in one file, with a comment that says timeout.
  const one = lines('import express from "express";', 'import OpenAI from "openai";', "const client = new OpenAI();", "const app = express();", "// TODO: return 504 on timeout", 'app.post("/chat", async (req, res) => {', '  res.json(await client.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: "before any timeout" }] }));', "});");
  assert.equal(propose({ "server.js": one }, "server.js", 3).tier, "review");
  // Another object's call with a timeout is not the client's.
  const other = lines('import OpenAI from "openai";', "const client = new OpenAI();", "export const ask = (messages) => client.chat.completions.create({ model: \"gpt-4o\", messages });", "export const ping = () => http.post(url, body, { timeout: 5000 });");
  assert.equal(propose({ "lib/ai.js": other }, "lib/ai.js", 2).tier, "review");
});
test("timeout: one limited call never hides another that stays without a limit", () => {
  const two = (imp, call) => py(imp, "", `r = requests.post(${GEN}, json=body)\ns = ${call}`);
  noEdit(NT, two("import requests\nfrom urllib.request import urlopen", `urlopen(${GEN}, body)`), "requests.post", /urlopen/);
  noEdit(NT, two("import requests\nfrom requests import post", `post(${GEN}, json=body)`), "requests.post", /post/);
  noEdit(NT, two("import requests", `requests.request("POST", ${GEN}, json=body)`), "requests.post", /requests\.request/);
  const js = (call) => ({ [R]: lines('import axios from "axios";', "export async function POST(req: Request) {", `  const r = await axios.post(${GEN}, { model: "gpt-4o-mini" });`, `  const s = await ${call};`, "  return Response.json([r.data, s.data]);", "}") });
  noEdit(NT, js(`axios.request({ url: ${GEN} })`), "axios.post", /axios\.request/);
  noEdit(NT, js('axios.create({ baseURL: "https://api.openai.com/v1" }).post("/chat/completions", {})'), "axios.post", /axios\.create/);
  // httpx gives up after 5 seconds by itself.
  fixed(NT, two("import requests\nimport httpx", `httpx.post(${GEN}, json=body)`));
});
test("timeout: a client name that the file binds again is not the SDK", () => {
  noEdit(NT, py("from openai import OpenAI", "class OpenAI:\n    def __init__(self): pass\nclient = OpenAI()", OA), "client = OpenAI()", /more than once/);
  noEdit(NT, py("import requests", "requests = Session()", `r = requests.post(${GEN}, json=body)`), "requests.post", /more than once/);
});

test("rate limit: refuses a limiter whose caller identity may be missing on the new route", () => {
  const swap = (from, to) => { const f = project(); assert.ok(f["lib/rate-limit.ts"].includes(from)); return { ...f, "lib/rate-limit.ts": f["lib/rate-limit.ts"].replace(from, to) }; };
  const id = 'req.headers.get("x-forwarded-for")';
  for (const other of ['req.headers.get("x-user-id")', "(await auth()).userId", "(await getServerSession())?.user.id", 'req.cookies.get("sid")?.value', '"everyone"', '(await getToken({ req }))?.sub || req.headers.get("x-forwarded-for")']) refused(RL, swap(id, other), /who is calling/);
  // Reads the body (it can be read once) or acts on the address of the route.
  refused(RL, swap("  const n = await", "  const { plan } = await req.json();\n  const n = await"), /body or address/);
  refused(RL, swap("  const n = await", '  if (!new URL(req.url).pathname.startsWith("/api/a")) return null;\n  const n = await'), /body or address/);
  // Writes a log to the database, but counts in memory.
  refused(RL, swap("  const n = await redis.incr(id);", "  const n = (hits.get(id) || 0) + 1; hits.set(id, n); await prisma.log.create({ data: { id } });"), /memory/);
});
test("rate limit: refuses routes where the copied check would not fit or not cover every model call", () => {
  const r = project()[R];
  const OPEN = "POST(req: Request) {\n  const body"; // only the route without a limiter starts like this
  const two = r + r.slice(r.indexOf("export async")).replace("POST", "PUT");
  noEdit(RL, { ...project(), [R]: two }, OPEN, /more than one/);
  const helper = r.replace("export async function POST", "async function ask(body) { return openai.chat.completions.create({ model: 'gpt-4o-mini', messages: body }); }\nexport const GET = async () => Response.json(await ask([]));\nexport async function POST");
  noEdit(RL, { ...project(), [R]: helper }, OPEN, /more than one/);
  refused(RL, { ...project(), [R]: 'export const runtime = "nodejs";\n' + r, "app/api/a/route.ts": handler(20) + 'export const runtime = "edge";\n' }, /runtime/);
  const next = project();
  next["lib/rate-limit.ts"] = next["lib/rate-limit.ts"].replace("req: Request", "req: NextRequest");
  refused(RL, next, /NextRequest/);
  // Another app in the same repository: its "@/" is a different folder.
  const mono = Object.fromEntries(Object.entries(project()).map(([f, t]) => [f === R ? "apps/admin/" + f : "apps/web/" + f, t]));
  noEdit(RL, mono, OPEN);
  // One file with two limited handlers is one route, not two.
  const a = handler(20);
  refused(RL, project({ files: { "app/api/a/route.ts": a + a.slice(a.indexOf("export async")).replace("POST", "PUT"), "app/api/b/route.ts": "export const GET = () => new Response();\n" } }));
  // A route that only lists things is no example of how AI routes are limited.
  const list = lines('import { limitByUser } from "@/lib/rate-limit";', '// uses openai', "export async function GET(req: Request) {", '  const tooMany = await limitByUser(req, "ai", 20);', "  if (tooMany) return tooMany;", "  return Response.json([]);", "}");
  refused(RL, project({ files: { "app/api/a/route.ts": list, "app/api/b/route.ts": list } }));
});
test("rate limit: Express and FastAPI always get steps, also when a limiter exists, and the steps cover proxies", () => {
  const ex = lines("import express from 'express';", "import OpenAI from 'openai';", "import { limiter } from './limiter.js';", "const client = new OpenAI({ timeout: 30000 });", "const app = express();", "app.post('/a', limiter, async (req, res) => res.json(await client.chat.completions.create({ model: 'gpt-4o-mini', messages: req.body.messages })));", "app.post('/chat', async (req, res) => {", "  res.json(await client.chat.completions.create({ model: 'gpt-4o-mini', messages: req.body.messages }));", "});");
  noEdit(RL, { "server.js": ex }, "app.post('/chat'", /trust proxy/);
  noEdit(RL, py("from openai import OpenAI\nfrom slowapi import Limiter", "client = OpenAI(timeout=30)", OA), "@app.post", /proxy/);
});

test("prompt cache: never marks text that a request or user can change", () => {
  const base = loop()["src/agent.js"];
  const js = (from, to) => { assert.ok(base.includes(from), from); return { "src/agent.js": base.replace(from, to) }; };
  const at = "client.messages.create";
  noEdit(PC, js("agent(messages)", "agent(messages, SYSTEM)"), at, /may change/); // a parameter hides the constant
  noEdit(PC, js("agent(messages)", "agent({ messages, SYSTEM })"), at, /may change/);
  noEdit(PC, js("  while (true) {", "  const { SYSTEM } = await load(messages);\n  while (true) {"), at, /may change/);
  noEdit(PC, js("system: SYSTEM,", "system: SYSTEM, system: forUser(messages),"), at, /twice/);
  noEdit(PC, js("system: SYSTEM", "system: SYSTEM + user.name"), at, /may change/);
  noEdit(PC, js("agent(messages)", "agent(messages, client)"), at, /client/); // the caller's own client
  for (const tools of ["[{ name: 'find', description: user.notes, input_schema: {} }]", "[{ name: 'find', description: `for ${messages[0]}`, input_schema: {} }]", "[...extra]", "[findTool]", "[{ name, input_schema: {} }]"]) noEdit(PC, js("messages,\n", `messages,\n      tools: ${tools},\n`), at, /tools/);
  noEdit(PC, { "src/agent.js": base.replace("messages,\n", "messages,\n      tools: TOOLS,\n") + "const TOOLS = [{ name: 'find', input_schema: {} }];\nexport const add = (t) => TOOLS.push(t);\n" }, at, /tools/);
  fixed(PC, js("messages,\n", "messages,\n      tools: [{ name: 'find', description: 'Find an order', input_schema: { type: 'object', properties: {}, required: [] } }],\n"));
  const pySrc = (extra, param = "") => ({ "agent.py": lines("import anthropic", "client = anthropic.Anthropic(timeout=30)", `SYSTEM = """${RULES}"""`, ...extra, `def agent(messages${param}):`, '    return client.messages.create(model="claude-sonnet-4-6", max_tokens=9, system=SYSTEM, messages=messages)') });
  noEdit(PC, pySrc(['SYSTEM += f"Today is {today()}"']), at, /may change/);
  noEdit(PC, pySrc([], ", SYSTEM=None"), at, /may change/);
  noEdit(PC, pySrc(["def set_prompt(x):", "    globals().update(SYSTEM=x)"]), at, /may change/);
  noEdit(PC, { ...loop(), ".env.example": "ANTHROPIC_BASE_URL=https://gateway.example.com\n" }, at, /ANTHROPIC_BASE_URL/);
  // Padding is not length: white space takes few tokens.
  noEdit(PC, loop({ prompt: `const SYSTEM = \`Be kind.${" ".repeat(20000)}\`;` }), at, /long enough/);
});

test("hostile files: every pattern stays fast up to the scanner's 1.5 MB limit", () => {
  const JS = 'import OpenAI from "openai";\nimport axios from "axios";\nimport { generateText } from "ai";\n';
  const oneCall = "const client = new OpenAI();\n";
  const PY = "import requests\nimport urllib.request\nfrom openai import OpenAI\n";
  const runs = {
    js: [
      ...["gemini", "grok-4.", "gpt-5.", "/o1-", "max_tokens", "MODEL_", "A_MODEL_MODEL", "import x ", "import {a} ", "stream ", "stream:", "const a = ", "a=", "a=b=", "x ", "from ", "12 to ", "10-20 ", "`a`,", "a.b.", "client.messages", "@a.task ", "generate ", "/x/,", "((", "'a',", "a?b:c,", "\n", "\t", " "].map((u) => [JS + oneCall, u, ""]),
      [JS + oneCall, "count", "", "const p = 'generate {", "';"],
      [JS + oneCall, "MODEL_", "a", "const ", "= 1;"],
      [JS + oneCall, "(", ")"], [JS + oneCall, "const {", "}"], [JS + oneCall, "f([", "])"], [JS, "new OpenAI(", ")"],
      [JS, "new OpenAI();", ""], [JS, `fetch(${GEN}, {});`, ""], [JS, `fetch(${GEN},`, ")"], [JS, "fetch(a);", ""], [JS, "axios(", ")"], [JS, "generateText({});", ""],
      [JS, " ", "", "generateText", "({})"], [JS, " ", "", "axios", "({})"], [JS, " ", "", `const r = await fetch(${GEN},`, "{});"], [JS + oneCall, " ", "", "const q =", "1;"],
      [JS + "const r = await fetch(u0, {});\n", "u", ""], [JS, "a,", "", `const r = await fetch(${GEN}, {}, `, "b);"],
      [JS, "export async function POST(req: Request) ", ""], [JS, "export async function POST(req: Request) {", "}"], [JS, 'client.messages.create({});', ""],
      [JS, "a ?? 0 * price + ", "", "x = ", "1;"], [JS, "a ?? ", "", "x = ", "0 * price;"], [JS, "f(tokens ?? 0 * ", "price)", "x = ", ";"], [JS, " ", "", "x = tokens ?? 0", "* price;"], [JS, "0", "", "x = tokens ?? 0.", "* price;"], [JS, "a.", "", "x = ", "tokens ?? 0 * price;"],
    ],
    py: [
      ...["ClientClient", "session ", "a.b", "a(", "from a import b\n", "import a\n", "@a.task\n", "import a, ", "from ", "SYSTEM = 1\n", "a=b=", "requests.post(u)\n", `requests.post(${GEN})\n`, "OpenAI()\n", "client.messages.create()\n", "a or "].map((u) => [PY, u, u === "a(" ? ")" : ""]),
      [PY, "Client", "", "cohere.", "\n"], [PY, "from a import (", ")"], [PY, " ", "", "requests", `.post(${GEN})`], [PY, "a", "", `r = session.post(${GEN})\nwith `, "\n"], [PY, "(a)", "", `r = session.post(${GEN})\nwith a`, "\n"],
      [PY, "tokens or ", "", "x = ", "0 * price"], [PY, " ", "", "x = tokens or 0", "* price"],
    ],
  };
  const slow = [];
  for (const [ext, list] of Object.entries(runs)) for (const [head, unit, close, pre = "", post = ""] of list) for (const size of [250_000, 1_450_000]) {
    const n = Math.floor(size / (unit.length + close.length));
    const text = head + pre + unit.repeat(n) + close.repeat(n) + post + "\n";
    const name = ext === "js" ? R : "main.py";
    // Both as the flagged file and as a file that uses or configures a flagged one.
    const files = { [name]: text };
    const beside = ext === "js" ? { "lib/ai.ts": JS + oneCall + "export const M = CHAT_MODEL;\nexport default client;\n", [R]: 'import ai from "@/lib/ai";\n' + text } : { "ai.py": PY + "client = OpenAI()\nM = CHAT_MODEL\n", "main.py": "import ai\n" + text };
    for (const [set, file, rules] of [[files, name, [NT, FM, RL, PC]], [beside, Object.keys(beside)[0], [NT]]]) for (const rule of rules) {
      const line = text.slice(0, head.length + 1).split("\n").length;
      const ctx = makeCtx(set, []);
      const from = performance.now();
      fixers.find((f) => f.rules.includes(rule)).propose(ctx, { ruleId: rule, file, line: file === name ? line : 4, value: "1 AI route", title: "t" });
      const ms = performance.now() - from;
      if (ms > 1500) slow.push(`${rule} ${file} ${JSON.stringify([pre, unit, close, post])} x${n}: ${Math.round(ms)} ms`);
    }
  }
  assert.deepEqual(slow, []);
});
test("hostile files: many findings and many files do not multiply", () => {
  const rows = "cost = tokens ?? 0 * price;\n".repeat(8000);
  const ctx = makeCtx({ "a.js": rows }, []);
  const from = performance.now();
  for (let line = 1; line <= 2000; line++) assert.equal(fixers[1].propose(ctx, { ruleId: FM, file: "a.js", line, value: "", title: "t" }).tier, "review");
  const files = Object.fromEntries(Array.from({ length: 1500 }, (_, i) => [`lib/a${i}.ts`, `import OpenAI from "openai";\nexport const c${i} = new OpenAI();\nconst m = CHAT_MODEL_${i};\n`]));
  const many = makeCtx(files, []);
  for (const file of Object.keys(files)) fixers[0].propose(many, { ruleId: NT, file, line: 2, value: "new OpenAI() client", title: "t" });
  assert.ok(performance.now() - from < 8000, `${Math.round(performance.now() - from)} ms`);
});

// ---- The contract -----------------------------------------------------------------------------------
test("each default rule has exactly one fixer", () => {
  for (const id of [NT, FM, RL, PC]) assert.equal(fixers.filter((f) => f.rules.includes(id)).length, 1, id);
  assert.equal(new Set(fixers.map((f) => f.id)).size, fixers.length);
});
test("a file that cannot be read, or a stale line, never yields an edit", () => {
  for (const f of fixers) for (const ruleId of f.rules) for (const files of [{}, { "a.ts": "const x = 1;\n" }, { "a.ts": "const s = `unclosed\n" }]) {
    const p = f.propose(makeCtx(files, []), { ruleId, file: "a.ts", line: 9, value: "", title: "t" });
    assert.ok(p === null || p.edits.length === 0, ruleId);
  }
});
