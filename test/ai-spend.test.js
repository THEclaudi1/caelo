// AI spend checks. Like roast.test.js, every "should flag" case has a "should not flag" twin, so a
// rule cannot pass by flagging everything. Code under test is assembled at runtime, so Caelo scanning
// its own repository still finds nothing (test/ is never treated as served code either).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir as scanDefault } from "../lib/scan.js";
import { DOWNGRADED_RULES } from "../lib/candidate-rules.js";
// Rules downgraded by the 8 Dec 2026 precision gate are off by default but keep their detection
// logic; these tests select them so that logic stays covered. Default behaviour is tested in
// test/precision-gate.test.js.
const scanDir = (dir, opts = {}) => scanDefault(dir, { candidates: DOWNGRADED_RULES, ...opts });
import { aiSpendFacts, promptCacheFacts, scanContent } from "../lib/rules.js";

process.env.GIT_CEILING_DIRECTORIES = tmpdir();

const made = [];
function fixture(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "ai-spend-"));
  made.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, content);
  }
  return dir;
}
test.after(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

const j = (...parts) => parts.join("");
const byRule = (r, id) => r.findings.filter((f) => f.ruleId === id);
const ENV = j("process", ".env.");

// A Next.js route that calls OpenAI with the app's own key.
const nextRoute = (guard = "") =>
  j(
    'import OpenAI from "openai";\n',
    "const openai = new OpenAI({ apiKey: ", ENV, "OPENAI_API_KEY });\n",
    "export async function POST(req) {\n",
    guard,
    "  const { prompt } = await req.json();\n",
    '  const r = await openai.chat.', 'completions.create({ model: "gpt-5-mini", messages: [{ role: "user", content: prompt }] });\n',
    "  return Response.json(r.choices[0].message);\n}\n",
  );
const SESSION_GUARD = "  const session = await getServerSession();\n  if (!session) return new Response(null, { status: 401 });\n";

test("flags a public AI route that calls the provider with the app's key and checks no user", () => {
  const r = scanDir(fixture({ "app/api/chat/route.ts": nextRoute() }));
  const [f, ...rest] = byRule(r, "ai-spend.unauthenticated-route");
  assert.equal(rest.length, 0);
  assert.equal(f.file, "app/api/chat/route.ts");
  assert.equal(f.severity, "high");
  assert.equal(f.confidence, "needs_review");
  assert.equal(f.line, 5, "points at the provider call");
  assert.match(f.title, /OpenAI/);
});

test("does NOT flag the same route once it checks the session", () => {
  const r = scanDir(fixture({ "app/api/chat/route.ts": nextRoute(SESSION_GUARD) }));
  assert.equal(byRule(r, "ai-spend.unauthenticated-route").length, 0);
});

test("every AI spend finding states what leaks, how to fix it, and how to prove the fix", () => {
  const r = scanDir(fixture({ "app/api/chat/route.ts": nextRoute() }));
  const ai = r.findings.filter((f) => f.ruleId.startsWith("ai-spend."));
  assert.deepEqual(ai.map((f) => f.ruleId).sort(), ["ai-spend.no-rate-limit", "ai-spend.no-usage-cap", "ai-spend.unauthenticated-route"]);
  for (const f of ai) {
    assert.match(f.why, /^Leak: /, `${f.ruleId} why names the leak`);
    assert.match(f.fix, /^Fix: /, `${f.ruleId} fix starts with the fix`);
    assert.match(f.fix, /Prove it: /, `${f.ruleId} fix says how to prove it`);
    assert.doesNotMatch(`${f.title} ${f.why} ${f.fix}`, /[–—]/, "no en or em dashes");
  }
});

test("bring-your-own-key calls are the caller's bill, not the app's, and are not flagged", () => {
  const byok = j(
    'import OpenAI from "openai";\n',
    "export async function POST(req) {\n",
    "  const { apiKey, prompt } = await req.json();\n",
    "  const openai = new OpenAI({ apiKey });\n",
    '  return Response.json(await openai.chat.', 'completions.create({ model: "gpt-5-mini", messages: [{ role: "user", content: prompt }] }));\n}\n',
  );
  const r = scanDir(fixture({ "app/api/chat/route.ts": byok }));
  assert.equal(r.findings.filter((f) => f.ruleId.startsWith("ai-spend.")).length, 0);
});

test("a helper module is not a route; the route that imports it is judged on its own text", () => {
  const helper = j(
    'import Anthropic from "@anthropic-ai/sdk";\n',
    "const client = new Anthropic();\n",
    'export const ask = (q) => client.messages.', 'create({ model: "claude-sonnet-4-5", max_tokens: 500, messages: [{ role: "user", content: q }] });\n',
  );
  const r = scanDir(fixture({ "lib/ai.ts": helper }));
  assert.equal(r.findings.filter((f) => f.ruleId.startsWith("ai-spend.")).length, 0);
});

test("the Anthropic SDK reading its key from the environment counts as the app's key", () => {
  const facts = aiSpendFacts(
    "server.js",
    j(
      'const Anthropic = require("@anthropic-ai/sdk");\nconst client = new Anthropic();\n',
      'app.post("/ask", async (req, res) => {\n',
      '  res.json(await client.messages.', 'create({ model: "claude-sonnet-4-5", max_tokens: 500, messages: req.body.messages }));\n});\n',
    ),
  );
  assert.equal(facts.entry.provider, "Anthropic");
  assert.equal(facts.entry.line, 4);
  assert.equal(facts.entry.authenticated, false);
  assert.equal(facts.entry.kind, undefined, "a route, not a helper");
});

test("Supabase edge function calling Gemini: flagged without a user check, not with one", () => {
  const fn = (guard) =>
    j(
      'Deno.serve(async (req) => {\n',
      guard,
      '  const key = Deno.env.get("GEMINI_API_KEY");\n',
      "  const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-3-flash:generateContent?key=${key}`, { method: \"POST\", body: await req.text() });\n",
      "  return new Response(await r.text());\n});\n",
    );
  const open = scanDir(fixture({ "supabase/functions/ask/index.ts": fn("") }));
  const [f] = byRule(open, "ai-spend.unauthenticated-route");
  assert.equal(f.file, "supabase/functions/ask/index.ts");
  assert.match(f.title, /Gemini/);

  const guarded = scanDir(
    fixture({ "supabase/functions/ask/index.ts": fn("  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) return new Response(null, { status: 401 });\n") }),
  );
  assert.equal(byRule(guarded, "ai-spend.unauthenticated-route").length, 0);
  assert.equal(byRule(guarded, "ai-spend.no-rate-limit").length, 1, "a signed-in user can still burn the bill without a rate limit");
});

test("Flask route is an entry point; a Python module under api/ without a route is not", () => {
  const flask = j(
    "import os\nfrom flask import Flask, request\nfrom openai import OpenAI\n",
    'client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"))\napp = Flask(__name__)\n',
    '@app.route("/search", methods=["POST"])\ndef search():\n',
    '    return client.chat.', 'completions.create(model="gpt-5-mini", messages=request.json["messages"]).to_dict()\n',
  );
  assert.equal(aiSpendFacts("main.py", flask).entry.authenticated, false);
  const helper = flask.replace('@app.route("/search", methods=["POST"])\n', "");
  assert.equal(aiSpendFacts("api/client.py", helper).entry.kind, "helper", "kept only so a route that imports it is judged");
});

test("a limiter that covers the route clears both project findings; a dependency in package.json alone does not", () => {
  const pkg = JSON.stringify({ dependencies: { next: "16.0.0", openai: "6.0.0", "@upstash/ratelimit": "2.0.0" } });
  const middleware = j(
    'import { Ratelimit } from "@upstash/ratelimit";\n',
    "const rl = new Ratelimit({ limiter: Ratelimit.slidingWindow(20, '1 m') });\n",
    "export async function middleware(req) { const { success } = await rl.limit(ip); }\n",
  );
  const covered = scanDir(fixture({ "app/api/chat/route.ts": nextRoute(SESSION_GUARD), "package.json": pkg, "middleware.ts": middleware }));
  assert.equal(byRule(covered, "ai-spend.no-rate-limit").length, 0);
  assert.equal(byRule(covered, "ai-spend.no-usage-cap").length, 0);
  const inHandler = scanDir(fixture({ "app/api/chat/route.ts": nextRoute(SESSION_GUARD + "  const { success } = await ratelimit.limit(session.user.id);\n") }));
  assert.equal(byRule(inHandler, "ai-spend.no-rate-limit").length, 0);
  const declaredOnly = scanDir(fixture({ "app/api/chat/route.ts": nextRoute(SESSION_GUARD), "package.json": pkg }));
  assert.equal(byRule(declaredOnly, "ai-spend.no-rate-limit").length, 1);
  // A limiter used only on the login route does not bound the AI route.
  const loginOnly = scanDir(fixture({ "app/api/chat/route.ts": nextRoute(SESSION_GUARD), "app/api/login/route.ts": "export async function POST(req) { await loginLimiter.check(req); }\n" }));
  assert.equal(byRule(loginOnly, "ai-spend.no-rate-limit").length, 1);
  assert.equal(byRule(loginOnly, "ai-spend.no-usage-cap").length, 1);
});

test("a usage cap without a rate limit: only the rate limit is reported", () => {
  const r = scanDir(
    fixture({
      "app/api/chat/route.ts": nextRoute(SESSION_GUARD),
      "supabase/migrations/001_usage.sql": "create table public.user_quota (user_id uuid primary key, tokens_used int not null default 0);\n",
    }),
  );
  assert.equal(byRule(r, "ai-spend.no-rate-limit").length, 1);
  assert.equal(byRule(r, "ai-spend.no-usage-cap").length, 0);
});

test("project findings are reported once, on the first AI route, whatever the number of routes", () => {
  const r = scanDir(
    fixture({
      "app/api/b/route.ts": nextRoute(SESSION_GUARD),
      "app/api/a/route.ts": nextRoute(SESSION_GUARD),
    }),
  );
  const [f, ...rest] = byRule(r, "ai-spend.no-rate-limit");
  assert.equal(rest.length, 0);
  assert.equal(f.file, "app/api/a/route.ts");
  assert.match(f.value, /^2 AI routes \(OpenAI\)/);
});

test("tests, demos, fixtures and docs never count as AI routes", () => {
  for (const rel of ["test/api/route.ts", "app/api/chat/route.test.ts", "src/demo.ts", "fixtures/api/route.ts", "docs/route.md"]) {
    assert.equal(aiSpendFacts(rel, nextRoute()).entry, null, rel);
  }
  assert.equal(scanContent("examples/app/api/chat/route.ts", nextRoute()).filter((f) => f.ruleId.startsWith("ai-spend.")).length, 0);
});

// ---- Prompt caching --------------------------------------------------------------------------------
const ANTH_IMPORT = j('import Anthropic from "@anthropic-ai/sdk";\n', "const client = new Anthropic();\n");
const CREATE = j("client.messages.", "create");
// About 9,500 characters (2,400 tokens) of fixed instructions: well above the 1,024 token minimum.
const HANDBOOK = "Follow the support handbook to the letter. ".repeat(220);
// An agent that loops on tool_use and sends its growing messages array every step, with a long fixed
// system prompt (or a short one, for the twin that has nothing worth caching).
const toolLoop = (extra = "", system = HANDBOOK) =>
  j(
    ANTH_IMPORT,
    "const SYSTEM = `", system, "`;\n",
    "export async function run(task, tools) {\n",
    '  const messages = [{ role: "user", content: task }];\n',
    "  for (;;) {\n",
    `    const r = await ${CREATE}({ model: "claude-sonnet-4-5", max_tokens: 2000, system: SYSTEM, tools, messages${extra} });\n`,
    '    if (r.stop_reason !== "tool_use") return r;\n',
    '    messages.push({ role: "assistant", content: r.content });\n',
    '    messages.push({ role: "user", content: [{ type: "tool_result", tool_use_id: r.content[1].id, content: "ok" }] });\n',
    "  }\n}\n",
  );
const BREAKPOINT = j(", cache_control: { type: ", '"ephemeral" }');
const LONG_RULES = "Follow the house style. ".repeat(200); // about 4,800 characters of fixed instructions

test("flags an Anthropic tool loop that never sets cache_control", () => {
  const r = scanDir(fixture({ "src/agent.ts": toolLoop() }));
  const [f, ...rest] = byRule(r, "ai-spend.no-prompt-cache");
  assert.equal(rest.length, 0);
  assert.equal(f.file, "src/agent.ts");
  assert.equal(f.line, 7, "points at the Anthropic call");
  assert.equal(f.severity, "medium");
  assert.equal(f.confidence, "needs_review");
  assert.match(f.value, /tool loop/);
  assert.match(f.value, /fixed prefix of about 2,\d{3} tokens/);
});

test("a tool loop whose fixed prefix is short for its model is not worth a finding", () => {
  const rule = (files) => byRule(scanDir(fixture(files)), "ai-spend.no-prompt-cache");
  assert.equal(rule({ "src/agent.ts": toolLoop("", "You are a careful agent.") }).length, 0, "about 6 tokens");
  // About 1,200 tokens resent with a growing history: worth caching on Sonnet (1,024 token minimum),
  // but under half of the 4,096 token minimum of Haiku 4.5, where nothing would be cached.
  const midsize = toolLoop("", "Follow the house style. ".repeat(200));
  assert.equal(rule({ "src/agent.ts": midsize }).length, 1);
  assert.equal(rule({ "src/agent.ts": midsize.replace("claude-sonnet-4-5", "claude-haiku-4-5") }).length, 0);
});

test("the prefix counts a system prompt imported from another file, a prompt file read by name and imported tools", () => {
  const rule = (files) => byRule(scanDir(fixture(files)), "ai-spend.no-prompt-cache");
  const loop = (sys) =>
    j(
      ANTH_IMPORT,
      sys,
      "export async function run(task) {\n",
      '  const messages = [{ role: "user", content: task }];\n',
      "  for (let step = 0; step < 8; step++) {\n",
      `    const r = await ${CREATE}({ model: "claude-sonnet-4-5", max_tokens: 2000, system: SYSTEM, tools: TOOLS, messages });\n`,
      '    if (r.stop_reason !== "tool_use") return r;\n',
      '    messages.push({ role: "assistant", content: r.content });\n',
      "  }\n}\n",
    );
  const imported = 'import { SYSTEM } from "./prompts";\nimport { TOOLS } from "./tools";\n';
  const prompts = j("export const SYSTEM = `", HANDBOOK, "`;\n");
  const tools = j("export const TOOLS = [", Array.from({ length: 30 }, (_, i) => j('{ name: "tool_', String(i), '", description: "Looks up one kind of record in the store and returns it as JSON.", input_schema: { type: "object", properties: { id: { type: "string" } } } }')).join(",\n"), "];\n");
  const [f] = rule({ "src/agent.ts": loop(imported), "src/prompts.ts": prompts, "src/tools.ts": "export const TOOLS = [];\n" });
  assert.match(f.value, /up to 8 calls per task \(the cap in the code\)/);
  assert.equal(rule({ "src/agent.ts": loop(imported), "src/prompts.ts": 'export const SYSTEM = "Be brief.";\n', "src/tools.ts": "export const TOOLS = [];\n" }).length, 0);
  assert.equal(rule({ "src/agent.ts": loop(imported), "src/prompts.ts": 'export const SYSTEM = "Be brief.";\n', "src/tools.ts": tools }).length, 1, "30 tool definitions");
  const read = 'import { readFileSync } from "node:fs";\nimport { TOOLS } from "./tools";\nconst SYSTEM = readFileSync("prompts/agent.md", "utf8");\n';
  assert.equal(rule({ "src/agent.ts": loop(read), "prompts/agent.md": HANDBOOK, "src/tools.ts": "export const TOOLS = [];\n" }).length, 1);
  assert.equal(rule({ "src/agent.ts": loop(read), "prompts/agent.md": "Be brief.", "src/tools.ts": "export const TOOLS = [];\n" }).length, 0);
});

test("a conversation kept as a sliding window resends only its fixed prefix; one that keeps every turn grows", () => {
  const rule = (files) => byRule(scanDir(fixture(files)), "ai-spend.no-prompt-cache");
  // About 800 tokens of fixed instructions: under 1.5 times the minimum, over half of it.
  const chat = (window) =>
    j(
      ANTH_IMPORT,
      "const SYSTEM = `", "Answer as the Acme help desk. ".repeat(110), "`;\n",
      "export async function POST(req) {\n",
      "  const { messages } = await req.json();\n",
      `  const r = await ${CREATE}({ model: "claude-sonnet-4-5", max_tokens: 800, system: SYSTEM, messages: messages${window} });\n`,
      "  return Response.json(r);\n}\n",
    );
  const [f] = rule({ "app/api/chat/route.ts": chat("") });
  assert.match(f.value, /plus its whole history/);
  assert.equal(rule({ "app/api/chat/route.ts": chat(".slice(-10)") }).length, 0, "the last 10 messages only");
});

test("does NOT flag the loop once a cache breakpoint is set, even in another file", () => {
  assert.equal(byRule(scanDir(fixture({ "src/agent.ts": toolLoop(BREAKPOINT) })), "ai-spend.no-prompt-cache").length, 0);
  const elsewhere = scanDir(
    fixture({ "src/agent.ts": toolLoop(), "src/cache.ts": j("export const mark = (b) => ({ ...b", BREAKPOINT, " });\n") }),
  );
  assert.equal(byRule(elsewhere, "ai-spend.no-prompt-cache").length, 0);
});

test("an HTTP Cache-Control header is not a prompt cache breakpoint", () => {
  const r = scanDir(fixture({ "src/agent.ts": toolLoop(), "src/http.ts": 'export const h = { "Cache-Control": "no-store", cacheControl: "max-age=60" };\n' }));
  assert.equal(byRule(r, "ai-spend.no-prompt-cache").length, 1);
});

test("apps on the Claude Agent SDK cache by themselves and are not flagged", () => {
  const r = scanDir(
    fixture({ "src/agent.ts": toolLoop(), "package.json": JSON.stringify({ dependencies: { "@anthropic-ai/claude-agent-sdk": "1.0.0" } }) }),
  );
  assert.equal(byRule(r, "ai-spend.no-prompt-cache").length, 0);
});

test("a one-shot call is not flagged, even with a long fixed system prompt: nothing resends it within one task", () => {
  const oneShot = (system) =>
    j(ANTH_IMPORT, "export const ask = (q) =>\n  ", CREATE, `({ model: "claude-sonnet-4-5", max_tokens: 500, system: \`${system}\`, messages: [{ role: "user", content: q }] });\n`);
  assert.equal(byRule(scanDir(fixture({ "lib/ask.ts": oneShot("You summarise tickets.") })), "ai-spend.no-prompt-cache").length, 0);
  assert.equal(byRule(scanDir(fixture({ "lib/ask.ts": oneShot(`You summarise tickets. ${LONG_RULES}`) })), "ai-spend.no-prompt-cache").length, 0);
});

test("a call written inside a template string (a code sample in a post) is not a call", () => {
  const post = j("export const body = `\n", "Here is how to keep a chat going:\n\n", "const history = [];\n", "history.push({ role: 'assistant', content: reply });\n", "await anthropic.", "messages.create({ model: 'claude-sonnet-4-5', messages: history });\n", "`;\n", ANTH_IMPORT);
  assert.equal(byRule(scanDir(fixture({ "src/config/blog.ts": post })), "ai-spend.no-prompt-cache").length, 0);
});

test("a long prompt that opens with per-request data has no long fixed opening to cache", () => {
  const prompt = j("`Customer: $", "{customer.name}. ", LONG_RULES, "`");
  const text = j(ANTH_IMPORT, "export const ask = (customer, q) =>\n  ", CREATE, `({ model: "claude-sonnet-4-5", max_tokens: 500, system: ${prompt}, messages: [{ role: "user", content: q }] });\n`);
  assert.equal(byRule(scanDir(fixture({ "lib/ask.ts": text })), "ai-spend.no-prompt-cache").length, 0);
});

test("a backtick inside a quoted string does not make plain code look like one long prompt", () => {
  // Read naively from backtick to backtick, everything between the quoted backtick and the template
  // below would count as one long fixed string. The scanner skips quoted strings and comments.
  const code = Array.from({ length: 120 }, (_, i) => j("const v", String(i), " = items.filter((x) => x.id !== ", String(i), ");\n")).join("");
  const text = j(ANTH_IMPORT, "const fence = '`';\n", code, "export const ask = (q) =>\n  ", CREATE, '({ model: "claude-sonnet-4-5", max_tokens: 500, messages: [{ role: "user", content: `Q: $', "{q}` }] });\n");
  assert.equal(byRule(scanDir(fixture({ "lib/ask.ts": text })), "ai-spend.no-prompt-cache").length, 0);
});

test("a Python chat loop that appends the question and the reply to its messages is flagged", () => {
  const py = j(
    'SYSTEM = """', HANDBOOK, '"""\n',
    "def chat(history, question):\n",
    "    import anthropic\n",
    "    client = anthropic.Anthropic()\n",
    '    history.append({"role": "user", "content": question})\n',
    "    r = client.messages.", 'create(model="claude-sonnet-4-5", max_tokens=800, system=SYSTEM, messages=history)\n',
    '    history.append({"role": "assistant", "content": r.content})\n',
    "    return r\n",
  );
  const [f] = byRule(scanDir(fixture({ "app/chat.py": py })), "ai-spend.no-prompt-cache");
  assert.equal(f.file, "app/chat.py");
  assert.match(f.value, /conversation/);
  // The same loop with a short system prompt: long docstrings are documentation, not prefix.
  const doc = "This module talks to the model.\n" + "It keeps the history in memory and sends it every turn.\n".repeat(80);
  const documented = j(
    '"""', doc, '"""\n',
    'SYSTEM = "You are a helpful assistant."\n',
    "def chat(history, question):\n",
    '    """', doc, '"""\n',
    "    import anthropic\n",
    "    client = anthropic.Anthropic()\n",
    '    history.append({"role": "user", "content": question})\n',
    "    r = client.messages.", 'create(model="claude-sonnet-4-5", max_tokens=800, system=SYSTEM, messages=history)\n',
    '    history.append({"role": "assistant", "content": r.content})\n',
    "    return r\n",
  );
  assert.equal(byRule(scanDir(fixture({ "app/chat.py": documented })), "ai-spend.no-prompt-cache").length, 0);
});

test("a long template literal of code is not counted as a prompt prefix", () => {
  const script = "const el = document.getElementById('root');\nif (el) { el.innerHTML = '';\n  render(el);\n}\n".repeat(60);
  const text = toolLoop("", "You are a careful agent.").replace("export async function run", "const SNIPPET = `" + script + "`;\nexport async function run");
  assert.equal(byRule(scanDir(fixture({ "src/agent.ts": text })), "ai-spend.no-prompt-cache").length, 0);
});

test("no repeated prefix, no prompt cache finding: single-prompt adapters, forced tool calls, gateways, keyless browser calls", () => {
  const rule = (files) => byRule(scanDir(fixture(files)), "ai-spend.no-prompt-cache");
  // A provider adapter that takes a messages array but the project never grows a conversation.
  const adapter = j(
    ANTH_IMPORT,
    "export async function complete(messages: Message[]) {\n",
    "  return ", CREATE, '({ model: "claude-sonnet-4-5", max_tokens: 500, messages });\n}\n',
    'export const ask = (q) => complete([{ role: "user", content: q }]);\n',
  );
  assert.equal(rule({ "src/llm.ts": adapter }).length, 0, "a single-prompt adapter repeats nothing");
  // A helper that names a messages type for database rows but builds one fresh prompt per call is not
  // an adapter, even in a project that keeps a long agent loop elsewhere.
  const oneShot = j(
    ANTH_IMPORT,
    "type Row = { messages: Array<{ role: string }> };\n",
    "export async function write(prompt: string) {\n",
    "  return ", CREATE, '({ model: "claude-sonnet-4-5", max_tokens: 500, messages: [{ role: "user", content: prompt }] });\n}\n',
  );
  assert.equal(promptCacheFacts("src/content.ts", oneShot).anthropic, null);
  assert.equal(promptCacheFacts("src/llm.ts", adapter).anthropic.loop, "adapter", "a messages list passed in is still an adapter");
  // The same adapter in a project that keeps a server-side chat history with a long fixed opening is
  // flagged, measured by the prefix its caller sends; with a short opening it is not.
  const chat = (opening) => j("const SYSTEM = `", opening, "`;\n", 'export async function POST(req) {\n  const { messages } = await req.json();\n  return complete([{ role: "user", content: SYSTEM }, ...messages]);\n}\n');
  assert.equal(rule({ "src/llm.ts": adapter, "app/api/chat/route.ts": chat(HANDBOOK) }).length, 1);
  assert.equal(rule({ "src/llm.ts": adapter, "app/api/chat/route.ts": chat("Be brief.") }).length, 0);
  // One call with a forced tool choice: a stop_reason check with no loop around it.
  const forced = j(
    "import anthropic\nclient = anthropic.Anthropic()\n",
    "def classify(text):\n",
    "    m = client.messages.", 'create(model="claude-haiku-4-5", max_tokens=200, tools=[TOOL], tool_choice={"type": "tool", "name": "label"}, messages=[{"role": "user", "content": text}])\n',
    '    if m.stop_reason != "tool_use":\n        raise ValueError("no label")\n    return m.content[0].input\n',
  );
  assert.equal(rule({ "app/classify.py": forced }).length, 0, "a forced tool call is one request");
  // An OpenAI-compatible gateway passes callers' requests through; the caller decides on caching.
  const gateway = { "app/main.py": '@app.post("/v1/chat/completions")\nasync def chat(body):\n    return await provider.chat(body)\n', "app/providers/anthropic.py": forced.replace("def classify(text)", "def chat(body)") + "    history.append({'role': 'assistant'})\n" };
  assert.equal(rule(gateway).length, 0);
  // A browser fetch with no API key cannot reach the API at all.
  const keyless = j(
    "const SYSTEM = `", HANDBOOK, "`;\nconst history = [];\nasync function send(text) {\n  history.push({ role: 'user', content: text });\n",
    "  const res = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ system: SYSTEM, messages: history }) });\n",
    "  const d = await res.json();\n  history.push({ role: 'assistant', content: d.content[0].text });\n}\n",
  );
  assert.equal(rule({ "public/app.js": keyless }).length, 0);
  assert.equal(rule({ "public/app.js": keyless.replace("'Content-Type': 'application/json'", "'x-api-key': KEY") }).length, 1);
});

test("the prompt cache finding states what is overpaid, the fix with the 1 hour cache, and how to prove it", () => {
  const [f] = byRule(scanDir(fixture({ "src/agent.ts": toolLoop() })), "ai-spend.no-prompt-cache");
  assert.match(f.why, /^Overpaid: /);
  // The saving follows from the prefix size and the calls per task: no cap in the loop, so 10 calls are
  // assumed and said so; 1 write at 125% and 9 reads at 10% instead of 10 full sends saves about 79%.
  assert.match(f.value, /about 10 calls per task \(no cap in the code; an assumption\)/);
  assert.match(f.value, /estimated saving about 79% of that prefix's input cost/);
  assert.match(f.why, /about 10% of the normal input price/);
  assert.match(f.why, /estimated from the code/);
  assert.match(f.fix, /^Fix: .*cache_control/);
  assert.match(f.fix, /1 hour cache/);
  assert.match(f.fix, /more than 5 minutes apart/);
  assert.match(f.fix, /Prove it: .*usage\.cache_read_input_tokens is above 0/);
  assert.doesNotMatch(`${f.title} ${f.value} ${f.why} ${f.fix}`, /[–—]/, "no en or em dashes");
});

test("a client built with options that name no key still spends the app's key (timeout, retries, baseURL)", () => {
  for (const opts of ["{ timeout: 30_000 }", "{ maxRetries: 2 }", "{ baseURL: process.env.LLM_BASE }"]) {
    const r = scanDir(fixture({ "app/api/chat/route.ts": nextRoute().replace(/new OpenAI\(\{[^)]*\}\)/, `new OpenAI(${opts})`) }));
    assert.equal(byRule(r, "ai-spend.unauthenticated-route").length, 1, opts);
    assert.equal(byRule(r, "ai-spend.no-rate-limit").length, 1, opts);
    assert.equal(byRule(r, "ai-spend.no-usage-cap").length, 1, opts);
  }
  const py = (ctor) => j("from fastapi import FastAPI\nfrom openai import OpenAI\napp = FastAPI()\n", `client = ${ctor}\n`, '@app.post("/ask")\ndef ask(q: str):\n', "    return client.chat.", 'completions.create(model="gpt-5-mini", messages=[{"role": "user", "content": q}])\n');
  assert.equal(byRule(scanDir(fixture({ "main.py": py("OpenAI(timeout=30)") })), "ai-spend.unauthenticated-route").length, 1);
  assert.equal(byRule(scanDir(fixture({ "main.py": py("OpenAI(api_key=body.key, timeout=30)") })), "ai-spend.unauthenticated-route").length, 0, "a key from the caller is their bill");
});

test("Vercel AI SDK default providers read the app's key", () => {
  const route = j('import { openai } from "@ai-sdk/openai";\nimport { streamText } from "ai";\n', "export async function POST(req) {\n", "  const { messages } = await req.json();\n", '  return streamText({ model: openai("gpt-4o"), messages }).toDataStreamResponse();\n}\n');
  assert.equal(byRule(scanDir(fixture({ "app/api/chat/route.ts": route })), "ai-spend.unauthenticated-route").length, 1);
  const byok = route.replace('import { openai } from "@ai-sdk/openai";', 'import { createOpenAI } from "@ai-sdk/openai";').replace('const { messages } = await req.json();', "const { messages, apiKey } = await req.json(); const openai = createOpenAI({ apiKey });");
  assert.equal(byRule(scanDir(fixture({ "app/api/chat/route.ts": byok })), "ai-spend.unauthenticated-route").length, 0);
});

test("a route that calls a helper module holding the model call is an AI route; one that imports something else is not", () => {
  const helper = j('import { GoogleGenAI } from "@google/genai";\n', "const ai = new GoogleGenAI({ apiKey: ", ENV, "GEMINI_API_KEY });\n", "export async function writeCaption(t) {\n", "  return (await ai.models.", 'generateContent({ model: "gemini-2.5-flash", contents: t })).text;\n}\n', "export function slug(s) { return s; }\n");
  const route = (name) => j(`import { ${name} } from "@/lib/ai";\n`, "export async function POST(req) {\n", "  const { topic } = await req.json();\n", `  return Response.json({ out: await ${name}(topic) });\n}\n`);
  const r = scanDir(fixture({ "lib/ai.ts": helper, "app/api/caption/route.ts": route("writeCaption") }));
  const [f] = byRule(r, "ai-spend.unauthenticated-route");
  assert.equal(f.file, "app/api/caption/route.ts");
  assert.match(f.value, /through lib\/ai\.ts/);
  assert.equal(byRule(scanDir(fixture({ "lib/ai.ts": helper, "app/api/caption/route.ts": route("slug") })), "ai-spend.unauthenticated-route").length, 0);
  const py = j("from fastapi import FastAPI\nfrom app.services.llm import summarize\napp = FastAPI()\n", '@app.post("/sum")\ndef s(text: str):\n    return summarize(text)\n');
  const pyHelper = j("from anthropic import Anthropic\nclient = Anthropic(max_retries=2)\n", "def summarize(t):\n", "    return client.messages.", 'create(model="claude-haiku-4-5", max_tokens=300, messages=[{"role": "user", "content": t}])\n');
  assert.equal(byRule(scanDir(fixture({ "app/main.py": py, "app/services/llm.py": pyHelper })), "ai-spend.unauthenticated-route").length, 1);
});

test("an intended public route with a per-IP limit, a signed webhook, a paid-plan check or a models listing is bounded", () => {
  const limited = scanDir(fixture({ "app/api/ask/route.ts": nextRoute("  const ok = await rateLimit(req.headers.get('x-forwarded-for'));\n  if (!ok) return new Response(null, { status: 429 });\n") }));
  for (const id of ["ai-spend.unauthenticated-route", "ai-spend.no-rate-limit", "ai-spend.no-usage-cap"]) assert.equal(byRule(limited, id).length, 0, id);
  const webhook = scanDir(fixture({ "app/api/hook/route.ts": nextRoute("  const evt = stripe.webhooks.constructEvent(body, sig, secret);\n") }));
  assert.equal(byRule(webhook, "ai-spend.unauthenticated-route").length, 0);
  assert.equal(byRule(webhook, "ai-spend.no-rate-limit").length, 0);
  const paid = scanDir(fixture({ "app/api/chat/route.ts": nextRoute(SESSION_GUARD + "  if (!user.isPremium) return new Response(null, { status: 402 });\n") }));
  assert.equal(byRule(paid, "ai-spend.no-rate-limit").length, 0);
  const models = j("export async function GET() {\n", "  const r = await fetch('https://api.openai.com/v1/models', { headers: { Authorization: `Bearer ${", ENV, "OPENAI_API_KEY}` } });\n", "  return Response.json(await r.json());\n}\n");
  assert.equal(byRule(scanDir(fixture({ "app/api/models/route.ts": models })), "ai-spend.unauthenticated-route").length, 0);
});

test("model call code inside a template string that the app writes out is not a call", () => {
  const gen = j("export function POST() {\n", "  const file = `import OpenAI from 'openai';\nconst openai = new OpenAI();\nconst r = await openai.chat.", "completions.create({ model: 'gpt-5-mini', messages });`;\n", "  return new Response(file);\n}\n", 'import OpenAI from "openai";\n');
  assert.equal(byRule(scanDir(fixture({ "app/api/export/route.ts": gen })), "ai-spend.unauthenticated-route").length, 0);
});

test("the Authorization header sent to the provider, or a CORS header list, is not a sign-in check", () => {
  const route = (extra) => j("export async function POST(req) {\n", extra, "  const r = await fetch('https://api.openai.com/v1/chat/completions', {\n", "    method: 'POST',\n", "    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${", ENV, "OPENAI_API_KEY}` },\n", "    body: await req.text(),\n  });\n  return new Response(await r.text());\n}\n");
  const cors = "  const h = { 'Access-Control-Allow-Headers': 'authorization, content-type' };\n";
  assert.equal(byRule(scanDir(fixture({ "pages/api/meal.ts": route(cors) })), "ai-spend.unauthenticated-route").length, 1);
  const inbound = "  const token = req.headers.get('authorization');\n  if (!(await verifyIdToken(token))) return new Response(null, { status: 401 });\n";
  assert.equal(byRule(scanDir(fixture({ "pages/api/meal.ts": route(inbound) })), "ai-spend.unauthenticated-route").length, 0);
});

test("a route shown only in a comment, or a helper export that never reaches the model, is not an AI route", () => {
  const llm = j('import OpenAI from "openai";\nconst client = new OpenAI();\n', "async function complete(p) {\n", "  return client.chat.", 'completions.create({ model: "gpt-5-mini", messages: [{ role: "user", content: p }] });\n}\n', "export async function summarize(t) { return complete(t); }\n", "export function providerSnapshot() { return [{ name: 'openai', configured: true }]; }\n");
  const health = j('import { providerSnapshot } from "../lib/llm";\n', 'router.get("/health", (_req, res) => res.json(providerSnapshot()));\n');
  const sum = j('import { summarize } from "../lib/llm";\n', 'router.post("/sum", async (req, res) => res.json(await summarize(req.body.text)));\n');
  assert.equal(byRule(scanDir(fixture({ "src/lib/llm.ts": llm, "src/routes/health.ts": health })), "ai-spend.unauthenticated-route").length, 0);
  const [f] = byRule(scanDir(fixture({ "src/lib/llm.ts": llm, "src/routes/sum.ts": sum })), "ai-spend.unauthenticated-route");
  assert.equal(f.line, 2, "points at the helper call");
  const doc = j('import { summarize } from "./lib/llm";\n', "/**\n * Mount it like this:\n *   app.post(\"/api/sum\", async (req, res) => res.json(await summarize(req.body)));\n */\n", "export const job = () => summarize('daily');\n");
  assert.equal(byRule(scanDir(fixture({ "src/lib/llm.ts": llm, "src/job.ts": doc })), "ai-spend.unauthenticated-route").length, 0);
});

test("an OpenAI webhook verified with webhooks.unwrap cannot be driven by callers", () => {
  const hook = nextRoute("  const event = await openai.webhooks.unwrap(await req.text(), Object.fromEntries(req.headers));\n");
  const r = scanDir(fixture({ "app/api/hook/route.ts": hook }));
  assert.equal(byRule(r, "ai-spend.unauthenticated-route").length, 0);
  assert.equal(byRule(r, "ai-spend.no-rate-limit").length, 0);
});

test("a route that calls a client imported from a module that builds it with the app's key is an AI route", () => {
  const client = j('import OpenAI from "openai";\n', "export const openai = new OpenAI({ apiKey: ", ENV, "OPENAI_API_KEY });\n");
  const route = j('import { Router } from "express";\nimport { openai } from "../lib/openaiClient";\nconst router = Router();\n', 'router.post("/sales-chat", async (req, res) => {\n', "  const r = await openai.chat.", 'completions.create({ model: "gpt-5-mini", messages: [{ role: "user", content: req.body.message }] });\n', "  res.json(r);\n});\nexport default router;\n");
  const [f] = byRule(scanDir(fixture({ "src/lib/openaiClient.ts": client, "src/routes/salesChat.ts": route })), "ai-spend.unauthenticated-route");
  assert.equal(f.file, "src/routes/salesChat.ts");
  assert.equal(f.line, 5);
  const byok = client.replace(/new OpenAI\(\{ apiKey: [^}]*\}\)/, "(key) => new OpenAI({ apiKey: key })");
  assert.equal(byRule(scanDir(fixture({ "src/lib/openaiClient.ts": byok, "src/routes/salesChat.ts": route })), "ai-spend.unauthenticated-route").length, 0);
});

test("client options built first and passed whole are read: a key from the request is the caller's bill", () => {
  const app = (keyExpr) =>
    j(
      "import os\nfrom fastapi import FastAPI, Body\nfrom openai import OpenAI\napp = FastAPI()\n",
      '@app.post("/api/test-llm")\ndef test_llm(data: dict = Body(...)):\n',
      '    api_key = data.get("openai_api_key")\n',
      `    client_kwargs = {"api_key": ${keyExpr}, "timeout": 8.0}\n`,
      "    client = OpenAI(**client_kwargs)\n",
      "    return client.chat.", 'completions.create(model=data.get("model"), messages=[{"role": "user", "content": "ping"}], max_tokens=2).to_dict()\n',
    );
  assert.equal(byRule(scanDir(fixture({ "app.py": app("api_key") })), "ai-spend.unauthenticated-route").length, 0);
  // Twin: the same options holding the app's own key from the environment.
  assert.equal(byRule(scanDir(fixture({ "app.py": app('os.environ["OPENAI_API_KEY"]') })), "ai-spend.unauthenticated-route").length, 1);
});

test("a cron job behind CRON_SECRET or an admin route behind a sign-in has no per-user limit to add", () => {
  const cron = nextRoute("  if (req.headers.get('authorization') !== `Bearer ${process.env.CRON_SECRET}`) return new Response(null, { status: 401 });\n");
  const r = scanDir(fixture({ "app/api/cron/digest/route.ts": cron }));
  assert.equal(byRule(r, "ai-spend.unauthenticated-route").length, 0);
  assert.equal(byRule(r, "ai-spend.no-rate-limit").length, 0);
  const admin = scanDir(fixture({ "app/api/admin/learning/route.ts": nextRoute(SESSION_GUARD) }));
  assert.equal(byRule(admin, "ai-spend.no-rate-limit").length, 0);
  const openAdmin = scanDir(fixture({ "app/api/admin/learning/route.ts": nextRoute() }));
  assert.equal(byRule(openAdmin, "ai-spend.unauthenticated-route").length, 1, "an admin path with no check is still open");
});

test("a route that calls an imported guard which checks the user and limits the rate is bounded", () => {
  const guard = j('import { getAuthedUser } from "@/lib/supabase/server";\n', "export async function guardPaidRoute(route) {\n", "  const user = await getAuthedUser();\n", "  if (!user) return Response.json({ error: 'signed out' }, { status: 401 });\n", "  const { data: calls } = await user.supabase.rpc('record_api_call', { p_route: route });\n", "  if (calls > 60) return Response.json({ error: 'slow down' }, { status: 429 });\n", "  return null;\n}\n");
  const server = j("export async function getAuthedUser() {\n", "  const supabase = createClient();\n", "  const { data: { user } } = await supabase.auth.getUser();\n", "  return user;\n}\n");
  const route = (call) => nextRoute(call ? "  const refused = await guardPaidRoute('respond');\n  if (refused) return refused;\n" : "").replace("export async function POST", 'import { guardPaidRoute } from "@/lib/api-guard";\nexport async function POST');
  const files = (call) => ({ "lib/api-guard.ts": guard, "lib/supabase/server.ts": server, "app/api/respond/route.ts": route(call) });
  const r = scanDir(fixture(files(true)));
  for (const id of ["ai-spend.unauthenticated-route", "ai-spend.no-rate-limit"]) assert.equal(byRule(r, id).length, 0, id);
  const imported = scanDir(fixture(files(false)));
  assert.equal(byRule(imported, "ai-spend.unauthenticated-route").length, 1, "imported but never called guards nothing");
});

test("a server that listens only on 127.0.0.1 with nothing that deploys it is a local tool", () => {
  const app = j("from flask import Flask, request\nfrom openai import OpenAI\nclient = OpenAI()\napp = Flask(__name__)\n", '@app.post("/api/describe")\ndef describe():\n', "    return client.chat.", 'completions.create(model="gpt-5-mini", messages=[{"role": "user", "content": request.json["q"]}]).to_dict()\n', 'if __name__ == "__main__":\n    app.run(host="127.0.0.1", port=5050)\n');
  assert.equal(byRule(scanDir(fixture({ "backend/app.py": app })), "ai-spend.unauthenticated-route").length, 0);
  assert.equal(byRule(scanDir(fixture({ "backend/app.py": app, Dockerfile: "FROM python:3.13\nCMD gunicorn backend.app:app\n" })), "ai-spend.unauthenticated-route").length, 1);
  assert.equal(byRule(scanDir(fixture({ "backend/app.py": app.replace('host="127.0.0.1"', 'host="0.0.0.0"') })), "ai-spend.unauthenticated-route").length, 1);
});

test("a model helper that enforces a per-tenant rate limit itself bounds the routes that call it", () => {
  const client = (limited) =>
    j(
      'import OpenAI from "openai";\nconst openai = new OpenAI();\n',
      "export async function complete(tenantId, prompt) {\n",
      limited ? "  const used = await prisma.planRateLimit.findUnique({ where: { tenantId } });\n  if (used.count >= used.max) throw new Error('rate limit');\n" : "",
      "  return openai.chat.",
      'completions.create({ model: "gpt-5-mini", messages: [{ role: "user", content: prompt }] });\n}\n',
    );
  const route = j('import { complete } from "@/lib/ai/client";\n', "export async function POST(req) {\n", SESSION_GUARD, "  return Response.json(await complete(session.user.tenantId, (await req.json()).q));\n}\n");
  assert.equal(byRule(scanDir(fixture({ "lib/ai/client.ts": client(true), "app/api/copy/route.ts": route })), "ai-spend.no-rate-limit").length, 0);
  assert.equal(byRule(scanDir(fixture({ "lib/ai/client.ts": client(false), "app/api/copy/route.ts": route })), "ai-spend.no-rate-limit").length, 1);
});

test("in Python, a call named in a docstring or a comment is not a call", () => {
  const py = (doc) =>
    j(
      "import anthropic\n",
      'SYSTEM = """', HANDBOOK, '"""\n',
      "class LocalClient:\n",
      `    """Talks to a local model.\n\n    It exposes the same \`client.`,
      "messages.create(...)` shape as the SDK.\n",
      `    """\n`,
      "    def chat(self, history):\n",
      "        history.append({'role': 'assistant', 'content': 'x'})\n",
      doc ? "        # was: self.client." : "        return self.client.",
      "messages.create(model='claude-sonnet-4-5', system=SYSTEM, messages=history)\n",
    );
  assert.equal(byRule(scanDir(fixture({ "app/llm.py": py(true) })), "ai-spend.no-prompt-cache").length, 0);
  assert.equal(byRule(scanDir(fixture({ "app/llm.py": py(false) })), "ai-spend.no-prompt-cache").length, 1);
});

// ---- Served routes and auth the route does not show itself ---------------------------------------
test("a handler file nothing serves or imports is dead code: helpers next to app routes, a route.ts outside app/", () => {
  const rule = (files) => byRule(scanDir(fixture(files)), "ai-spend.unauthenticated-route");
  assert.equal(rule({ "app/api/chat/route-handlers/solana.ts": nextRoute() }).length, 0, "not a route.ts, nothing imports it");
  assert.equal(rule({ "apps/web/api/webhooks/route.ts": nextRoute() }).length, 0, "a route.ts outside any app/ directory");
  assert.equal(rule({ "src/app/api/chat/route.ts": nextRoute() }).length, 1, "the real route is still flagged");
  // An Express router module is served only if the server mounts it.
  const router = j('import express from "express";\nimport OpenAI from "openai";\nconst openai = new OpenAI({ apiKey: ', ENV, "OPENAI_API_KEY });\nconst router = express.Router();\n", 'router.post("/chat", async (req, res) => {\n', "  const r = await openai.chat.", 'completions.create({ model: "gpt-5-mini", messages: req.body.messages });\n', "  res.json(r);\n});\nexport default router;\n");
  const server = (use) => j('import express from "express";\nimport chat from "./chat.js";\nconst app = express();\n', use, "app.listen(3000);\n");
  assert.equal(rule({ "server/chat.js": router }).length, 0, "a router nothing mounts");
  assert.equal(rule({ "server/chat.js": router, "server/index.js": server('app.use("/api", chat);\n') }).length, 1, "mounted by the server");
  // A FastAPI router is served when the app imports it, also by a relative import.
  const pyRouter = j("from fastapi import APIRouter\nfrom openai import OpenAI\nclient = OpenAI()\nrouter = APIRouter()\n", '@router.post("/ask")\ndef ask(q: str):\n', "    return client.chat.", 'completions.create(model="gpt-5-mini", messages=[{"role": "user", "content": q}])\n');
  const pyMain = "from fastapi import FastAPI\nfrom .agents.chat.api import router as chat_router\napp = FastAPI()\napp.include_router(chat_router)\n";
  assert.equal(rule({ "backend/agents/chat/api.py": pyRouter }).length, 0, "a router nothing includes");
  assert.equal(rule({ "backend/agents/chat/api.py": pyRouter, "backend/main.py": pyMain }).length, 1, "included through a relative import");
});

test("auth applied before the router is mounted, or by the Next.js middleware, signs the route in", () => {
  const rule = (files) => byRule(scanDir(fixture(files)), "ai-spend.unauthenticated-route");
  const router = j('import express from "express";\nimport OpenAI from "openai";\nconst openai = new OpenAI({ apiKey: ', ENV, "OPENAI_API_KEY });\nconst router = express.Router();\n", 'router.post("/chat", async (req, res) => {\n', "  const r = await openai.chat.", 'completions.create({ model: "gpt-5-mini", messages: req.body.messages });\n', "  res.json(r);\n});\nexport default router;\n");
  const server = (use) => j('import express from "express";\nimport chat from "./chat.js";\nimport { requireAuth } from "./auth.js";\nconst app = express();\n', use, "app.listen(3000);\n");
  assert.equal(rule({ "server/chat.js": router, "server/index.js": server('app.use(requireAuth);\napp.use("/api", chat);\n') }).length, 0);
  assert.equal(rule({ "server/chat.js": router, "server/index.js": server('app.use("/api", requireAuth, chat);\n') }).length, 0);
  assert.equal(rule({ "server/chat.js": router, "server/index.js": server('app.use("/api", chat);\napp.use(requireAuth);\n') }).length, 1, "auth added after the router does not cover it");
  // Clerk: every route outside the public list must sign in.
  const clerk = (publicList) => j('import { clerkMiddleware, createRouteMatcher } from "@clerk/nextjs/server";\n', `const isPublicRoute = createRouteMatcher([${publicList}]);\n`, "export default clerkMiddleware(async (auth, req) => {\n  if (!isPublicRoute(req)) await auth.protect();\n});\n", 'export const config = { matcher: ["/((?!_next|[^?]*\\.(?:css|js|png)).*)", "/(api|trpc)(.*)"] };\n');
  assert.equal(rule({ "app/api/chat/route.ts": nextRoute(), "middleware.ts": clerk('"/", "/sign-in(.*)"') }).length, 0);
  assert.equal(rule({ "app/api/chat/route.ts": nextRoute(), "middleware.ts": clerk('"/", "/api/chat(.*)"') }).length, 1, "the route is on the public list");
  // A middleware whose matcher leaves out /api does not run on the route.
  const session = (matcher) => j('import { getToken } from "next-auth/jwt";\nimport { NextResponse } from "next/server";\n', "export async function middleware(req) {\n  const token = await getToken({ req });\n  if (!token) return NextResponse.redirect(new URL('/login', req.url));\n  return NextResponse.next();\n}\n", `export const config = { matcher: [${matcher}] };\n`);
  assert.equal(rule({ "app/api/chat/route.ts": nextRoute(), "middleware.ts": session('"/api/:path*"') }).length, 0);
  assert.equal(rule({ "app/api/chat/route.ts": nextRoute(), "middleware.ts": session('"/((?!api|_next/static|favicon.ico).*)"') }).length, 1);
  // A public list written as a boolean of path tests, with or without semicolons.
  const flagged = (semi) => j('import { getToken } from "next-auth/jwt";\nimport { NextResponse } from "next/server";\n', "export async function middleware(req) {\n  const { pathname } = req.nextUrl" + semi + "\n  const isWebhook = pathname === '/api/stripe/webhook'" + semi + "\n  const isPublicApiRoute = isWebhook ||\n    pathname.startsWith('/api/chat')" + semi + "\n  const token = await getToken({ req })" + semi + "\n  if (!token && !isPublicApiRoute) return NextResponse.redirect(new URL('/login', req.url))" + semi + "\n  return NextResponse.next()" + semi + "\n}\n", 'export const config = { matcher: ["/((?!_next/static|favicon.ico).*)"] };\n');
  assert.equal(rule({ "app/api/chat/route.ts": nextRoute(), "middleware.ts": flagged(";") }).length, 1, "the route is on the public list");
  assert.equal(rule({ "app/api/chat/route.ts": nextRoute(), "middleware.ts": flagged("") }).length, 1, "the same list without semicolons");
  assert.equal(rule({ "app/api/summary/route.ts": nextRoute(), "middleware.ts": flagged(";") }).length, 0, "a route off the list must sign in");
  // A shared secret from the environment compared with the request is a caller check.
  const secret = nextRoute("  const { code } = await req.clone().json();\n  if (code !== " + ENV + "CRAWL_AUTH_CODE) return new Response(null, { status: 401 });\n");
  assert.equal(rule({ "app/api/crawl/route.ts": secret }).length, 0);
});

test("a global limiter added as middleware and a per-tenant plan limit bound the routes", () => {
  const py = (extra) =>
    j(
      "from fastapi import FastAPI\nfrom openai import OpenAI\nimport os\n",
      extra,
      'client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])\napp = FastAPI()\n',
      '@app.post("/chat")\nasync def chat(body: dict, user=Depends(current_user)):\n',
      "    return client.chat.", 'completions.create(model="gpt-5-mini", messages=body["messages"])\n',
    );
  const limited = scanDir(fixture({ "app/main.py": py("from app.ratelimit import RateLimitMiddleware\n") + "app.add_middleware(RateLimitMiddleware)\n" }));
  assert.equal(byRule(limited, "ai-spend.no-rate-limit").length, 0);
  assert.equal(byRule(scanDir(fixture({ "app/main.py": py("") })), "ai-spend.no-rate-limit").length, 1);
  const tenant = nextRoute(SESSION_GUARD + "  const check = await enforceSubscriptionLimits(session.user.tenantId, 'conversation');\n  if (!check.allowed) return new Response(null, { status: 429 });\n");
  assert.equal(byRule(scanDir(fixture({ "app/api/chat/route.ts": tenant })), "ai-spend.no-usage-cap").length, 0);
  assert.equal(byRule(scanDir(fixture({ "app/api/chat/route.ts": nextRoute(SESSION_GUARD) })), "ai-spend.no-usage-cap").length, 1);
});

// ---- Price savings candidates (off by default) -----------------------------------------------------
const candidate = (files, id) => byRule(scanDefault(fixture(files), { candidates: [id] }), id);

test("an OpenAI prompt that opens with per-request data before a long fixed text is flagged as a candidate only", () => {
  const id = "ai-spend.prompt-cache-broken-prefix";
  // A real prompt spans many lines (one very long line reads as minified code and is skipped).
  const HANDBOOK_LINES = HANDBOOK.replace(/\. /g, ".\n");
  const file = (system) =>
    j(
      'import OpenAI from "openai";\nconst openai = new OpenAI();\n',
      "export async function answer(user, question) {\n",
      `  const system = \`${system}\`;\n`,
      "  return openai.chat.", 'completions.create({ model: "gpt-5-mini", messages: [{ role: "system", content: system }, { role: "user", content: question }] });\n}\n',
    );
  const [f] = candidate({ "lib/answer.ts": file("Customer: $" + "{user.name}, plan $" + "{user.plan}. " + HANDBOOK_LINES) }, id);
  assert.equal(f.candidate, true);
  assert.match(f.value, /opens with user\.name \(per-request data\), then about 2,\d{3} tokens of fixed text/);
  assert.match(f.fix, /cached_tokens/);
  assert.equal(candidate({ "lib/answer.ts": file(HANDBOOK_LINES + " Customer: $" + "{user.name}.") }, id).length, 0, "fixed text first");
  assert.equal(candidate({ "lib/answer.ts": file("Today is $" + "{today}. " + HANDBOOK_LINES) }, id).length, 0, "a date only");
  assert.equal(candidate({ "lib/answer.ts": file("Customer: $" + "{user.name}. Be brief.") }, id).length, 0, "short prompt");
  assert.equal(byRule(scanDefault(fixture({ "lib/answer.ts": file("Customer: $" + "{user.name}. " + HANDBOOK_LINES) })), id).length, 0, "off by default");
});

test("a top-tier model asked for a few tokens of label is flagged as a candidate only", () => {
  const id = "ai-spend.expensive-model-for-simple-task";
  const file = (model, max, name = "classifyTicket") =>
    j(
      'import Anthropic from "@anthropic-ai/sdk";\nconst client = new Anthropic();\n',
      `export async function ${name}(text) {\n`,
      "  const r = await client.messages.", `create({ model: "${model}", max_tokens: ${max}, messages: [{ role: "user", content: text }] });\n`,
      "  return r.content[0].text;\n}\n",
    );
  const [f] = candidate({ "lib/triage.ts": file("claude-opus-4-5", 20) }, id);
  assert.match(f.value, /claude-opus-4-5 with an output cap of 20 tokens in classifyTicket/);
  assert.equal(candidate({ "lib/triage.ts": file("claude-opus-4-5", 200) }, id).length, 1, "a classifier with a 200 token cap");
  assert.equal(candidate({ "lib/triage.ts": file("claude-opus-4-5", 200, "writeReport") }, id).length, 0, "open-ended work");
  assert.equal(candidate({ "lib/triage.ts": file("claude-haiku-4-5", 20) }, id).length, 0, "already a small model");
  assert.equal(byRule(scanDefault(fixture({ "lib/triage.ts": file("claude-opus-4-5", 20) })), id).length, 0, "off by default");
});

// ---- Round 3 (fresh-3 labels): operator-only secrets, admin routes, once-per-record calls -------------
const rate = (files) => byRule(scanDir(fixture(files)), "ai-spend.no-rate-limit");

test("a route behind an operator-held secret (service role, header key, static token list) is not a rate-limit gap", () => {
  const svc = nextRoute("  const fail = requireServiceRole(req);\n  if (fail) return fail;\n");
  assert.equal(rate({ "app/api/chat/route.ts": svc }).length, 0);
  const header = nextRoute("  if (req.headers.get(\"Update-Key\") !== " + ENV + "UPDATE_KEY) return new Response(null, { status: 401 });\n");
  assert.equal(rate({ "app/api/chat/route.ts": header }).length, 0);
  const tokens = nextRoute("  const fail = tokenAuthGate(req.headers.get(\"x-token\"), " + ENV + "APP_ACCESS_TOKENS);\n  if (fail) return fail;\n");
  assert.equal(rate({ "app/api/chat/route.ts": tokens }).length, 0);
  const admin = nextRoute("  const s = verifyAdminSession(req.headers.get(\"cookie\"));\n  if (!s) return new Response(null, { status: 401 });\n");
  assert.equal(rate({ "app/api/chat/route.ts": admin }).length, 0);
  // Twins: a user session alone, and a shared password handed out to users, still need a limit.
  assert.equal(rate({ "app/api/chat/route.ts": nextRoute(SESSION_GUARD) }).length, 1);
  const password = nextRoute("  if (req.headers.get(\"x-password\") !== " + ENV + "SITE_PASSWORD) return new Response(null, { status: 401 });\n");
  assert.equal(rate({ "app/api/chat/route.ts": password }).length, 1);
});

test("the operator secret read into a name first, or the header read into a name first, is the same gate", () => {
  const bot = nextRoute("  const secret = " + ENV + "BOT_API_SECRET;\n  if (!secret || req.headers.get(\"x-bot-secret\") !== secret) return new Response(null, { status: 401 });\n");
  assert.equal(rate({ "app/api/bot/route.ts": bot }).length, 0);
  const py = j(
    "import os\nfrom flask import Flask, request, abort\nfrom openai import OpenAI\nclient = OpenAI()\napp = Flask(__name__)\n",
    'API_KEY = os.environ.get("APP_API_KEY", "")\n',
    '@app.post("/api/ask")\ndef ask():\n    provided = request.headers.get("X-API-Key")\n    if provided != API_KEY:\n        abort(401)\n',
    "    return client.chat.", 'completions.create(model="gpt-5-mini", messages=[{"role": "user", "content": request.json["q"]}]).to_dict()\n',
    'app.run(host="0.0.0.0")\n',
  );
  assert.equal(rate({ "server/app.py": py }).length, 0);
  // Twins: a shared password in a name is handed out to users, and a name that is never compared
  // with a request header guards nothing.
  const password = nextRoute("  const pass = " + ENV + "SITE_PASSWORD;\n  if (req.headers.get(\"x-password\") !== pass) return new Response(null, { status: 401 });\n");
  assert.equal(rate({ "app/api/bot/route.ts": password }).length, 1);
  const unused = nextRoute("  const secret = " + ENV + "BOT_API_SECRET;\n  console.log(Boolean(secret));\n");
  assert.equal(rate({ "app/api/bot/route.ts": unused }).length, 1);
});

test("admin routes behind a sign-in do not count, but a public route in the same router file does", () => {
  const head = j('import express from "express";\nimport OpenAI from "openai";\nconst openai = new OpenAI({ apiKey: ', ENV, "OPENAI_API_KEY });\nconst router = express.Router();\n", "function checkAuth(req, res) {\n  if (req.headers.authorization !== 'Bearer ' + ", ENV, "ADMIN_SECRET) { res.status(401).end(); return false; }\n  return true;\n}\n");
  const route = (p, guard) => j(`router.post("${p}", async (req, res) => {\n`, guard ? "  if (!checkAuth(req, res)) return;\n" : "", "  const r = await openai.chat.", 'completions.create({ model: "gpt-5-mini", messages: req.body.messages });\n', "  res.json(r);\n});\n");
  const server = 'import express from "express";\nimport r from "./routes.js";\nconst app = express();\napp.use(r);\napp.listen(3000);\n';
  const adminOnly = head + route("/admin/insights", true) + route("/admin/generate", true) + "export default router;\n";
  assert.equal(rate({ "server/routes.js": adminOnly, "server/index.js": server }).length, 0);
  const mixed = head + route("/admin/insights", true) + route("/public/generate", false) + "export default router;\n";
  const [f] = rate({ "server/routes.js": mixed, "server/index.js": server });
  assert.ok(f, "the public route still needs a limit");
  assert.equal(f.line, mixed.slice(0, mixed.lastIndexOf("completions")).split("\n").length, "points at the public route's call");
});

test("a call that runs once per stored record (returns early when already done) is bounded", () => {
  const once = nextRoute("  const { id } = await req.clone().json();\n  const prior = await db.find(id);\n  if (prior.output) return Response.json({ message: \"Already processed\" });\n");
  assert.equal(rate({ "app/api/chat/route.ts": once }).length, 0);
  assert.equal(byRule(scanDir(fixture({ "app/api/chat/route.ts": once })), "ai-spend.unauthenticated-route").length, 0);
  const lookup = nextRoute("  const { id } = await req.clone().json();\n  const prior = await db.find(id);\n  if (!prior) return Response.json({ message: \"Not found\" }, { status: 404 });\n");
  assert.equal(rate({ "app/api/chat/route.ts": lookup }).length, 1, "a lookup alone does not stop repeats");
});

test("the once-per-record early return also counts before a call through an imported model helper", () => {
  const helper = j('import OpenAI from "openai";\nconst openai = new OpenAI({ apiKey: ', ENV, "OPENAI_API_KEY });\n", "export async function ask(prompt) {\n  return openai.chat.", 'completions.create({ model: "gpt-5-mini", messages: [{ role: "user", content: prompt }] });\n}\n');
  const route = (guard) => j('import { ask } from "@/lib/ai";\n', "export async function POST(req) {\n  const { id } = await req.json();\n  const row = await db.find(id);\n", guard, "  const r = await ask(row.text);\n  return Response.json(r);\n}\n");
  const once = route("  if (row.summary) return Response.json({ status: 'already_summarized' });\n");
  assert.equal(byRule(scanDir(fixture({ "lib/ai.ts": helper, "app/api/sum/route.ts": once })), "ai-spend.unauthenticated-route").length, 0);
  assert.equal(byRule(scanDir(fixture({ "lib/ai.ts": helper, "app/api/sum/route.ts": route("") })), "ai-spend.unauthenticated-route").length, 1);
});

// ---- Prompt caching: prefixes put together from several places -------------------------------------
const uncached = (files) => byRule(scanDir(fixture(files)), "ai-spend.no-prompt-cache");
const prose = (chars) => "Follow the support handbook to the letter. ".repeat(Math.ceil(chars / 43)).slice(0, chars);
// A tool loop on Sonnet (1,024 token minimum) with whatever head and request fields a test needs.
const loopFile = (head, fields, model = "claude-sonnet-4-5") =>
  j(
    ANTH_IMPORT,
    head,
    "export async function run(task) {\n",
    '  const messages = [{ role: "user", content: task }];\n',
    "  for (;;) {\n",
    `    const r = await ${CREATE}({ model: "${model}", max_tokens: 2000, ${fields}, messages });\n`,
    '    if (r.stop_reason !== "tool_use") return r;\n',
    '    messages.push({ role: "assistant", content: r.content });\n',
    "  }\n}\n",
  );

test("a tool list put together from imported lists and single tools is as long as what it names", () => {
  const tool = (name, chars) => `{ name: "${name}", description: "${prose(chars)}", input_schema: { type: "object", properties: {} } }`;
  const files = (chars) => ({
    "src/mail.ts": `export const mailTools = [${tool("send", chars)}, ${tool("read", chars)}];\n`,
    "src/calendar.ts": `export const createEvent = ${tool("create_event", chars)};\n`,
    "src/agent.ts": loopFile('import { mailTools } from "./mail";\nimport { createEvent } from "./calendar";\nconst tools = [...mailTools, createEvent];\n', "tools"),
  });
  assert.equal(uncached(files(1800)).length, 1, "three tools, about 1,400 tokens together");
  assert.equal(uncached(files(150)).length, 0, "three short tools");
});

test("the code that runs a tool is not part of what is sent", () => {
  const work = "    await db.insert({ kind: 'mail', state: 'queued', owner: input.owner });\n".repeat(120);
  const file = (description) => loopFile(`const tools = [{ name: "send", description: "${description}", input_schema: {}, run: async (input) => {\n${work}} }];\n`, "tools");
  assert.equal(uncached({ "src/agent.ts": file("Send one mail.") }).length, 0);
  assert.equal(uncached({ "src/agent.ts": file(prose(5000)) }).length, 1);
});

test("a LangGraph agent with a tool node is a tool loop; the same model asked once is not", () => {
  const head = j('import { ChatAnthropic } from "@langchain/anthropic";\nconst SYSTEM = `', prose(7000), '`;\nconst model = new ChatAnthropic({ model: "claude-sonnet-4-5" });\n');
  const graph = j(head, 'import { ToolNode } from "@langchain/langgraph/prebuilt";\n', 'const graph = new StateGraph(State).addNode("agent", (s) => model.invoke([new SystemMessage(SYSTEM), ...s.messages])).addNode("tools", new ToolNode(tools));\n');
  const once = j(head, "export const summarize = (text) => model.invoke([new SystemMessage(SYSTEM), new HumanMessage(text)]);\n");
  assert.equal(uncached({ "src/graph.ts": graph }).length, 1);
  assert.equal(uncached({ "src/graph.ts": once }).length, 0);
});

test("a prompt builder with a destructured parameter, and a function that picks one of two tool lists, are measured", () => {
  const files = (chars) => ({
    "src/prompts.ts": j(
      "export function buildSystemPrompt({ name, files }: { name: string; files: string[] }) {\n  return [`", prose(chars), "`, `Project: ${name}`].join(' ');\n}\n",
      `const PLAN_TOOLS = [{ name: "plan", description: "${prose(500)}", input_schema: {} }];\n`,
      `const ALL_TOOLS = [{ name: "write", description: "${prose(chars)}", input_schema: {} }];\n`,
      "export function getTools(plan: boolean) {\n  return plan ? PLAN_TOOLS : ALL_TOOLS;\n}\n",
    ),
    "src/agent.ts": loopFile('import { buildSystemPrompt, getTools } from "./prompts";\n', 'system: buildSystemPrompt({ name: "x", files: [] }), tools: getTools(false)'),
  });
  assert.equal(uncached(files(2600)).length, 1, "about 650 tokens each, above the minimum together");
  assert.equal(uncached(files(900)).length, 0);
});

test("a prompt that a file sends once does not count as the prefix of the conversation next to it", () => {
  const client = (chatSystem) =>
    j(
      ANTH_IMPORT,
      "const REPORT_PROMPT = `", prose(8000), "`;\n",
      `const send = (o) => ${CREATE}({ model: "claude-sonnet-4-5", max_tokens: 900, system: o.system, messages: o.messages });\n`,
      'export const report = (input) => send({ system: REPORT_PROMPT, messages: [{ role: "user", content: fill({ ...input }) }] });\n',
      "export const chat = (history, text) => send({ system: ", chatSystem, ', messages: [...history, { role: "user", content: text }, { role: "assistant", content: "" }] });\n',
    );
  assert.equal(uncached({ "src/llm.ts": client('"Be brief."') }).length, 0);
  assert.equal(uncached({ "src/llm.ts": client("REPORT_PROMPT") }).length, 1);
});

test("an app whose users bring their own key is not told about its own bill", () => {
  const settings = '<input placeholder="sk-ant-..." onChange={(e) => localStorage.setItem("apiKey", e.target.value)} />;\n';
  const agent = toolLoop().replace("new Anthropic()", "new Anthropic({ apiKey: opts.key })");
  const owner = toolLoop().replace("new Anthropic()", j("new Anthropic({ apiKey: ", ENV, "ANTHROPIC_API_KEY })"));
  assert.equal(uncached({ "src/Settings.tsx": settings, "src/agent.ts": agent }).length, 0);
  assert.equal(uncached({ "src/Settings.tsx": settings, "src/agent.ts": owner }).length, 1, "the app has a key of its own");
  assert.equal(uncached({ "src/Settings.tsx": settings, "src/agent.ts": toolLoop() }).length, 1, "a client with no arguments reads the app's key");
  const ask = (message) => owner.replace("export async", `if (!key) throw new Error("${message}");\nexport async`);
  assert.equal(uncached({ "src/agent.ts": ask("Add your Claude API key first") }).length, 0, "the server key is only the fallback");
  assert.equal(uncached({ "src/agent.ts": ask("Add your Claude API key to the .env file") }).length, 1, "a message for the owner");
});

test("the smallest cacheable prompt follows the model, and names that are not models do not count", () => {
  // About 975 tokens resent with a growing history: enough from half the model's minimum.
  const at = (model, note = "") => uncached({ "src/agent.ts": toolLoop("", prose(3900)).replace("claude-sonnet-4-5", model) + note }).length;
  assert.equal(at("claude-opus-4-8"), 1, "1,024");
  assert.equal(at("claude-opus-5-5"), 1, "512");
  assert.equal(at("claude-opus-4-7"), 0, "2,048");
  assert.equal(at("claude-opus-4-6"), 0, "4,096");
  assert.equal(at("claude-opus-4-6", '\nexport const agent = "claude-code";\n'), 0);
});

test("an agent framework's tool loop fires from the model's minimum, not below it", () => {
  const graph = (chars) =>
    j('import { ChatAnthropic } from "@langchain/anthropic";\nimport { ToolNode } from "@langchain/langgraph/prebuilt";\n', "const SYSTEM = `", prose(chars), '`;\nconst model = new ChatAnthropic({ model: "claude-sonnet-4-5" });\nexport const node = new ToolNode(tools);\nexport const step = (s) => model.invoke([new SystemMessage(SYSTEM), ...s.messages]);\n');
  assert.equal(uncached({ "src/graph.ts": graph(4300) }).length, 1, "about 1,075 tokens");
  assert.equal(uncached({ "src/graph.ts": graph(3700) }).length, 0, "about 925 tokens");
});
