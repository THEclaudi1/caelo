// Precision and recall regressions for the AI runtime rules (9 Dec 2026 labelling bar). Every
// "should flag" fixture has a "should not flag" twin; code under test is assembled at runtime.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";

process.env.GIT_CEILING_DIRECTORIES = tmpdir();
delete process.env.CAELO_CANDIDATE_RULES;

const made = [];
function fixture(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "ai-runtime-"));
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
const lines = (...l) => l.join("\n") + "\n";
const hits = (files, id) => scanDir(fixture(files), { candidates: true }).findings.filter((f) => f.ruleId === id);
const OPENAI_CALL = j("openai.chat.", "completions.create");
const NT = "ai-reliability.no-timeout";

// ---- no-timeout: the SDK default (10 minutes, retried twice) is not a cap ------------------------
const route = (head, ctor = "") =>
  lines(
    'import OpenAI from "openai";',
    head,
    `const openai = new OpenAI(${ctor});`,
    "export async function POST(req) {",
    "  const { prompt } = await req.json();",
    j("  const c = await ", OPENAI_CALL, '({ model: "gpt-5-mini", messages: [{ role: "user", content: prompt }] });'),
    "  return Response.json({ text: c.choices[0].message.content });",
    "}",
  );

test("no-timeout: a route capped at 60 s or less (maxDuration, Edge) is quiet; a longer cap still fires", () => {
  assert.equal(hits({ "app/api/chat/route.ts": route("export const maxDuration = 30;") }, NT).length, 0);
  assert.equal(hits({ "app/api/chat/route.ts": route("export const runtime = 'edge';") }, NT).length, 0);
  assert.equal(hits({ "app/api/chat/route.ts": route("export const maxDuration = 300;") }, NT).length, 1);
});

test("no-timeout: an async Anthropic client in FastAPI fires; with timeout= it does not", () => {
  const py = (arg) => lines("from fastapi import FastAPI", "from anthropic import AsyncAnthropic", `client = AsyncAnthropic(${arg})`, "app = FastAPI()", "@app.post('/ask')", "async def ask(q: str):", j("    m = await client.messages", ".create(model='claude-sonnet-4-5', max_tokens=500, messages=[{'role': 'user', 'content': q}])"), "    return m.content[0].text");
  const [f] = hits({ "app/main.py": py("") }, NT);
  assert.ok(f);
  assert.match(f.why, /30 minutes/);
  assert.equal(hits({ "app/main.py": py("timeout=30") }, NT).length, 0);
});

test("no-timeout: an AI SDK call in a server action fires; with abortSignal it does not", () => {
  const action = (opt) => lines("'use server';", 'import { generateText } from "ai";', 'import { openai } from "@ai-sdk/openai";', "export async function summarize(text) {", `  const { text: out } = await generateText({ model: openai("gpt-5-mini"), prompt: text${opt} });`, "  return out;", "}");
  assert.equal(hits({ "app/actions/summarize.ts": action("") }, NT).length, 1);
  assert.equal(hits({ "app/actions/summarize.ts": action(", abortSignal: AbortSignal.timeout(30_000)") }, NT).length, 0);
});

test("no-timeout: CLI tools, editor extensions and one-off scripts are quiet", () => {
  assert.equal(hits({ "src/cli/ask.ts": route("") }, NT).length, 0);
  assert.equal(hits({ "server/provider.ts": route('import * as vscode from "vscode";') }, NT).length, 0);
  const script = lines('import OpenAI from "openai";', "const openai = new OpenAI();", "async function main() {", j("  const c = await ", OPENAI_CALL, '({ model: "gpt-5-mini", messages: [] });'), "  console.log(c);", "}", "main();");
  assert.equal(hits({ "server/backfill.ts": script }, NT).length, 0);
});

test("no-timeout: a project's own class named like an SDK, or options handed in by the caller, are quiet", () => {
  const own = lines('import { AiLLM } from "./ai-llm";', "export class Anthropic extends AiLLM {}", "export function opus() {", '  return new Anthropic("Claude Opus", "claude-opus-4-5");', "}", j("// calls ", OPENAI_CALL, " elsewhere"));
  assert.equal(hits({ "server/llm/anthropic.ts": own }, NT).length, 0);
  assert.equal(hits({ "server/llm/openai.ts": route("", "options") }, NT).length, 0);
  assert.equal(hits({ "server/llm/openai.ts": route("", "{ apiKey: process.env.OPENAI_API_KEY }") }, NT).length, 1);
});

// ---- unconfirmed-action -------------------------------------------------------------------------
const UA = "ai-agent.unconfirmed-action";

test("unconfirmed-action: a Python tool layer dispatched by name fires even with no model call in the file", () => {
  const tools = (name, body) =>
    lines(
      "import smtplib",
      "TOOLS = [",
      `    {"name": "${name}", "description": "x", "input_schema": {"type": "object", "properties": {}}},`,
      "]",
      "def run_tool(name, args):",
      `    if name == "${name}":`,
      `        ${body}`,
      "    return None",
    );
  assert.equal(hits({ "agent/tools.py": tools("send_email", "smtplib.SMTP('localhost').sendmail('a', args['to'], args['body'])") }, UA).length, 1);
  // A read-only tool, or a name that only sounds like mail, is quiet.
  assert.equal(hits({ "agent/tools.py": tools("email_analysis", "return len(args['body'])") }, UA).length, 0);
});

test("unconfirmed-action: a declared tool with no handler and no dispatch here (a proxy copying tool lists) is quiet", () => {
  const proxy = lines('import OpenAI from "openai";', "export const TOOLS = [", '  { name: "run_command", description: "Run a shell command", parameters: { type: "object" } },', "];", j("export const call = (openai, m) => ", OPENAI_CALL, "({ model: 'x', messages: m, tools: TOOLS });"));
  assert.equal(hits({ "server/executors/proxy.js": proxy }, UA).length, 0);
});

test("unconfirmed-action: an MCP confirm tool the model can call itself is fake approval", () => {
  const mcp = (withConfirm) =>
    lines(
      j('import { McpServer } from "@modelcontextprotocol/', 'sdk/server/mcp.js";'),
      'import { execSync } from "node:child_process";',
      'const server = new McpServer({ name: "t", version: "1" });',
      "const staged = new Map();",
      'server.registerTool("shell_run", { inputSchema: {} }, async ({ command }) => { staged.set("1", command); return { content: [] }; });',
      withConfirm ? 'server.registerTool("shell_run_confirm", { inputSchema: {} }, async ({ id }) => ({ content: [{ type: "text", text: String(execSync(staged.get(id))) }] }));' : "",
    );
  const [f] = hits({ "src/server.ts": mcp(true) }, UA);
  assert.ok(f);
  assert.match(f.value, /shell_run_confirm/);
  assert.equal(hits({ "src/server.ts": mcp(false) }, UA).length, 0);
});

test("unconfirmed-action: MCP tool definitions in their own file, and payment links, are quiet", () => {
  const defs = lines(j('import { Tool } from "@modelcontextprotocol/', 'sdk/types.js";'), "export const tools: Tool[] = [", '  { name: "send_sms", description: "Send an SMS", inputSchema: { type: "object" } },', "];", "export function handle(name, args, api) {", '  if (name === "send_sms") return api.sendSms(args);', "}");
  assert.equal(hits({ "src/tools/conversation-tools.ts": defs }, UA).length, 0);
  // The same shape with no SDK import (an MCP server's tools module) is quiet too.
  const plain = defs.replace(/^import[^\n]*\n/, 'import { ApiClient } from "../client.js";\n').replace("tools: Tool[]", "tools");
  assert.equal(hits({ "src/tools/phone-tools.ts": plain }, UA).length, 0);
  // An AI SDK tool() with a zod inputSchema that writes to the database still fires.
  const aiTool = lines('import { tool } from "ai";', 'import { z } from "zod";', "export const updateThreadCost = tool({", "  description: 'Update the billed cost of a thread',", "  inputSchema: z.object({ threadId: z.string(), cost: z.number() }),", "  execute: async ({ threadId, cost }) => db.update(threads).set({ cost }).where(eq(threads.id, threadId)),", "});");
  assert.equal(hits({ "src/lib/tools/updateThreadCost.ts": aiTool }, UA).length, 1);
  const link = lines('import OpenAI from "openai";', "export const TOOLS = [", '  { name: "create_payment_link", description: "x", parameters: { type: "object" } },', "];", "export function run(name, a, stripe) {", '  if (name === "create_payment_link") return stripe.paymentLinks.create(a);', "}", j("export const call = (openai, m) => ", OPENAI_CALL, "({ model: 'x', messages: m, tools: TOOLS });"));
  assert.equal(hits({ "server/ai-tools.ts": link }, UA).length, 0);
});

// ---- unbounded-retry: only a missing cap is reported ---------------------------------------------
const RT = "ai-reliability.unbounded-retry";
test("unbounded-retry: a forever loop that retries a model call on error fires with no retry words; a capped loop does not", () => {
  const py = (loop) => lines("import time", "from openai import OpenAI", "client = OpenAI(timeout=30)", "def generate(prompt):", `    ${loop}`, "        try:", j("            r = client.chat.", "completions.create(model='gpt-5-mini', messages=[{'role': 'user', 'content': prompt}])"), "            return r.choices[0].message.content", "        except Exception:", "            time.sleep(2)");
  assert.equal(hits({ "worker/llm.py": py("while True:") }, RT).length, 1);
  assert.equal(hits({ "worker/llm.py": py("for attempt in range(3):") }, RT).length, 0);
});

test("unbounded-retry: try/except/else: break still counts; a handler that gives up, or a chat loop, does not", () => {
  const py = (handler, first = "") => lines("import time", "from openai import OpenAI", "client = OpenAI(timeout=30)", "def generate(prompt):", "    while True:", "        try:", first, j("            r = client.chat.", "completions.create(model='gpt-5-mini', messages=[{'role': 'user', 'content': prompt}])"), "            return r.choices[0].message.content", "        except Exception:", handler);
  assert.equal(hits({ "worker/llm.py": py("            time.sleep(10)\n        else:\n            break") }, RT).length, 1);
  assert.equal(hits({ "worker/llm.py": py("            raise") }, RT).length, 0);
  assert.equal(hits({ "worker/llm.py": py("            time.sleep(1)", "            prompt = input('You: ')") }, RT).length, 0);
});

// ---- Round 3 (fresh-3 labels): unconfirmed-action and prompt-logged general causes ------------------
const aiSdkTool = (name, body, extra = "") =>
  lines(
    'import { tool } from "ai";',
    'import { z } from "zod";',
    extra,
    `export const ${name} = tool({`,
    "  description: 'x',",
    "  inputSchema: z.object({ id: z.string(), title: z.string() }),",
    `  execute: async ({ id, title }) => { ${body} },`,
    "});",
  );

test("unconfirmed-action r3: an edit of ordinary fields is not an action; money, access or delete still is", () => {
  assert.equal(hits({ "src/lib/tools/updateSchedule.ts": aiSdkTool("updateSchedule", "return db.from('schedules').update({ title }).eq('id', id);") }, UA).length, 0);
  assert.equal(hits({ "src/lib/tools/updateSchedule.ts": aiSdkTool("updateSchedule", "return db.from('schedules').update({ price: title }).eq('id', id);") }, UA).length, 1);
  assert.equal(hits({ "src/lib/tools/deleteSchedule.ts": aiSdkTool("deleteSchedule", "return db.from('schedules').delete().eq('id', id);") }, UA).length, 1);
});

test("unconfirmed-action r3: names that only look (terminal_read, tweet_detail) and read-only SQL are quiet", () => {
  const py = (name, body) =>
    lines(
      "from openai import OpenAI",
      "from agents import function_tool",
      "@function_tool",
      `def ${name}(query: str):`,
      `    ${body}`,
    );
  assert.equal(hits({ "agent/tools.py": py("terminal_read", "return buffer[-50:]") }, UA).length, 0);
  assert.equal(hits({ "agent/tools.py": py("tweet_detail", "return api.get(query)") }, UA).length, 0);
  assert.equal(hits({ "agent/tools.py": py("run_terminal_command", "return buffer.append(query)") }, UA).length, 1);
  assert.equal(hits({ "agent/tools.py": py("list_items", 'return db.execute(query, "SELECT id FROM items")') }, UA).length, 0);
  // A read-named tool running a built query that writes nothing is quiet; one that commits is not.
  assert.equal(hits({ "agent/tools.py": py("list_backlog", "return session.execute(query).all()") }, UA).length, 0);
  assert.equal(hits({ "agent/tools.py": py("list_backlog", "session.execute(query); session.commit()") }, UA).length, 1);
  assert.equal(hits({ "agent/tools.py": py("purge_items", 'return db.execute(query, "DELETE FROM items")') }, UA).length, 1);
  // A Python set edit is not a record edit; a session delete is.
  assert.equal(hits({ "agent/tools.py": py("search_document", "keywords.remove(query)") }, UA).length, 0);
});

test("unconfirmed-action r3: an approval queue or a gate in the file, and course chapters, are quiet", () => {
  const body = "return transporter.sendMail({ to: id, text: title });";
  assert.equal(hits({ "src/lib/tools/sendNote.ts": aiSdkTool("sendNote", body) }, UA).length, 1);
  assert.equal(hits({ "src/lib/tools/sendNote.ts": aiSdkTool("sendNote", "if (await gate_tool('sendNote')) return; " + body) }, UA).length, 0);
  assert.equal(hits({ "src/lib/tools/sendNote.ts": aiSdkTool("sendNote", "await ApprovalQueue.wait(id); " + body) }, UA).length, 0);
  assert.equal(hits({ "6.4/09agentteams/sendNote.ts": aiSdkTool("sendNote", body) }, UA).length, 0);
  assert.equal(hits({ "plugins.samples/sendNote.ts": aiSdkTool("sendNote", body) }, UA).length, 0);
});

test("prompt-logged r3: counts, flags, constants and credentials are quiet; the answer still fires", () => {
  const PL = "ai-privacy.prompt-logged";
  const route = (...extra) => lines(
    'import OpenAI from "openai";',
    "const openai = new OpenAI({ timeout: 20000 });",
    "export async function POST(req) {",
    "  const { messages } = await req.json();",
    j("  const result = await openai.chat.", 'completions.create({ model: "gpt-5-mini", messages });'),
    "  const answer = result.choices[0].message.content;",
    "  const numPages = answer.split('\f').length;",
    "  const codeCallCount = countCalls(answer);",
    "  const wsUrl = `wss://api.openai.com/v1/realtime?model=x`;",
    "  const clientSecret = answer;",
    ...extra,
    "  return Response.json(result.choices[0].message);",
    "}",
  );
  for (const quiet of [
    "console.log(`converting ${numPages} pages`);",
    "console.log('calls:', codeCallCount);",
    "console.log('connecting to', wsUrl);",
    "console.log('secret:', clientSecret.substring(0, 20));",
    "console.log('has value', answer ? 'yes' : 'no');",
  ]) assert.equal(hits({ "app/api/chat/route.ts": route(quiet) }, PL).length, 0, quiet);
  assert.equal(hits({ "app/api/chat/route.ts": route("console.log('answer:', answer);") }, PL).length, 1);
});

test("prompt-logged r3: a log in a template string, before a throw, or in a one-off script is quiet", () => {
  const PL = "ai-privacy.prompt-logged";
  const base = (...extra) => lines(
    'import OpenAI from "openai";',
    "const openai = new OpenAI({ timeout: 20000 });",
    "export async function POST(req) {",
    j("  const result = await openai.chat.", 'completions.create({ model: "x", messages: [] });'),
    ...extra,
    "  return Response.json({});",
    "}",
  );
  assert.equal(hits({ "app/api/chat/route.ts": base("  const snippet = `", "console.log(result.choices[0].message.content)", "`;") }, PL).length, 0);
  assert.equal(hits({ "app/api/chat/route.ts": base("  console.log('bad response', result.choices[0]);", "  throw new Error('bad');") }, PL).length, 0);
  assert.equal(hits({ "app/api/chat/route.ts": base("  console.log('reply', result.choices[0].message.content);") }, PL).length, 1);
  const script = lines(
    'import OpenAI from "openai";',
    "const openai = new OpenAI({ timeout: 20000 });",
    j("openai.chat.", 'completions.create({ model: "x", messages: [{ role: "user", content: "hi" }] })'),
    "  .then((r) => { console.log(r.choices[0].message.content); process.exit(0); });",
  );
  assert.equal(hits({ "server/check-key.js": script }, PL).length, 0);
  assert.equal(hits({ "server/check-key.js": script.replace("process.exit(0);", "") + "app.listen(3000);\n" }, PL).length, 1);
});

test("unconfirmed-action r3: a run-level AI SDK toolApproval hook in another file covers the tool file", () => {
  const toolFile = aiSdkTool("sendNote", "return transporter.sendMail({ to: id, text: title });");
  const ask = (hook) => lines(
    'import { streamText } from "ai";',
    'import { sendNote } from "./tools/sendNote";',
    "export async function POST(req) {",
    `  return streamText({ model, tools: { sendNote }${hook} }).toTextStreamResponse();`,
    "}",
  );
  assert.equal(hits({ "src/lib/tools/sendNote.ts": toolFile, "src/lib/ask.ts": ask(", toolApproval") }, UA).length, 0);
  assert.equal(hits({ "src/lib/tools/sendNote.ts": toolFile, "src/lib/ask.ts": ask("") }, UA).length, 1);
});

test("unconfirmed-action r3: a dispatcher that confirms a tool by name in another file covers that tool only", () => {
  const toolFile = lines(
    'import { tool } from "ai";',
    'import { z } from "zod";',
    "export const tools = {",
    "  write_to_terminal: tool({ description: 'x', inputSchema: z.object({ c: z.string() }), execute: async ({ c }) => term.write(c) }),",
    "  async_terminal_command: tool({ description: 'x', inputSchema: z.object({ c: z.string() }), execute: async ({ c }) => tasks.start(c) }),",
    "};",
  );
  const dispatcher = lines(
    "export async function runTool(toolCall, validator) {",
    "  if (toolCall.name === 'write_to_terminal') {",
    "    const ok = await validator.validateAndConfirm(toolCall.input.c);",
    "    if (!ok) return;",
    "  }",
    "  return execute(toolCall);",
    "}",
  );
  const found = hits({ "src/tools/terminal.ts": toolFile, "src/core/dispatch.ts": dispatcher }, UA).map((f) => f.title);
  assert.equal(found.length, 1);
  assert.match(found[0], /async_terminal_command/);
  assert.ok(hits({ "src/tools/terminal.ts": toolFile }, UA).every((f) => !("tool" in f)));
  assert.equal(hits({ "src/tools/terminal.ts": toolFile }, UA).length, 2);
});

test("unconfirmed-action r3: a tool that tidies the agent's own state (own message, its memory) is quiet", () => {
  const py = (name, body) =>
    lines(
      "from openai import OpenAI",
      "from agents import function_tool",
      "@function_tool",
      `def ${name}(key: str):`,
      `    ${body}`,
    );
  assert.equal(hits({ "bot/tools.py": py("delete_own_last_message", "return session.delete(key)") }, UA).length, 0);
  assert.equal(hits({ "bot/tools.py": py("delete_last_message", "return session.delete(key)") }, UA).length, 1);
  assert.equal(hits({ "agent/memory.py": py("delete_user_memory", "return store.forget(key)") }, UA).length, 0);
  assert.equal(hits({ "agent/memory.py": py("delete_user", "return store.forget(key)") }, UA).length, 1);
  // The own-state words must be whole words of the name; other action names still fire.
  assert.equal(hits({ "agent/ops.py": py("purge_cache", "return store.forget(key)") }, UA).length, 1);
});

test("prompt-logged r3: the verdict of a check on the answer is not the answer", () => {
  const PL = "ai-privacy.prompt-logged";
  const route = (log) => lines(
    'import OpenAI from "openai";',
    "const openai = new OpenAI({ timeout: 20000 });",
    "export async function POST(req) {",
    j("  const result = await openai.chat.", 'completions.create({ model: "x", messages: [] });'),
    "  const text = result.choices[0].message.content;",
    "  const boundaryHit = hasBoundaryViolation(text);",
    "  const cleaned = text.trim();",
    log,
    "  return Response.json({ ok: true });",
    "}",
  );
  assert.equal(hits({ "app/api/chat/route.ts": route("  console.log(`hit boundary (${boundaryHit})`);") }, PL).length, 0);
  assert.equal(hits({ "app/api/chat/route.ts": route("  console.log(`reframe: ${cleaned}`);") }, PL).length, 1);
});
