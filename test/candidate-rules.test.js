// Candidate rules (coverage wave 1). Every "should flag" fixture has a "should not flag" twin, so a rule
// cannot pass by flagging everything. Code under test is assembled at runtime, and these rules are off
// unless a scan asks for them, so Caelo scanning its own repository still finds nothing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";
import { CANDIDATE_RULES, DOWNGRADED_RULES, candidateSelection } from "../lib/candidate-rules.js";

process.env.GIT_CEILING_DIRECTORIES = tmpdir();
delete process.env.CAELO_CANDIDATE_RULES;

const made = [];
function fixture(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "candidate-"));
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
const scan = (files, candidates = true) => scanDir(fixture(files), { candidates });
const hits = (files, id) => scan(files).findings.filter((f) => f.ruleId === id);
const ENV = j("process", ".env.");
const OPENAI_CALL = j("openai.chat.", "completions.create");
const ANTHROPIC_CALL = j("anthropic.", "messages.create");
const LONG = "You are the support assistant for Acme. Answer only questions about orders, shipping and returns. ".repeat(4);

// ---- switch ----------------------------------------------------------------------------------------
const chatXss = lines(
  "'use client';",
  'import { useChat } from "ai/react";',
  "export default function Chat() {",
  "  const { messages } = useChat();",
  "  return <div>{messages.map((m) => <div key={m.id} dangerouslySetInnerHTML={{ __html: m.content }} />)}</div>;",
  "}",
);

test("candidate rules are off by default and in the default report", () => {
  const r = scanDir(fixture({ "app/chat.tsx": chatXss }));
  assert.equal(r.findings.filter((f) => f.candidate || CANDIDATE_RULES.includes(f.ruleId)).length, 0);
});

test("CAELO_CANDIDATE_RULES=1 turns them on; a comma list picks rules or families", () => {
  process.env.CAELO_CANDIDATE_RULES = "1";
  try {
    const r = scanDir(fixture({ "app/chat.tsx": chatXss }));
    assert.equal(r.findings.filter((f) => f.ruleId === "ai-output.html").length, 1);
  } finally {
    delete process.env.CAELO_CANDIDATE_RULES;
  }
  assert.equal(candidateSelection(undefined, undefined), null);
  assert.equal(candidateSelection(undefined, "0"), null);
  assert.equal(candidateSelection(undefined, "1").size, CANDIDATE_RULES.length);
  assert.deepEqual([...candidateSelection("ai-output,ai-rag.no-tenant-filter")].sort(), ["ai-output.code-eval", "ai-output.html", "ai-output.shell", "ai-output.sql", "ai-rag.no-tenant-filter"]);
  assert.equal(candidateSelection(["no-such-rule"]), null);
  const only = scanDir(fixture({ "app/chat.tsx": chatXss }), { candidates: ["ai-output.sql"] });
  assert.equal(only.findings.filter((f) => f.ruleId === "ai-output.html").length, 0);
});

// ---- item 2: model output to HTML, SQL, eval, shell ------------------------------------------------
test("ai-output.html: flags assistant messages rendered with dangerouslySetInnerHTML", () => {
  const [f, ...rest] = hits({ "app/chat.tsx": chatXss }, "ai-output.html");
  assert.equal(rest.length, 0);
  assert.equal(f.line, 5);
  assert.equal(f.severity, "high");
});

test("ai-output.html: does NOT flag the same render through DOMPurify, or static HTML", () => {
  assert.equal(hits({ "app/chat.tsx": chatXss.replace("__html: m.content", "__html: DOMPurify.sanitize(m.content)") }, "ai-output.html").length, 0);
  const icon = lines('import OpenAI from "openai";', 'const icon = "<svg></svg>";', "export const Logo = () => <span dangerouslySetInnerHTML={{ __html: icon }} />;");
  assert.equal(hits({ "components/logo.tsx": icon }, "ai-output.html").length, 0);
});

test("ai-output.html: flags completion text set as innerHTML, and react-markdown with rehype-raw", () => {
  const vanilla = lines(
    'import OpenAI from "openai";',
    "const openai = new OpenAI();",
    "async function ask(q) {",
    j("  const completion = await ", OPENAI_CALL, '({ model: "gpt-5-mini", messages: [{ role: "user", content: q }] });'),
    '  document.getElementById("out").innerHTML = completion.choices[0].message.content;',
    "}",
  );
  assert.equal(hits({ "src/ask.js": vanilla }, "ai-output.html").length, 1);
  assert.equal(hits({ "src/ask.js": vanilla.replace(".innerHTML", ".textContent") }, "ai-output.html").length, 0);
  const md = lines('import ReactMarkdown from "react-markdown";', 'import rehypeRaw from "rehype-raw";', "export const Msg = ({ m }) => m.role === 'assistant' ? <ReactMarkdown rehypePlugins={[rehypeRaw]}>{m.content}</ReactMarkdown> : null;");
  assert.equal(hits({ "components/msg.tsx": md }, "ai-output.html").length, 1);
  assert.equal(hits({ "components/msg.tsx": md.replace("[rehypeRaw]", "[rehypeRaw, rehypeSanitize]") }, "ai-output.html").length, 0);
});

test("ai-output.html: Streamlit markdown with unsafe_allow_html on model text, and not without it", () => {
  const st = lines("import streamlit as st", "from openai import OpenAI", "client = OpenAI()", j("resp = client.chat.", "completions.create(model='gpt-5-mini', messages=[])"), "answer = resp.choices[0].message.content", "st.markdown(answer, unsafe_allow_html=True)");
  assert.equal(hits({ "app.py": st }, "ai-output.html").length, 1);
  assert.equal(hits({ "app.py": st.replace(", unsafe_allow_html=True", "") }, "ai-output.html").length, 0);
});

const textToSql = (run) =>
  lines(
    'import OpenAI from "openai";',
    'import { pool } from "../db";',
    "const openai = new OpenAI();",
    "export async function POST(req) {",
    "  const { question } = await req.json();",
    j("  const completion = await ", OPENAI_CALL, '({ model: "gpt-5-mini", messages: [{ role: "user", content: question }] });'),
    "  const sql = completion.choices[0].message.content;",
    run,
    "  return Response.json(rows);",
    "}",
  );

test("ai-output.sql: flags SQL written by the model and run as is", () => {
  const [f] = hits({ "app/api/ask/route.ts": textToSql("  const { rows } = await pool.query(sql);") }, "ai-output.sql");
  assert.equal(f.line, 8);
  assert.match(f.title, /written by the model/);
});

test("ai-output.sql: flags model text pasted into SQL (JS template, Python f-string), not parameters", () => {
  assert.equal(hits({ "app/api/ask/route.ts": textToSql("  const { rows } = await pool.query(`SELECT * FROM items WHERE name = '${sql}'`);") }, "ai-output.sql").length, 1);
  assert.equal(hits({ "app/api/ask/route.ts": textToSql('  const { rows } = await pool.query("SELECT * FROM items WHERE name = $1", [sql]);') }, "ai-output.sql").length, 0);
  const py = (call) => lines("from openai import OpenAI", "import sqlite3", "client = OpenAI()", "cur = sqlite3.connect('a.db').cursor()", j("resp = client.chat.", "completions.create(model='gpt-5-mini', messages=[])"), "name = resp.choices[0].message.content", call);
  assert.equal(hits({ "app.py": py("cur.execute(f\"SELECT * FROM items WHERE name = '{name}'\")") }, "ai-output.sql").length, 1);
  assert.equal(hits({ "app.py": py('cur.execute("SELECT * FROM items WHERE name = ?", (name,))') }, "ai-output.sql").length, 0);
});

test("ai-output.code-eval: flags eval of generated text, not JSON.parse", () => {
  const src = (sink) => lines('import { generateText } from "ai";', 'import { openai } from "@ai-sdk/openai";', "export async function run(goal) {", '  const result = await generateText({ model: openai("gpt-5-mini"), prompt: goal });', sink, "}");
  const [f] = hits({ "lib/run.ts": src("  return eval(result.text);") }, "ai-output.code-eval");
  assert.equal(f.severity, "critical");
  assert.equal(hits({ "lib/run.ts": src("  return JSON.parse(result.text);") }, "ai-output.code-eval").length, 0);
});

test("ai-output.shell: flags a model-chosen command run in a shell, not execFile with fixed args", () => {
  const tool = (body) =>
    lines(
      'import { tool } from "ai";',
      'import { z } from "zod";',
      'import { exec, execFile } from "node:child_process";',
      "export const tools = {",
      "  runCommand: tool({",
      '    description: "Run a shell command",',
      "    parameters: z.object({ command: z.string() }),",
      "    execute: async ({ command }) => {",
      body,
      "    },",
      "  }),",
      "};",
    );
  assert.equal(hits({ "lib/tools.ts": tool("      return exec(command);") }, "ai-output.shell").length, 1);
  assert.equal(hits({ "lib/tools.ts": tool('      return execFile("git", ["status"]);') }, "ai-output.shell").length, 0);
  const py = (call) => lines("import subprocess", "from openai import OpenAI", "client = OpenAI()", j("r = client.chat.", "completions.create(model='gpt-5-mini', messages=[])"), "cmd = r.choices[0].message.content", call);
  assert.equal(hits({ "agent.py": py("subprocess.run(cmd, shell=True)") }, "ai-output.shell").length, 1);
  assert.equal(hits({ "agent.py": py('subprocess.run(["git", "status"])') }, "ai-output.shell").length, 0);
});

// ---- item 3: secrets in prompts, system prompt in the browser ---------------------------------------
test("ai-prompt.secret-in-prompt: flags a secret env var or key variable in the prompt", () => {
  const src = (interp) => lines('import OpenAI from "openai";', `const systemPrompt = \`You are the billing agent. Call the API with key \${${interp}} when asked.\`;`);
  const [f] = hits({ "lib/agent.ts": src(j(ENV, "STRIPE_SECRET_KEY")) }, "ai-prompt.secret-in-prompt");
  assert.match(f.value, /STRIPE_SECRET_KEY/);
  assert.equal(hits({ "lib/agent.ts": src("apiKey") }, "ai-prompt.secret-in-prompt").length, 1);
  assert.equal(hits({ "lib/agent.ts": src(j(ENV, "MAX_TOKENS")) }, "ai-prompt.secret-in-prompt").length, 0);
  assert.equal(hits({ "lib/agent.ts": src("userName") }, "ai-prompt.secret-in-prompt").length, 0);
  assert.equal(hits({ "lib/agent.ts": src("secretWord") }, "ai-prompt.secret-in-prompt").length, 0);
  const py = lines("import os", "import anthropic", "system_prompt = f\"Use token {os.environ['GITHUB_TOKEN']} for the repo.\"");
  assert.equal(hits({ "agent.py": py }, "ai-prompt.secret-in-prompt").length, 1);
});

test("ai-prompt.client-system-prompt: flags a long system prompt in a browser file, not on the server", () => {
  const client = lines("'use client';", `const SYSTEM_PROMPT = \`${LONG}\`;`, "export function send(text) {", '  return fetch("/api/chat", { method: "POST", body: JSON.stringify({ system: SYSTEM_PROMPT, text }) });', "}");
  const [f] = hits({ "app/chat/page.tsx": client }, "ai-prompt.client-system-prompt");
  assert.equal(f.line, 2);
  const server = client.replace("'use client';", 'import OpenAI from "openai";');
  assert.equal(hits({ "app/api/chat/route.ts": server }, "ai-prompt.client-system-prompt").length, 0);
  assert.equal(hits({ "app/chat/page.tsx": client.replace(LONG, "Be brief.") }, "ai-prompt.client-system-prompt").length, 0);
});

// ---- item 4: logs and PII --------------------------------------------------------------------------
const route = (extra) =>
  lines(
    'import OpenAI from "openai";',
    "const openai = new OpenAI();",
    "export async function POST(req) {",
    "  const { prompt } = await req.json();",
    j("  const completion = await ", OPENAI_CALL, '({ model: "gpt-5-mini", messages: [{ role: "user", content: prompt }] });'),
    extra,
    "  return Response.json(completion.choices[0].message);",
    "}",
  );

test("ai-privacy.prompt-logged: flags logging the prompt or the answer on the server", () => {
  const [f] = hits({ "app/api/chat/route.ts": route('  console.log("prompt:", prompt);') }, "ai-privacy.prompt-logged");
  assert.equal(f.line, 6);
  assert.equal(hits({ "app/api/chat/route.ts": route("  logger.info(completion.choices[0].message.content);") }, "ai-privacy.prompt-logged").length, 1);
});

test("ai-privacy.prompt-logged: does NOT flag logging counts, the word prompt, or a browser console", () => {
  assert.equal(hits({ "app/api/chat/route.ts": route('  console.log("tokens", completion.usage.total_tokens, prompt.length);') }, "ai-privacy.prompt-logged").length, 0);
  assert.equal(hits({ "app/api/chat/route.ts": route('  console.log("prompt received");') }, "ai-privacy.prompt-logged").length, 0);
  const client = lines("'use client';", 'import { useChat } from "ai/react";', "export function C({ prompt }) { console.log(prompt); return null; }");
  assert.equal(hits({ "app/c.tsx": client }, "ai-privacy.prompt-logged").length, 0);
});

test("ai-privacy.pii-to-provider: flags customer email and phone in the prompt, not when redacted", () => {
  const src = (extra = "") => lines('import Anthropic from "@anthropic-ai/sdk";', extra, "export const prompt = (customer) => ({ role: 'user', content: `Write a renewal note for ${customer.name} (${customer.email}, ${customer.phone}).` });");
  const [f] = hits({ "lib/prompt.ts": src() }, "ai-privacy.pii-to-provider");
  assert.match(f.value, /customer\.email/);
  assert.equal(hits({ "lib/prompt.ts": src('import { redactPii } from "./redact";') }, "ai-privacy.pii-to-provider").length, 0);
  const bare = lines('import Anthropic from "@anthropic-ai/sdk";', "export const prompt = (email) => ({ role: 'user', content: `Rewrite this email politely: ${email}` });");
  assert.equal(hits({ "lib/prompt.ts": bare }, "ai-privacy.pii-to-provider").length, 0);
});

// ---- item 5: agent loops ---------------------------------------------------------------------------
const agentLoop = (head, extra = "") =>
  lines(
    'import Anthropic from "@anthropic-ai/sdk";',
    "const anthropic = new Anthropic();",
    "export async function run(messages, tools) {",
    "  let steps = 0;",
    `  ${head} {`,
    extra,
    j("    const r = await ", ANTHROPIC_CALL, '({ model: "claude-sonnet-4-5", max_tokens: 1024, messages, tools });'),
    '    if (r.stop_reason !== "tool_use") return r;',
    '    messages.push({ role: "assistant", content: r.content }, { role: "user", content: await runTools(r.content) });',
    "  }",
    "}",
  );

test("ai-agent.unbounded-loop: flags while (true) around a model call that feeds tool results back", () => {
  const [f] = hits({ "lib/agent.ts": agentLoop("while (true)") }, "ai-agent.unbounded-loop");
  assert.equal(f.line, 5);
  const py = lines("import anthropic", "client = anthropic.Anthropic()", "def run(messages):", "    while True:", j("        r = client.", "messages.create(model='claude-sonnet-4-5', max_tokens=1024, messages=messages)"), "        if r.stop_reason != 'tool_use':", "            return r", "        messages.append({'role': 'user', 'content': tool_result(r)})");
  assert.equal(hits({ "agent.py": py }, "ai-agent.unbounded-loop").length, 1);
});

test("ai-agent.unbounded-loop: does NOT flag a loop with a step cap, or an SDK default", () => {
  assert.equal(hits({ "lib/agent.ts": agentLoop("while (steps < MAX_STEPS)") }, "ai-agent.unbounded-loop").length, 0);
  assert.equal(hits({ "lib/agent.ts": agentLoop("while (true)", "    if (++steps > 10) throw new Error('step limit');") }, "ai-agent.unbounded-loop").length, 0);
  const sdk = lines('import { generateText } from "ai";', "export const run = (model, tools, prompt) => generateText({ model, tools, prompt, maxSteps: 10 });");
  assert.equal(hits({ "lib/agent.ts": sdk }, "ai-agent.unbounded-loop").length, 0);
  assert.equal(hits({ "lib/agent.ts": sdk.replace("maxSteps: 10", "maxSteps: Infinity") }, "ai-agent.unbounded-loop").length, 1);
});

// ---- item 6: acting tools --------------------------------------------------------------------------
const tools = (extraTool = "", approval = "") =>
  lines(
    'import { tool } from "ai";',
    'import { z } from "zod";',
    'import { db } from "./db";',
    "export const tools = {",
    "  deleteProject: tool({",
    '    description: "Delete a project",',
    "    parameters: z.object({ id: z.string() }),",
    approval,
    "    execute: async ({ id }) => db.project.delete({ where: { id } }),",
    "  }),",
    "  getWeather: tool({",
    '    description: "Weather for a city",',
    "    parameters: z.object({ city: z.string() }),",
    "    execute: async ({ city }) => (await fetch(`https://wttr.in/${city}?format=j1`)).json(),",
    "  }),",
    extraTool,
    "};",
  );

test("ai-agent.unconfirmed-action: flags a delete tool with no approval; high when untrusted text is read too", () => {
  const found = hits({ "lib/tools.ts": tools() }, "ai-agent.unconfirmed-action");
  assert.deepEqual(found.map((f) => f.title), ['The model can run "deleteProject" with no human confirmation']);
  assert.equal(found[0].severity, "medium");
  const web = '  readPage: tool({ description: "Read a web page", parameters: z.object({ url: z.string() }), execute: async ({ url }) => (await fetch(url)).text() }),';
  assert.equal(hits({ "lib/tools.ts": tools(web) }, "ai-agent.unconfirmed-action")[0].severity, "high");
});

test("ai-agent.unconfirmed-action: does NOT flag the same tool with needsApproval, or read-only tools", () => {
  assert.equal(hits({ "lib/tools.ts": tools("", "    needsApproval: true,") }, "ai-agent.unconfirmed-action").length, 0);
  const readOnly = tools().replace(/deleteProject[\s\S]*?\}\),\n/, "");
  assert.equal(hits({ "lib/tools.ts": readOnly }, "ai-agent.unconfirmed-action").length, 0);
  const py = (deco) => lines("from langchain_core.tools import tool", "import smtplib", deco, "def send_email(to: str, body: str) -> str:", "    smtplib.SMTP('localhost').sendmail('me@example.com', to, body)", "    return 'sent'");
  assert.equal(hits({ "agent.py": py("@tool") }, "ai-agent.unconfirmed-action").length, 1);
  assert.equal(hits({ "agent.py": py("@tool") + "def confirm_action(x):\n    return input('Approve? ') == 'y'\n" }, "ai-agent.unconfirmed-action").length, 0);
});

// ---- item 8: vector search -------------------------------------------------------------------------
const pinecone = (query) =>
  lines(
    'import { Pinecone } from "@pinecone-database/pinecone";',
    "const index = new Pinecone().index('docs');",
    "export async function save(userId, id, values, text) {",
    "  await index.upsert([{ id, values, metadata: { userId, text } }]);",
    "}",
    "export async function search(vector) {",
    query,
    "}",
  );

test("ai-rag.no-tenant-filter: flags a Pinecone query with no filter when rows are stored per user", () => {
  const [f] = hits({ "lib/rag.ts": pinecone("  return index.query({ vector, topK: 5, includeMetadata: true });") }, "ai-rag.no-tenant-filter");
  assert.equal(f.line, 7);
  assert.equal(hits({ "lib/rag.ts": pinecone("  return index.query({ vector, topK: 5, filter: { userId: { $eq: userId } } });") }, "ai-rag.no-tenant-filter").length, 0);
  // A shared knowledge base (no owner on the rows) is not a leak.
  const shared = pinecone("  return index.query({ vector, topK: 5 });").replace("metadata: { userId, text }", "metadata: { text }");
  assert.equal(hits({ "lib/rag.ts": shared }, "ai-rag.no-tenant-filter").length, 0);
});

test("ai-rag.no-tenant-filter: flags a security definer match function on a per-user table, not one filtered by auth.uid()", () => {
  const sql = (where) =>
    lines(
      "create extension if not exists vector;",
      "create table documents (id bigserial primary key, user_id uuid references auth.users, content text, embedding vector(1536));",
      "create or replace function match_documents(query_embedding vector(1536), match_count int)",
      "returns table (id bigint, content text) language plpgsql security definer as $$",
      "begin",
      `  return query select d.id, d.content from documents d ${where} order by d.embedding <=> query_embedding limit match_count;`,
      "end; $$;",
    );
  const [f] = hits({ "supabase/migrations/001_docs.sql": sql("") }, "ai-rag.no-tenant-filter");
  assert.equal(f.line, 3);
  assert.match(f.value, /security definer/);
  assert.equal(hits({ "supabase/migrations/001_docs.sql": sql("where d.user_id = auth.uid()") }, "ai-rag.no-tenant-filter").length, 0);
});

// ---- outcome format --------------------------------------------------------------------------------
test("every candidate finding states the risk, the fix and the proof, with no dashes", () => {
  const r = scanDir(
    fixture({
      "app/chat.tsx": chatXss,
      "app/api/ask/route.ts": textToSql("  const { rows } = await pool.query(sql);"),
      "app/api/chat/route.ts": route('  console.log("prompt:", prompt);'),
      "lib/agent.ts": agentLoop("while (true)"),
      "lib/tools.ts": tools(),
      "lib/rag.ts": pinecone("  return index.query({ vector, topK: 5 });"),
      "lib/prompt.ts": lines('import Anthropic from "@anthropic-ai/sdk";', "export const p = (u) => `Note for ${u.email}`;", `const systemPrompt = \`Key \${${j(ENV, "API_SECRET")}}\`;`),
      "app/page.tsx": lines("'use client';", `export const SYSTEM_PROMPT = \`${LONG}\`;`),
    }),
    { candidates: true },
  );
  // Shipped rules downgraded by the precision gate are selected by `candidates: true` too; they keep
  // their original wording and are tested in test/roast.test.js and test/ai-spend.test.js.
  const cand = r.findings.filter((f) => f.candidate && !DOWNGRADED_RULES.includes(f.ruleId));
  const ids = new Set(cand.map((f) => f.ruleId));
  for (const id of ["ai-output.html", "ai-output.sql", "ai-privacy.prompt-logged", "ai-agent.unbounded-loop", "ai-agent.unconfirmed-action", "ai-rag.no-tenant-filter", "ai-prompt.secret-in-prompt", "ai-prompt.client-system-prompt"]) assert.ok(ids.has(id), `${id} fired`);
  for (const f of cand) {
    assert.ok(CANDIDATE_RULES.includes(f.ruleId));
    assert.equal(f.confidence, "needs_review");
    assert.match(f.why, /^Risk: /, `${f.ruleId} why names the risk`);
    assert.match(f.fix, /^Fix: /, `${f.ruleId} fix starts with the fix`);
    assert.match(f.fix, /Prove it: /, `${f.ruleId} says how to prove it`);
    assert.doesNotMatch(`${f.title} ${f.value} ${f.why} ${f.fix}`, /[–—]/, "no en or em dashes");
  }
});

// ---- exclusions learned on the tuning corpus ---------------------------------------------------------
test("does NOT flag sinks quoted as data, helpers that sanitize, or logs of a provider error body", () => {
  const ruleData = lines('import OpenAI from "openai";', "export const EXAMPLES = {", '  unsafe: "exec(completion.choices[0].message.content)",', "};");
  assert.equal(hits({ "src/rules/examples.py": ruleData }, "ai-output.code-eval").length, 0);
  const helper = (body) => lines('import { marked } from "marked";', "import DOMPurify from 'dompurify';", `function renderMarkdown(c) { ${body} }`, "export const Msg = ({ message }) => message.role === 'assistant' ? <div dangerouslySetInnerHTML={{ __html: renderMarkdown(message.content) }} /> : null;");
  assert.equal(hits({ "components/msg.tsx": helper("return DOMPurify.sanitize(marked.parse(c));") }, "ai-output.html").length, 0);
  assert.equal(hits({ "components/msg.tsx": helper("return marked.parse(c);") }, "ai-output.html").length, 1);
  const errLog = route("  if (!completion.ok) { const errText = await completion.text(); console.error('OpenAI error', errText); }");
  assert.equal(hits({ "app/api/chat/route.ts": errLog }, "ai-privacy.prompt-logged").length, 0);
});
