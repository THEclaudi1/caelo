// Candidate rules, coverage wave 2: reliability, CORS, MCP servers and privacy. As in wave 1, every
// "should flag" fixture has a "should not flag" twin, and code under test is assembled at runtime.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";
import { CANDIDATE_RULES, DEFAULT_RULES } from "../lib/candidate-rules.js";

process.env.GIT_CEILING_DIRECTORIES = tmpdir();
delete process.env.CAELO_CANDIDATE_RULES;

const made = [];
function fixture(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "candidate2-"));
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
const ACAO = j("Access-Control-", "Allow-Origin");
const ACAC = j("Access-Control-", "Allow-Credentials");
const MCP_IMPORT = j('import { McpServer } from "@modelcontextprotocol/', 'sdk/server/mcp.js";');

const WAVE2 = [
  "ai-reliability.no-timeout",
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
];

test("wave 2 rules are registered as candidates and stay off by default, unless they passed the gate", () => {
  // ai-reliability.no-timeout failed the fresh-3 gate of 9 Dec 2026, was fixed, and passed on fresh-4 and fresh-5.
  assert.deepEqual(WAVE2.filter((id) => DEFAULT_RULES.includes(id)), ["ai-reliability.no-timeout"]);
  for (const id of WAVE2) assert.ok(CANDIDATE_RULES.includes(id) !== DEFAULT_RULES.includes(id), id);
  const r = scanDir(fixture({ "server.js": lines('import cors from "cors";', "app.use(cors({ origin: true, credentials: true }));") }));
  assert.equal(r.findings.filter((f) => WAVE2.includes(f.ruleId)).length, 0);
});

// ---- reliability -----------------------------------------------------------------------------------
const route = (ctor, extra = "") =>
  lines(
    'import OpenAI from "openai";',
    `const openai = new OpenAI(${ctor});`,
    "export async function POST(req) {",
    "  const { prompt } = await req.json();",
    j("  const completion = await ", OPENAI_CALL, '({ model: "gpt-5-mini", messages: [{ role: "user", content: prompt }] });'),
    extra,
    "  return Response.json({ text: completion.choices[0].message.content });",
    "}",
  );

test("ai-reliability.no-timeout: flags a server OpenAI client with the SDK default timeout", () => {
  const [f, ...rest] = hits({ "app/api/chat/route.ts": route("") }, "ai-reliability.no-timeout");
  assert.equal(rest.length, 0);
  assert.equal(f.line, 2);
  assert.match(f.why, /10 minutes/);
});

test("ai-reliability.no-timeout: does NOT flag a client with a timeout, or a browser file", () => {
  assert.equal(hits({ "app/api/chat/route.ts": route("{ timeout: 30_000 }") }, "ai-reliability.no-timeout").length, 0);
  const browser = lines("'use client';", 'import OpenAI from "openai";', "const openai = new OpenAI({ dangerouslyAllowBrowser: true });", "export const C = () => null;");
  assert.equal(hits({ "app/c.tsx": browser }, "ai-reliability.no-timeout").length, 0);
});

test("ai-reliability.no-timeout: flags Python requests.post to a provider without timeout=, not with it", () => {
  const py = (t) => lines("from fastapi import FastAPI", "import requests, os", "app = FastAPI()", "@app.post('/ask')", "def ask(q: str):", `    r = requests.post('https://api.openai.com/v1/chat/completions', json={'messages': [q]}${t})`, "    return r.json()");
  assert.equal(hits({ "main.py": py("") }, "ai-reliability.no-timeout").length, 1);
  assert.equal(hits({ "main.py": py(", timeout=30") }, "ai-reliability.no-timeout").length, 0);
});

const retryLoop = (body) =>
  lines(
    'import OpenAI from "openai";',
    "const openai = new OpenAI({ timeout: 30000 });",
    "export async function ask(prompt) {",
    "  let attempt = 0;",
    "  while (true) {",
    "    try {",
    j("      const r = await ", OPENAI_CALL, '({ model: "gpt-5-mini", messages: [{ role: "user", content: prompt }] });'),
    "      return r.choices[0].message.content;",
    "    } catch (err) {",
    body,
    "    }",
    "  }",
    "}",
  );

test("ai-reliability.unbounded-retry: flags a while (true) retry with no cap", () => {
  const [f] = hits({ "lib/ask.ts": retryLoop("      attempt++;\n      await new Promise((r) => setTimeout(r, 1000 * 2 ** attempt));") }, "ai-reliability.unbounded-retry");
  assert.equal(f.line, 5);
  assert.equal(f.severity, "high");
});

test("ai-reliability.unbounded-retry: a capped retry is fine, with or without backoff (9 Dec 2026 bar: only a missing cap counts)", () => {
  const capped = "      attempt++;\n      if (attempt >= 3) throw err;\n      await new Promise((r) => setTimeout(r, 1000 * 2 ** attempt));";
  assert.equal(hits({ "lib/ask.ts": retryLoop(capped) }, "ai-reliability.unbounded-retry").length, 0);
  assert.equal(hits({ "lib/ask.ts": retryLoop("      attempt++;\n      if (attempt >= 3) throw err;") }, "ai-reliability.unbounded-retry").length, 0);
});

test("ai-reliability.unbounded-retry: tenacity @retry with no stop= on a model call, and maxRetries: 50", () => {
  const py = (deco) => lines("from openai import OpenAI", "from tenacity import retry, stop_after_attempt, wait_random_exponential", "client = OpenAI(timeout=30)", deco, "def ask(q):", j("    return client.chat.", "completions.create(model='gpt-5-mini', messages=[{'role': 'user', 'content': q}])"));
  assert.equal(hits({ "ask.py": py("@retry") }, "ai-reliability.unbounded-retry").length, 1);
  assert.equal(hits({ "ask.py": py("@retry(stop=stop_after_attempt(3), wait=wait_random_exponential(max=20))") }, "ai-reliability.unbounded-retry").length, 0);
  assert.equal(hits({ "lib/ai.ts": route("{ timeout: 30000, maxRetries: 50 }") }, "ai-reliability.unbounded-retry").length, 1);
  assert.equal(hits({ "lib/ai.ts": route("{ timeout: 30000, maxRetries: 3 }") }, "ai-reliability.unbounded-retry").length, 0);
});

test("ai-reliability.unbounded-retry: a loop over items with try/catch is not a retry", () => {
  const batch = lines(
    'import OpenAI from "openai";',
    "const openai = new OpenAI({ timeout: 30000 });",
    "export async function tagAll(items) {",
    "  for (let i = 0; i < items.length; i++) {",
    j("    try { items[i].tag = (await ", OPENAI_CALL, '({ model: "m", messages: [] })).choices[0].message.content; } catch (e) { items[i].tag = null; }'),
    "  }",
    "}",
  );
  assert.equal(hits({ "lib/tag.ts": batch }, "ai-reliability.unbounded-retry").length, 0);
});

// An OpenAI stream throws on a provider error; the AI SDK's textStream ends quietly with partial text.
const streamRoute = (loop, sdk = true) =>
  lines(
    sdk ? 'import { streamText } from "ai";' : 'import OpenAI from "openai";',
    'import { db } from "@/db";',
    sdk ? 'import { openai } from "@ai-sdk/openai";' : "const openai = new OpenAI({ timeout: 60000 });",
    "export async function POST(req) {",
    "  const { prompt } = await req.json();",
    sdk
      ? '  const stream = streamText({ model: openai("gpt-5-mini"), prompt, abortSignal: AbortSignal.timeout(60000) }).textStream;'
      : j("  const stream = await ", OPENAI_CALL, '({ model: "gpt-5-mini", stream: true, messages: [{ role: "user", content: prompt }] });'),
    '  let full = "";',
    loop,
    "  await db.insert(messages).values({ role: 'assistant', content: full });",
    "  return Response.json({ ok: true });",
    "}",
  );

test("ai-reliability.stream-unhandled: flags a stream loop with no try/catch whose text is saved", () => {
  const [f] = hits({ "app/api/chat/route.ts": streamRoute("  for await (const chunk of stream) { full += chunk; }") }, "ai-reliability.stream-unhandled");
  assert.equal(f.line, 8);
  assert.equal(f.severity, "medium");
  assert.match(f.value, /full is saved/);
});

test("ai-reliability.stream-unhandled: does NOT flag the loop inside try/catch, or a loop over a plain array", () => {
  assert.equal(hits({ "app/api/chat/route.ts": streamRoute("  try {\n    for await (const chunk of stream) { full += chunk; }\n  } catch (e) { full += ' [interrupted]'; }") }, "ai-reliability.stream-unhandled").length, 0);
  // An OpenAI stream loop whose text is saved after it: flagged in a route, quiet when every caller catches.
  const openaiLoop = "  for await (const chunk of stream) { full += chunk.choices[0]?.delta?.content || ''; }";
  assert.equal(hits({ "app/api/chat/route.ts": streamRoute(openaiLoop, false) }, "ai-reliability.stream-unhandled").length, 1);
  const helper = streamRoute(openaiLoop, false).replace("export async function POST(req) {", "export async function answerAndSave(req) {");
  const caller = lines('import { answerAndSave } from "@/lib/answer";', "export async function POST(req) {", "  try { return await answerAndSave(req); } catch { return new Response('failed', { status: 502 }); }", "}");
  assert.equal(hits({ "lib/answer.ts": helper, "app/api/chat/route.ts": caller }, "ai-reliability.stream-unhandled").length, 0);
  assert.equal(hits({ "lib/answer.ts": helper, "app/api/chat/route.ts": caller.replace("try { return await answerAndSave(req); } catch { return new Response('failed', { status: 502 }); }", "return answerAndSave(req);") }, "ai-reliability.stream-unhandled").length, 1);
  // The same loop started with no await or catch: the error reaches nothing.
  const detached = streamRoute("  (async () => {\n" + openaiLoop + "\n  })();", false);
  assert.equal(hits({ "app/api/chat/route.ts": detached }, "ai-reliability.stream-unhandled").length, 1);
  // Awaiting the result after the loop rethrows the stream error.
  assert.equal(hits({ "app/api/chat/route.ts": streamRoute("  for await (const chunk of stream) { full += chunk; }").replace("  await db.insert", "  await result.usage;\n  await db.insert") }, "ai-reliability.stream-unhandled").length, 0);
  const plain = lines('import OpenAI from "openai";', "export async function f(rows) {", "  const items = await rows;", "  for await (const r of items) { console.log(r.id); }", "}");
  assert.equal(hits({ "lib/f.ts": plain }, "ai-reliability.stream-unhandled").length, 0);
});

const jsonRoute = (parse) =>
  lines(
    'import OpenAI from "openai";',
    "const openai = new OpenAI({ timeout: 30000 });",
    "export async function POST(req) {",
    j("  const completion = await ", OPENAI_CALL, '({ model: "gpt-5-mini", messages: [] });'),
    "  const raw = completion.choices[0].message.content;",
    parse,
    "  return Response.json(data);",
    "}",
  );

test("ai-reliability.unvalidated-json: flags JSON.parse of model text outside try/catch", () => {
  const [f] = hits({ "app/api/x/route.ts": jsonRoute("  const data = JSON.parse(raw);") }, "ai-reliability.unvalidated-json");
  assert.equal(f.line, 6);
});

test("ai-reliability.unvalidated-json: does NOT flag a parse in try/catch, a schema-checked parse, or parsing a request body", () => {
  assert.equal(hits({ "app/api/x/route.ts": jsonRoute("  let data; try { data = JSON.parse(raw); } catch { data = null; }") }, "ai-reliability.unvalidated-json").length, 0);
  assert.equal(hits({ "app/api/x/route.ts": jsonRoute("  const data = Schema.safeParse(JSON.parse(raw));") }, "ai-reliability.unvalidated-json").length, 0);
  assert.equal(hits({ "app/api/x/route.ts": jsonRoute("  const body = JSON.parse(await req.text()); const data = body;") }, "ai-reliability.unvalidated-json").length, 0);
});

test("ai-reliability.unvalidated-json: Python json.loads of model text, and not inside try:", () => {
  const py = (body) => lines("from openai import OpenAI", "import json", "client = OpenAI(timeout=30)", "def plan(q):", j("    r = client.chat.", "completions.create(model='gpt-5-mini', messages=[])"), "    text = r.choices[0].message.content", body);
  assert.equal(hits({ "plan.py": py("    return json.loads(text)") }, "ai-reliability.unvalidated-json").length, 1);
  assert.equal(hits({ "plan.py": py("    try:\n        return json.loads(text)\n    except json.JSONDecodeError:\n        return None") }, "ai-reliability.unvalidated-json").length, 0);
});

// ---- CORS --------------------------------------------------------------------------------------------
test("cors.reflected-origin: flags Express cors({ origin: true, credentials: true }), not a fixed list", () => {
  const app = (opts) => lines('import express from "express";', 'import cors from "cors";', "const app = express();", `app.use(cors(${opts}));`, "app.get('/me', (req, res) => res.json(req.session.user));");
  const [f] = hits({ "server/index.js": app("{ origin: true, credentials: true }") }, "cors.reflected-origin");
  assert.equal(f.line, 4);
  assert.equal(hits({ "server/index.js": app("{ origin: ['https://app.example.com'], credentials: true }") }, "cors.reflected-origin").length, 0);
  assert.equal(hits({ "server/index.js": app("{ origin: true }") }, "cors.reflected-origin").length, 0);
});

test("cors.reflected-origin: flags a Next.js route that echoes the Origin header with credentials", () => {
  const next = (check) =>
    lines(
      'import { NextResponse } from "next/server";',
      "export async function GET(req) {",
      "  const origin = req.headers.get('origin');",
      check,
      "  const res = NextResponse.json({ user: await getUser(req.cookies) });",
      `  res.headers.set('${ACAO}', origin);`,
      `  res.headers.set('${ACAC}', 'true');`,
      "  return res;",
      "}",
    );
  const [f] = hits({ "app/api/me/route.ts": next("") }, "cors.reflected-origin");
  assert.equal(f.line, 6);
  assert.match(f.value, /cookies/);
  assert.equal(hits({ "app/api/me/route.ts": next("  if (!ALLOWED_ORIGINS.includes(origin)) return new Response(null, { status: 403 });") }, "cors.reflected-origin").length, 0);
});

test("cors.reflected-origin: Supabase Edge Function echoing the origin with credentials, and flask-cors, on cookie auth", () => {
  const edge = (auth) => lines(
    "Deno.serve(async (req) => {",
    auth,
    "  const headers = {",
    `    '${ACAO}': req.headers.get('origin') ?? '*',`,
    `    '${ACAC}': 'true',`,
    "  };",
    "  return new Response('ok', { headers });",
    "});",
  );
  const cookie = "  const sid = getCookie(req, 'sid');";
  assert.equal(hits({ "supabase/functions/me/index.ts": edge(cookie) }, "cors.reflected-origin").length, 1);
  assert.equal(hits({ "supabase/functions/me/index.ts": edge(cookie).replace(`    '${ACAC}': 'true',\n`, "") }, "cors.reflected-origin").length, 0);
  // Bearer token auth: the browser never attaches it by itself, so another site gains nothing.
  assert.equal(hits({ "supabase/functions/me/index.ts": edge("  const jwt = req.headers.get('authorization');") }, "cors.reflected-origin").length, 0);
  const flask = (args, auth = "session['user']") => lines("from flask import Flask, session", "from flask_cors import CORS", "app = Flask(__name__)", `CORS(app${args})`, "@app.get('/me')", `def me(): return ${auth}`);
  assert.equal(hits({ "app.py": flask(", supports_credentials=True") }, "cors.reflected-origin").length, 1);
  assert.equal(hits({ "app.py": flask(", supports_credentials=True, origins=['https://app.example.com']") }, "cors.reflected-origin").length, 0);
  assert.equal(hits({ "app.py": flask(", supports_credentials=True", "request.headers.get('Authorization')  # cookies are not used") }, "cors.reflected-origin").length, 0, "a comment that mentions cookies is not cookie auth");
});

test("cors.credentialed-wildcard: flags FastAPI allow_origins=['*'] with credentials on a cookie API, not a pinned origin or a Bearer API", () => {
  const fast = (origins, auth = "def me(request: Request): return request.cookies.get('sid')") => lines("from fastapi import FastAPI, Request", "from fastapi.middleware.cors import CORSMiddleware", "app = FastAPI()", `app.add_middleware(CORSMiddleware, allow_origins=${origins}, allow_credentials=True, allow_methods=['*'])`, auth);
  const [f] = hits({ "main.py": fast("['*']") }, "cors.credentialed-wildcard");
  assert.equal(f.severity, "high");
  assert.match(f.why, /Starlette/);
  assert.equal(hits({ "main.py": fast("['https://app.example.com']") }, "cors.credentialed-wildcard").length, 0);
  assert.equal(hits({ "main.py": fast("['*']", "security = HTTPBearer()") }, "cors.credentialed-wildcard").length, 0, "Bearer auth carries no ambient credential");
  assert.equal(hits({ "main.py": fast("['*']", "") }, "cors.credentialed-wildcard").length, 0, "no auth at all");
});

test("cors: a literal * with credentials is not a finding, because browsers refuse it", () => {
  const edge = lines("export const corsHeaders = {", `  '${ACAO}': '*',`, `  '${ACAC}': 'true',`, "};", "Deno.serve((req) => new Response(req.headers.get('cookie') ?? '', { headers: corsHeaders }));");
  assert.equal(hits({ "supabase/functions/_shared/cors.ts": edge }, "cors.credentialed-wildcard").length, 0);
  const nextConfig = lines("module.exports = { async headers() { return [{ source: '/api/:path*', headers: [", `  { key: '${ACAO}', value: '*' },`, `  { key: '${ACAC}', value: 'true' },`, "] }]; } };");
  assert.equal(hits({ "next.config.js": nextConfig }, "cors.credentialed-wildcard").length, 0);
  const express = lines('import cors from "cors";', "app.use(cors({ credentials: true }));", "app.use(session({ secret: s }));", "app.get('/me', (req, res) => res.json(req.session.user));");
  assert.equal(hits({ "server/index.js": express }, "cors.credentialed-wildcard").length, 0);
  // The branch that sends * only when there is no Origin is not reported; the echo branch is.
  const branch = lines("export function handler(req, res) {", "  const origin = req.headers.origin;", "  const sid = req.cookies.sid;", `  if (origin) { res.setHeader('${ACAO}', origin); res.setHeader('${ACAC}', 'true'); }`, `  else res.setHeader('${ACAO}', '*');`, "}");
  assert.deepEqual(hits({ "server/cors.js": branch }, "cors.credentialed-wildcard").length, 0);
  assert.equal(hits({ "server/cors.js": branch }, "cors.reflected-origin").length, 1);
});

// ---- MCP servers -------------------------------------------------------------------------------------
const mcpTool = (body, extra = "") =>
  lines(
    MCP_IMPORT,
    'import { z } from "zod";',
    'import { exec } from "node:child_process";',
    'import { readFile } from "node:fs/promises";',
    extra,
    'const server = new McpServer({ name: "files", version: "1.0.0" });',
    'server.tool("run", "Run it", { command: z.string(), file: z.string() }, async ({ command, file }) => {',
    body,
    "});",
  );

test("mcp.unrestricted-fs-shell: flags a tool that passes its argument to exec(), not a fixed command", () => {
  const [f] = hits({ "src/index.ts": mcpTool("  exec(command);\n  return { content: [] };") }, "mcp.unrestricted-fs-shell");
  assert.equal(f.line, 7);
  assert.match(f.fix, /modelcontextprotocol\.io\/docs\/2026-07-28\/tutorials\/security\/security_best_practices/);
  assert.equal(hits({ "src/index.ts": mcpTool("  exec('git status');\n  return { content: [] };") }, "mcp.unrestricted-fs-shell").length, 0);
});

test("mcp.unrestricted-fs-shell: flags readFile of a client path with no allowlist, not one checked against a root", () => {
  const read = "  const full = path.join(process.cwd(), file);\n  return { content: [{ type: 'text', text: await readFile(full, 'utf8') }] };";
  assert.equal(hits({ "src/index.ts": mcpTool(read) }, "mcp.unrestricted-fs-shell").length, 1);
  const guarded = "  const full = path.resolve(ROOT, file);\n  if (!full.startsWith(ROOT + path.sep)) throw new Error('outside');\n  return { content: [{ type: 'text', text: await readFile(full, 'utf8') }] };";
  assert.equal(hits({ "src/index.ts": mcpTool(guarded) }, "mcp.unrestricted-fs-shell").length, 0);
});

test("mcp.unrestricted-fs-shell: Python FastMCP tool with subprocess shell=True, and with an argument list", () => {
  const py = (call) => lines("from mcp.server.fastmcp import FastMCP", "import subprocess", "mcp = FastMCP('ops')", "@mcp.tool()", "def run(cmd: str) -> str:", `    return ${call}`);
  assert.equal(hits({ "server.py": py("subprocess.run(cmd, shell=True, capture_output=True).stdout") }, "mcp.unrestricted-fs-shell").length, 1);
  assert.equal(hits({ "server.py": py("subprocess.run(['git', 'log', '-n', '5'], capture_output=True).stdout") }, "mcp.unrestricted-fs-shell").length, 0);
});

test("mcp.http-no-auth: flags a Streamable HTTP server with no auth, not one using requireBearerAuth", () => {
  const http = (auth) =>
    lines(
      MCP_IMPORT,
      j('import { StreamableHTTPServerTransport } from "@modelcontextprotocol/', 'sdk/server/streamableHttp.js";'),
      'import express from "express";',
      "const app = express();",
      auth,
      "app.post('/mcp', async (req, res) => {",
      "  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });",
      "  await server.connect(transport);",
      "  await transport.handleRequest(req, res, req.body);",
      "});",
      "app.listen(3000);",
    );
  const [f] = hits({ "src/http.ts": http("") }, "mcp.http-no-auth");
  assert.equal(f.severity, "high");
  assert.match(f.fix, /security_best_practices#local-mcp-server-compromise/);
  assert.equal(hits({ "src/http.ts": http("app.use('/mcp', requireBearerAuth({ verifier }));") }, "mcp.http-no-auth").length, 0);
});

test("mcp.http-no-auth: a stdio server is not flagged", () => {
  const stdio = lines(MCP_IMPORT, j('import { StdioServerTransport } from "@modelcontextprotocol/', 'sdk/server/stdio.js";'), "await server.connect(new StdioServerTransport());");
  assert.equal(hits({ "src/index.ts": stdio }, "mcp.http-no-auth").length, 0);
});

test("mcp.token-passthrough: flags forwarding the incoming Authorization header downstream, not an exchanged token", () => {
  const proxy = (tok) =>
    lines(
      MCP_IMPORT,
      "app.post('/mcp', async (req, res) => {",
      "  const auth = req.headers.authorization;",
      tok,
      "  const r = await fetch('https://api.github.com/user/repos', { headers: { Authorization: token } });",
      "  res.json(await r.json());",
      "});",
    );
  const [f] = hits({ "src/proxy.ts": proxy("  const token = auth;") }, "mcp.token-passthrough");
  assert.equal(f.line, 5);
  assert.match(f.fix, /#token-passthrough/);
  assert.equal(hits({ "src/proxy.ts": proxy("  const token = await exchangeToken(auth, 'https://api.github.com');") }, "mcp.token-passthrough").length, 0);
  // The same code outside an MCP server is not this rule's business.
  assert.equal(hits({ "src/proxy.ts": proxy("  const token = auth;").replace(MCP_IMPORT, "") }, "mcp.token-passthrough").length, 0);
});

// ---- privacy -------------------------------------------------------------------------------------------
const chatUi = (call) =>
  lines(
    "'use client';",
    'import { useChat } from "ai/react";',
    'import posthog from "posthog-js";',
    "export default function Chat() {",
    "  const { input, handleSubmit } = useChat();",
    `  const send = (e) => { ${call}; handleSubmit(e); };`,
    "  return <form onSubmit={send} />;",
    "}",
  );

test("ai-privacy.prompt-to-analytics: flags posthog.capture with the chat input, not with its length", () => {
  const [f] = hits({ "app/chat.tsx": chatUi("posthog.capture('message_sent', { text: input })") }, "ai-privacy.prompt-to-analytics");
  assert.equal(f.line, 6);
  assert.equal(hits({ "app/chat.tsx": chatUi("posthog.capture('message_sent', { length: input.length })") }, "ai-privacy.prompt-to-analytics").length, 0);
  assert.equal(hits({ "app/chat.tsx": chatUi("posthog.capture('message_sent', { input_chars: 1 })") }, "ai-privacy.prompt-to-analytics").length, 0);
});

test("ai-privacy.prompt-to-analytics: flags the model's answer sent to Mixpanel on the server", () => {
  const server = (props) =>
    lines(
      'import OpenAI from "openai";',
      'import Mixpanel from "mixpanel";',
      "const mixpanel = Mixpanel.init(process.env.MIXPANEL_TOKEN);",
      "export async function POST(req) {",
      j("  const r = await new OpenAI().chat.", "completions.create({ model: 'm', messages: [] });"),
      "  const answer = r.choices[0].message.content;",
      `  mixpanel.track('answered', ${props});`,
      "  return Response.json({ answer });",
      "}",
    );
  assert.equal(hits({ "app/api/chat/route.ts": server("{ answer }") }, "ai-privacy.prompt-to-analytics").length, 1);
  assert.equal(hits({ "app/api/chat/route.ts": server("{ tokens: r.usage.total_tokens }") }, "ai-privacy.prompt-to-analytics").length, 0);
});

const store = lines(
  'import OpenAI from "openai";',
  'import { createClient } from "@supabase/supabase-js";',
  "const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);",
  "export async function POST(req) {",
  "  const { prompt, userId } = await req.json();",
  j("  const r = await new OpenAI({ timeout: 30000 }).chat.", "completions.create({ model: 'm', messages: [{ role: 'user', content: prompt }] });"),
  "  const answer = r.choices[0].message.content;",
  "  await supabase.from('chat_messages').insert([{ user_id: userId, role: 'user', content: prompt }, { user_id: userId, role: 'assistant', content: answer }]);",
  "  return Response.json({ answer });",
  "}",
);

test("ai-privacy.unbounded-retention: flags chat messages stored with no delete, cascade or retention anywhere", () => {
  const [f] = hits({ "app/api/chat/route.ts": store }, "ai-privacy.unbounded-retention");
  assert.equal(f.file, "app/api/chat/route.ts");
  assert.equal(f.line, 8);
  assert.match(f.value, /chat_messages/);
});

test("ai-privacy.unbounded-retention: does NOT flag when another file deletes the rows, a cascade or a retention job exists", () => {
  const del = lines("export async function deleteChat(supabase, id) {", "  await supabase.from('chat_messages').delete().eq('id', id);", "}");
  assert.equal(hits({ "app/api/chat/route.ts": store, "lib/chats.ts": del }, "ai-privacy.unbounded-retention").length, 0);
  const sql = "create table chat_messages (id bigserial primary key, user_id uuid references auth.users on delete cascade, role text, content text);\n";
  assert.equal(hits({ "app/api/chat/route.ts": store, "supabase/migrations/001.sql": sql }, "ai-privacy.unbounded-retention").length, 0);
  const prisma = "model ChatMessage {\n  id Int @id\n  user User @relation(fields: [userId], references: [id], onDelete: Cascade)\n  userId Int\n  @@map(\"chat_messages\")\n}\n";
  assert.equal(hits({ "app/api/chat/route.ts": store, "prisma/schema.prisma": prisma }, "ai-privacy.unbounded-retention").length, 0);
  const job = lines("export async function GET() {", "  await purgeOldMessages(30);", "}");
  assert.equal(hits({ "app/api/chat/route.ts": store, "app/api/cron/route.ts": job.replace("purgeOldMessages", "purge_old_messages") }, "ai-privacy.unbounded-retention").length, 0);
  // A test that deletes rows is not a deletion path for users.
  assert.equal(hits({ "app/api/chat/route.ts": store, "tests/chat.test.ts": del }, "ai-privacy.unbounded-retention").length, 1);
});

test("ai-privacy.unbounded-retention: a table that is not chat history is not flagged", () => {
  assert.equal(hits({ "app/api/chat/route.ts": store.replace("'chat_messages'", "'orders'") }, "ai-privacy.unbounded-retention").length, 0);
});

// ---- exclusions learned on the tuning corpus ---------------------------------------------------------
test("tuning exclusions: origin method with an allowlist, audio streams, chat transports, model list fetches", () => {
  const shorthand = lines('import cors from "cors";', "app.use(cors({", "  credentials: true,", "  origin(origin, callback) { callback(null, !origin || allowedOrigins.has(origin)); },", "}));");
  assert.equal(hits({ "server/app.ts": shorthand }, "cors.credentialed-wildcard").length, 0);
  assert.equal(hits({ "server/app.ts": shorthand }, "cors.reflected-origin").length, 0);
  const tts = lines("from openai import OpenAI", "import edge_tts", "async def speak(text):", "    comm = edge_tts.Communicate(text, voice='en-US')", "    async for chunk in comm.stream():", "        buf.write(chunk['data'])");
  assert.equal(hits({ "bot.py": tts }, "ai-reliability.stream-unhandled").length, 0);
  const transport = lines("'use client';", 'import { useChat } from "@ai-sdk/react";', 'import { DefaultChatTransport } from "ai";', "export function Chat() {", "  const chat = useChat({ transport: new DefaultChatTransport({ api: '/api/chat', body: { prompt: 'x' } }) });", "  return null;", "}");
  assert.equal(hits({ "app/chat.tsx": transport }, "ai-privacy.unbounded-retention").length, 0);
  const models = lines("Deno.serve(async () => {", "  const r = await fetch(`https://api.openai.com/v1/models/gpt-5`, { headers: { Authorization: `Bearer ${Deno.env.get('OPENAI_API_KEY')}` } });", "  return new Response(String(r.ok));", "});");
  assert.equal(hits({ "functions/settings/index.ts": models }, "ai-reliability.no-timeout").length, 0);
  assert.equal(hits({ "functions/settings/index.ts": models.replace("/v1/models/gpt-5", "/v1/chat/completions") }, "ai-reliability.no-timeout").length, 1);
});

// ---- outcome format --------------------------------------------------------------------------------
test("every wave 2 finding states the risk, the fix and the proof, with no dashes", () => {
  const r = scanDir(
    fixture({
      "app/api/chat/route.ts": store.replace("new OpenAI({ timeout: 30000 })", "openai"),
      "lib/ai.ts": route("{ maxRetries: 50 }"),
      "app/api/stream/route.ts": streamRoute("  for await (const chunk of stream) { full += chunk; }"),
      "app/api/x/route.ts": jsonRoute("  const data = JSON.parse(raw);"),
      "server/index.js": lines('import cors from "cors";', "app.use(cors({ origin: true, credentials: true }));", "app.get('/me', (req, res) => res.json(req.session.user));"),
      "main.py": lines("from fastapi.middleware.cors import CORSMiddleware", "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)", "def me(request): return request.cookies.get('sid')"),
      "src/index.ts": mcpTool("  exec(command);"),
      "src/http.ts": lines(MCP_IMPORT, j('import { StreamableHTTPServerTransport } from "@modelcontextprotocol/', 'sdk/server/streamableHttp.js";'), "const t = new StreamableHTTPServerTransport({});"),
      "src/proxy.ts": lines(MCP_IMPORT, "const r = await fetch(u, { headers: { Authorization: req.headers.authorization } });"),
      "app/chat.tsx": chatUi("posthog.capture('sent', { text: input })"),
    }),
    { candidates: true },
  );
  const cand = r.findings.filter((f) => WAVE2.includes(f.ruleId));
  const ids = new Set(cand.map((f) => f.ruleId));
  for (const id of WAVE2) assert.ok(ids.has(id), `${id} fired`);
  for (const f of cand) {
    assert.equal(f.confidence, "needs_review");
    // A rule that passed the gate reports as an ordinary finding; the rest stay marked candidate.
    assert.equal(f.candidate, DEFAULT_RULES.includes(f.ruleId) ? undefined : true, f.ruleId);
    assert.match(f.why, /^Risk: /, `${f.ruleId} why names the risk`);
    assert.match(f.fix, /^Fix: /, `${f.ruleId} fix starts with the fix`);
    assert.match(f.fix, /Prove it: /, `${f.ruleId} says how to prove it`);
    assert.doesNotMatch(`${f.title} ${f.value} ${f.why} ${f.fix}`, /[\u2013\u2014]/, "no en or em dashes");
  }
});
