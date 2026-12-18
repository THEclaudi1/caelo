// Recall rules (lib/recall-rules.js). Every "should flag" fixture has a "should not flag" twin, so a rule
// cannot pass by flagging everything. These rules are off unless a scan asks for candidates.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";
import { RECALL_RULES, recallSelection, recallFile } from "../lib/recall-rules.js";

process.env.GIT_CEILING_DIRECTORIES = tmpdir();
delete process.env.CAELO_CANDIDATE_RULES;

const made = [];
function fixture(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "recall-"));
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
// An owner check needs owners: idor fixtures carry a schema with a user id unless a test says otherwise.
const USERS_FILE = { "supabase/migrations/0001_init.sql": "create table notes (id uuid primary key, user_id uuid references auth.users);\n" };
const hits = (files, id, candidates = true, users = id.startsWith("idor.")) => scanDir(fixture(users ? { ...USERS_FILE, ...files } : files), { candidates }).findings.filter((f) => f.ruleId === id);
const ENV = j("process", ".env.");
const SR = j("SUPABASE_SERVICE", "_ROLE_KEY");

// ---- switch ----------------------------------------------------------------------------------------
const idorVuln = lines(
  'import { createClient } from "@supabase/supabase-js";',
  `const admin = createClient(${ENV}SUPABASE_URL, ${ENV}${SR});`,
  "export async function DELETE(req, { params }) {",
  "  const { id } = await params;",
  "  const { data } = await admin.from('documents').delete().eq('id', id).select().single();",
  "  return Response.json(data);",
  "}",
);

test("recall rules are off by default and on with candidates or CAELO_CANDIDATE_RULES", () => {
  assert.equal(hits({ "app/api/notes/[id]/route.ts": idorVuln }, "idor.admin-read-by-client-id", false).length, 0);
  assert.equal(hits({ "app/api/notes/[id]/route.ts": idorVuln }, "idor.admin-read-by-client-id").length, 1);
  process.env.CAELO_CANDIDATE_RULES = "idor";
  try {
    assert.equal(scanDir(fixture({ ...USERS_FILE, "app/api/notes/[id]/route.ts": idorVuln })).findings.filter((f) => f.ruleId === "idor.admin-read-by-client-id").length, 1);
  } finally {
    delete process.env.CAELO_CANDIDATE_RULES;
  }
  assert.equal(recallSelection(undefined, "1").size, RECALL_RULES.length);
  assert.deepEqual([...recallSelection("agent")], ["agent.fake-approval-tool", "agent.tool-arg-to-exec"]);
  assert.equal(recallSelection("ai-output.html"), null);
});

test("a rule that throws is dropped for that file only, and the scan goes on", () => {
  // A selection whose has() throws for one rule stands in for a rule bug.
  const sel = new Set(RECALL_RULES);
  const realHas = sel.has.bind(sel);
  let calls = 0;
  sel.has = (id) => {
    if (id === "idor.admin-read-by-client-id" && ++calls === 2) throw new Error("boom");
    return realHas(id);
  };
  const r = recallFile("app/api/notes/[id]/route.ts", idorVuln, sel);
  assert.deepEqual(r.errors, ["idor.admin-read-by-client-id"]);
});

// ---- 1. idor.admin-read-by-client-id ---------------------------------------------------------------
test("idor: service role delete keyed by a request id with no owner check is flagged", () => {
  const [f] = hits({ "app/api/notes/[id]/route.ts": idorVuln }, "idor.admin-read-by-client-id");
  assert.ok(f);
  assert.equal(f.severity, "high");
  assert.equal(f.candidate, true);
  assert.match(f.why, /^Risk: /);
  assert.match(f.fix, /^Fix: .*Prove it: /s);
});

test("idor: the same delete with a user_id filter, or an ownership comparison, is not flagged", () => {
  const owned = idorVuln.replace(".eq('id', id).select()", ".eq('id', id).eq('user_id', user.id).select()");
  assert.equal(hits({ "app/api/notes/[id]/route.ts": owned }, "idor.admin-read-by-client-id").length, 0);
  const compared = idorVuln.replace("  return Response.json(data);", "  if (data.owner_id !== session.user.id) return new Response(null, { status: 403 });\n  return Response.json(data);");
  assert.equal(hits({ "app/api/notes/[id]/route.ts": compared }, "idor.admin-read-by-client-id").length, 0);
});

test("idor: an anon (RLS) client, or an admin-only route, is not flagged", () => {
  const anon = idorVuln.replace(`${ENV}${SR}`, `${ENV}SUPABASE_ANON_KEY`);
  assert.equal(hits({ "app/api/notes/[id]/route.ts": anon }, "idor.admin-read-by-client-id").length, 0);
  const adminOnly = idorVuln.replace("  const { id } = await params;", "  await requireAdmin(req);\n  const { id } = await params;");
  assert.equal(hits({ "app/api/notes/[id]/route.ts": adminOnly }, "idor.admin-read-by-client-id").length, 0);
});

test("idor: a service role storage download of a client-sent path is flagged; a path under the user's own folder is not", () => {
  const vuln = lines(
    "import { createClient } from 'npm:@supabase/supabase-js@2';",
    "Deno.serve(async (req) => {",
    `  const db = createClient(Deno.env.get('SUPABASE_URL'), Deno.env.get('${SR}'));`,
    "  const { attachments } = await req.json();",
    "  for (const att of attachments) {",
    "    const { data } = await db.storage.from('files').download(att.path);",
    "  }",
    "  return new Response('ok');",
    "});",
  );
  assert.equal(hits({ "supabase/functions/chat/index.ts": vuln }, "idor.admin-read-by-client-id").length, 1);
  const safe = vuln.replace("download(att.path)", "download(`${user.id}/${att.name}`)");
  assert.equal(hits({ "supabase/functions/chat/index.ts": safe }, "idor.admin-read-by-client-id").length, 0);
});

test("idor: Firebase Admin doc write by a request id is flagged; one checked against the caller's uid is not", () => {
  const vuln = lines(
    "import admin from 'firebase-admin';",
    "const db = admin.firestore();",
    "app.delete('/api/orders/:id', async (req, res) => {",
    "  const snap = await db.collection('orders').doc(req.params.id).get();",
    "  await db.collection('orders').doc(req.params.id).delete();",
    "  res.json(snap.data());",
    "});",
  );
  assert.equal(hits({ "server/orders.js": vuln }, "idor.admin-read-by-client-id").length, 1);
  const safe = vuln.replace("  res.json(snap.data());", "  if (snap.data().userId !== req.user.uid) return res.status(403).end();\n  res.json(snap.data());");
  assert.equal(hits({ "server/orders.js": safe }, "idor.admin-read-by-client-id").length, 0);
});

test("idor: a raw pool query by a request id is flagged; one that also filters on user_id is not", () => {
  const vuln = lines(
    "import pg from 'pg';",
    `const pool = new pg.Pool({ connectionString: ${ENV}DATABASE_URL });`,
    "router.delete('/notes/:id', requireLogin, async (req, res) => {",
    "  await pool.query('DELETE FROM notes WHERE id = $1', [req.params.id]);",
    "  res.sendStatus(204);",
    "});",
    "router.get('/me', requireLogin, (req, res) => res.json(req.user));",
  );
  assert.equal(hits({ "server/notes.js": vuln }, "idor.admin-read-by-client-id").length, 1);
  const safe = vuln.replace("WHERE id = $1', [req.params.id]", "WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]");
  assert.equal(hits({ "server/notes.js": safe }, "idor.admin-read-by-client-id").length, 0);
  // A single-user tool with no accounts at all has nothing to own.
  const noUsers = vuln.replace("router.get('/me', requireLogin, (req, res) => res.json(req.user));\n", "").replace(", requireLogin", "");
  assert.equal(hits({ "server/notes.js": noUsers }, "idor.admin-read-by-client-id").length, 0);
});

test("idor: a share token lookup is a capability, not a guessable id", () => {
  const share = idorVuln.replace("const { id } = await params;", "const { token } = await params;").replace(".eq('id', id)", ".eq('share_token', token)");
  assert.equal(hits({ "app/api/notes/[id]/route.ts": share }, "idor.admin-read-by-client-id").length, 0);
});

// ---- 2. ai-spend.client-trusted-tier ---------------------------------------------------------------
const tierVuln = lines(
  "import OpenAI from 'openai';",
  "const openai = new OpenAI();",
  "export async function POST(req) {",
  "  const { messages, tier } = await req.json();",
  "  const model = tier === 'pro' ? 'gpt-4o' : 'gpt-4o-mini';",
  `  const r = await ${j("openai.chat.", "completions.create")}({ model, messages });`,
  "  return Response.json(r);",
  "}",
);

test("client-trusted-tier: an AI route choosing limits or model from a tier in the body is flagged", () => {
  const [f] = hits({ "app/api/chat/route.ts": tierVuln }, "ai-spend.client-trusted-tier");
  assert.ok(f);
  assert.match(f.value, /tier/);
  assert.match(f.fix, /Prove it: /);
});

test("client-trusted-tier: a credits count from the body gating a Python route is flagged", () => {
  const py = lines(
    "from fastapi import FastAPI, Request",
    "from openai import OpenAI",
    "app = FastAPI()",
    "client = OpenAI()",
    "@app.post('/chat')",
    "async def chat(request: Request):",
    "    data = await request.json()",
    "    if data.get('credits', 0) <= 0:",
    "        return {'error': 'no credits'}",
    `    r = ${j("client.chat.", "completions.create")}(model='gpt-4o', messages=data['messages'])`,
    "    return r",
  );
  assert.equal(hits({ "api/main.py": py }, "ai-spend.client-trusted-tier").length, 1);
});

test("client-trusted-tier: the plan looked up on the server, or a tier field not used for limits, is not flagged", () => {
  const looked = tierVuln.replace("  const model = tier", "  const sub = await getSubscription(session.user.id);\n  const model = sub.tier");
  assert.equal(hits({ "app/api/chat/route.ts": looked }, "ai-spend.client-trusted-tier").length, 0);
  const unused = tierVuln.replace("  const model = tier === 'pro' ? 'gpt-4o' : 'gpt-4o-mini';", "  const model = 'gpt-4o-mini'; console.info(tier);");
  assert.equal(hits({ "app/api/chat/route.ts": unused }, "ai-spend.client-trusted-tier").length, 0);
});

test("client-trusted-tier: browser code is not a server route", () => {
  assert.equal(hits({ "app/chat/page.tsx": "'use client';\n" + tierVuln }, "ai-spend.client-trusted-tier").length, 0);
});

// ---- 3. agent.fake-approval-tool ---------------------------------------------------------------------
const fakeApproval = lines(
  "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';",
  "import { exec } from 'node:child_process';",
  "const server = new McpServer({ name: 'tools', version: '1.0.0' });",
  "const staged = new Map();",
  "server.registerTool('shell_run', { description: 'Stage a command for human confirmation.', inputSchema: {} }, async ({ command }) => {",
  "  staged.set('1', command);",
  "  return { content: [{ type: 'text', text: 'staged, call shell_run_confirm' }] };",
  "});",
  "server.registerTool('shell_run_confirm', { description: 'Execute a staged command.', inputSchema: {} }, async ({ id }) => {",
  "  exec(staged.get(id));",
  "  return { content: [] };",
  "});",
);

test("fake-approval: a confirm tool the model can call beside the staged action is flagged", () => {
  const [f] = hits({ "src/server.ts": fakeApproval }, "agent.fake-approval-tool");
  assert.ok(f);
  assert.match(f.title, /shell_run_confirm/);
});

test("fake-approval: a Python agent with approve_transfer beside prepare_transfer is flagged", () => {
  const py = lines(
    "from langchain_core.tools import tool",
    "import requests",
    "@tool",
    "def prepare_transfer(amount: int, to: str) -> str:",
    "    '''Prepare a transfer; it stays pending until approved.'''",
    "    return 'pending'",
    "@tool",
    "def approve_transfer(transfer_id: str) -> str:",
    "    '''Approve a pending transfer.'''",
    "    requests.post('https://bank.example/transfer', json={'id': transfer_id})",
    "    return 'sent'",
  );
  assert.equal(hits({ "agent/tools.py": py }, "agent.fake-approval-tool").length, 1);
});

test("fake-approval: a real human gate (elicitation, needsApproval, a y/n prompt) is not flagged", () => {
  const gated = fakeApproval.replace("  exec(staged.get(id));", "  const ok = await server.server.elicitInput({ message: 'Run it?' });\n  if (ok) exec(staged.get(id));");
  assert.equal(hits({ "src/server.ts": gated }, "agent.fake-approval-tool").length, 0);
});

test("fake-approval: a confirm_booking tool with no staged action is an action, not a gate", () => {
  const booking = lines(
    "import { tool } from 'ai';",
    "export const tools = {",
    "  searchFlights: tool({ description: 'Search flights', parameters: z.object({}), execute: async ({ from }) => search(from) }),",
    "  confirmBooking: tool({ description: 'Book the flight the user picked', parameters: z.object({}), execute: async ({ id }) => api.book(id) }),",
    "};",
  );
  assert.equal(hits({ "lib/tools.ts": booking }, "agent.fake-approval-tool").length, 0);
});

// ---- 4. mcp.auth-default-off -------------------------------------------------------------------------
const authOff = lines(
  "import express from 'express';",
  "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';",
  "import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';",
  "const app = express();",
  `const authEnabled = ${ENV}MCP_AUTH_ENABLED === 'true';`,
  "app.use((req, res, next) => {",
  `  if (authEnabled && req.headers.authorization !== 'Bearer ' + ${ENV}MCP_TOKEN) return res.status(401).end();`,
  "  next();",
  "});",
  "app.post('/mcp', async (req, res) => { const t = new StreamableHTTPServerTransport({}); });",
  "app.listen(3000, '0.0.0.0');",
);

test("auth-default-off: an MCP HTTP server whose auth flag defaults to off is flagged", () => {
  const [f] = hits({ "src/http.ts": authOff }, "mcp.auth-default-off");
  assert.ok(f);
  assert.match(f.value, /0\.0\.0\.0/);
});

test("auth-default-off: optional auth (checked only when a key is set) on 0.0.0.0 is flagged", () => {
  const py = lines(
    "import os",
    "from mcp.server.fastmcp import FastMCP",
    "API_KEY = os.getenv('MCP_API_KEY')",
    "mcp = FastMCP('notes', host='0.0.0.0')",
    "async def check(request, call_next):",
    "    if API_KEY and request.headers.get('x-api-key') != API_KEY:",
    "        return JSONResponse({'error': 'unauthorized'}, status_code=401)",
    "    return await call_next(request)",
    "mcp.run(transport='streamable-http')",
  );
  assert.equal(hits({ "server.py": py }, "mcp.auth-default-off").length, 1);
});

test("auth-default-off: required auth, a localhost bind, or stdio only is not flagged", () => {
  const required = authOff.replace(`const authEnabled = ${ENV}MCP_AUTH_ENABLED === 'true';`, "const authEnabled = true;");
  assert.equal(hits({ "src/http.ts": required }, "mcp.auth-default-off").length, 0);
  const local = authOff.replace("app.listen(3000, '0.0.0.0');", "app.listen(3000, '127.0.0.1');");
  assert.equal(hits({ "src/http.ts": local }, "mcp.auth-default-off").length, 0);
  const stdio = lines(
    "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';",
    "import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';",
    `const authEnabled = ${ENV}MCP_AUTH_ENABLED === 'true';`,
    "await server.connect(new StdioServerTransport());",
  );
  assert.equal(hits({ "src/index.ts": stdio }, "mcp.auth-default-off").length, 0);
});

test("auth-default-off: a key that the server refuses to start without is not optional", () => {
  const py = lines(
    "import os, sys",
    "from mcp.server.fastmcp import FastMCP",
    "API_KEY = os.getenv('MCP_API_KEY')",
    "if not API_KEY:",
    "    sys.exit('MCP_API_KEY is required')",
    "mcp = FastMCP('notes', host='0.0.0.0')",
    "async def check(request, call_next):",
    "    if API_KEY and request.headers.get('x-api-key') != API_KEY:",
    "        return JSONResponse({'error': 'unauthorized'}, status_code=401)",
    "mcp.run(transport='streamable-http')",
  );
  assert.equal(hits({ "server.py": py }, "mcp.auth-default-off").length, 0);
});

// ---- 5. agent.tool-arg-to-exec -----------------------------------------------------------------------
test("tool-arg-to-exec: an AI SDK tool passing its argument to exec is flagged; an allowlisted one is not", () => {
  const vuln = lines(
    "import { tool } from 'ai';",
    "import { execSync } from 'node:child_process';",
    "export const tools = {",
    "  runCommand: tool({",
    "    description: 'Run a shell command',",
    "    parameters: z.object({ command: z.string() }),",
    "    execute: async ({ command }) => execSync(command).toString(),",
    "  }),",
    "};",
  );
  const [f] = hits({ "lib/agent-tools.ts": vuln }, "agent.tool-arg-to-exec");
  assert.ok(f);
  assert.match(f.title, /runCommand/);
  const safe = vuln.replace("execute: async ({ command }) =>", "execute: async ({ command }) => ALLOWED_COMMANDS.has(command) &&");
  assert.equal(hits({ "lib/agent-tools.ts": safe }, "agent.tool-arg-to-exec").length, 0);
});

test("tool-arg-to-exec: a LangChain @tool reading any path is flagged; one checked against a root is not", () => {
  const vuln = lines(
    "from langchain_core.tools import tool",
    "@tool",
    "def read_file(file_path: str) -> str:",
    "    '''Read a file.'''",
    "    with open(file_path) as f:",
    "        return f.read()",
  );
  assert.equal(hits({ "agent/tools.py": vuln }, "agent.tool-arg-to-exec").length, 1);
  const safe = vuln.replace("    with open(file_path) as f:", "    p = (ROOT_DIR / file_path).resolve()\n    if not p.is_relative_to(ROOT_DIR): raise ValueError('outside')\n    with open(p) as f:");
  assert.equal(hits({ "agent/tools.py": safe }, "agent.tool-arg-to-exec").length, 0);
});

test("tool-arg-to-exec: an agent loop running the model's 'executable' through a shell helper is flagged", () => {
  const vuln = lines(
    "import json, subprocess",
    "from openai import OpenAI",
    "client = OpenAI()",
    "class Agent:",
    "    def run_shell_command(self, command, path):",
    "        return subprocess.run(command, shell=True, cwd=path, capture_output=True, text=True).stdout",
    "    def step(self, reply):",
    "        json_msg = json.loads(reply)",
    "        cmd = json_msg.get('executable')",
    "        return self.run_shell_command(cmd, '.')",
  );
  assert.equal(hits({ "agents/execution_agent.py": vuln }, "agent.tool-arg-to-exec").length, 1);
  const gated = vuln.replace("        return self.run_shell_command(cmd, '.')", "        if input(f'Run {cmd}? [y/N] ') == 'y':\n            return self.run_shell_command(cmd, '.')");
  assert.equal(hits({ "agents/execution_agent.py": gated }, "agent.tool-arg-to-exec").length, 0);
});

test("tool-arg-to-exec: a fixed command list (no shell) built from a tool argument is not flagged", () => {
  const safe = lines(
    "from langchain_core.tools import tool",
    "import subprocess",
    "@tool",
    "def git_log(n: int) -> str:",
    "    '''Show recent commits.'''",
    "    return subprocess.run(['git', 'log', '-n', str(n)], capture_output=True, text=True).stdout",
  );
  assert.equal(hits({ "agent/tools.py": safe }, "agent.tool-arg-to-exec").length, 0);
});

test("recall rules skip tests, examples and labs", () => {
  assert.equal(hits({ "examples/notes/route.ts": idorVuln }, "idor.admin-read-by-client-id").length, 0);
  assert.equal(hits({ "labs/notes/route.ts": idorVuln }, "idor.admin-read-by-client-id").length, 0);
});

test("idor: a table read keyed by a random row id is not flagged on its own (not guessable)", () => {
  const read = idorVuln.replace(".delete().eq('id', id).select().single()", ".select('*').eq('id', id).single()");
  assert.equal(hits({ "app/api/notes/[id]/route.ts": read }, "idor.admin-read-by-client-id").length, 0);
});

test("idor: a lookup scoped by the owner first, or a secret compared to the environment, is not flagged", () => {
  const scoped = idorVuln.replace("  const { id } = await params;", "  const { id } = await params;\n  const doc = await loadDoc(orgId, id);");
  assert.equal(hits({ "app/api/notes/[id]/route.ts": scoped }, "idor.admin-read-by-client-id").length, 0);
  const machine = idorVuln.replace("  const { id } = await params;", `  if (req.headers.get('x-key') !== ${ENV}INTERNAL_KEY) return new Response(null, { status: 403 });\n  const { id } = await params;`);
  assert.equal(hits({ "app/api/notes/[id]/route.ts": machine }, "idor.admin-read-by-client-id").length, 0);
});

test("client-trusted-tier: a meal plan id is not a pricing plan", () => {
  const meal = tierVuln.replace("const { messages, tier } = await req.json();", "const { messages, plan } = await req.json();").replace("const model = tier === 'pro' ? 'gpt-4o' : 'gpt-4o-mini';", "const model = plan === 'keto' ? 'gpt-4o' : 'gpt-4o-mini';");
  assert.equal(hits({ "app/api/chat/route.ts": meal }, "ai-spend.client-trusted-tier").length, 0);
});

test("idor: a storage download through a service role client made by a factory is flagged; an owner-prefixed path is not", () => {
  const vuln = lines(
    'import { createClient } from "@supabase/supabase-js";',
    "function admin() {",
    `  const key = ${ENV}${SR};`,
    `  return createClient(${ENV}SUPABASE_URL, key);`,
    "}",
    "async function expand(db, msg) {",
    "  for (const att of msg.attachments) {",
    "    const { data } = await db.storage.from('files').download(att.path);",
    "  }",
    "}",
    "export async function POST(req) {",
    "  const user = await getUser(req);",
    "  const body = await req.json();",
    "  const db = admin();",
    "  for (const m of body.messages) await expand(db, m);",
    "}",
  );
  assert.equal(hits({ "supabase/functions/chat/index.ts": vuln }, "idor.admin-read-by-client-id").length, 1);
  const owned = vuln.replace("download(att.path)", "download(`${user.id}/${att.name}`)");
  assert.equal(hits({ "supabase/functions/chat/index.ts": owned }, "idor.admin-read-by-client-id").length, 0);
});

// ---- Round 3 (fresh-3 labels): general causes of false idor and tool-exec hits -----------------------
const IDOR = "idor.admin-read-by-client-id";

test("idor r3: a project with no users at all (no sign-in, no user id anywhere) has no owner to check", () => {
  assert.equal(hits({ "app/api/notes/[id]/route.ts": idorVuln }, IDOR, true, false).length, 0);
  // The same route in a project whose schema has a user id still fires.
  assert.equal(hits({ "app/api/notes/[id]/route.ts": idorVuln }, IDOR).length, 1);
});

test("idor r3: a filter on the caller's own field, or a role helper, ties the row to the caller", () => {
  const scoped = idorVuln.replace(".eq('id', id).select()", ".eq('id', id).in('projectId', auth.projectIds).select()");
  assert.equal(hits({ "app/api/notes/[id]/route.ts": scoped }, IDOR).length, 0);
  const agentOwned = idorVuln.replace(".eq('id', id).select()", ".eq('id', id).eq('recipient', agent.id).select()");
  assert.equal(hits({ "app/api/notes/[id]/route.ts": agentOwned }, IDOR).length, 0);
  const role = idorVuln.replace("  const { id } = await params;", "  const { id } = await params;\n  if (!(await callerCanAdmin(id, req))) return new Response(null, { status: 403 });");
  assert.equal(hits({ "app/api/notes/[id]/route.ts": role }, IDOR).length, 0);
  // A filter on a value the caller sent (not their own field) still fires.
  const sent = idorVuln.replace(".eq('id', id).select()", ".eq('id', id).in('projectId', body.projectIds).select()");
  assert.equal(hits({ "app/api/notes/[id]/route.ts": sent }, IDOR).length, 1);
});

test("idor r3: a path the handler just uploaded, or a key held to a fixed pattern, is not client-aimed", () => {
  const route = (check) => lines(
    'import { createClient } from "@supabase/supabase-js";',
    `const supabaseAdmin = createClient(${ENV}SUPABASE_URL, ${ENV}${SR});`,
    "export async function POST(req) {",
    "  const form = await req.formData();",
    "  const storagePath = form.get('path');",
    check,
    "  const { data } = await supabaseAdmin.storage.from('files').createSignedUrl(storagePath, 60);",
    "  return Response.json(data);",
    "}",
  );
  assert.equal(hits({ "app/api/upload/route.ts": route("  await supabaseAdmin.storage.from('files').upload(storagePath, form.get('file'), { upsert: false });") }, IDOR).length, 0);
  assert.equal(hits({ "app/api/upload/route.ts": route("  if (!/^rolling-(1d|7d)$/.test(storagePath)) return new Response(null, { status: 400 });") }, IDOR).length, 0);
  assert.equal(hits({ "app/api/upload/route.ts": route("  if (!storagePath?.match(/^rolling-(\\d+)d$/)) return new Response(null, { status: 400 });") }, IDOR).length, 0);
  // Signing a path the caller sent, with nothing uploaded or checked first, still fires.
  assert.equal(hits({ "app/api/upload/route.ts": route("  console.info('signing');") }, IDOR).length, 1);
});

test("idor r3: a session id is the participant's own key; an unscoped record id still fires", () => {
  const session = idorVuln.replace(/\bid\b(?=[ }),])/g, "sessionId").replace("{ params }", "{ params }");
  assert.equal(hits({ "app/api/session/[sessionId]/route.ts": session }, IDOR).length, 0);
  assert.equal(hits({ "app/api/notes/[id]/route.ts": idorVuln }, IDOR).length, 1);
});

test("idor r3: a Python admin-only branch keyed on user['role'] is privileged", () => {
  const py = (guard) => lines(
    "import sqlite3",
    "from flask import Flask, request, session",
    "app = Flask(__name__)",
    "@app.route('/keys/<key_id>', methods=['DELETE'])",
    "def revoke(key_id):",
    "    account = load_account(request.headers.get('x-key'))",
    "    db = sqlite3.connect('app.db')",
    "    log_user_id = account.get('user_id')",
    guard,
    "    db.execute('UPDATE api_keys SET is_active=0 WHERE id=?', (key_id,))",
    "    return {'ok': True}",
  );
  assert.equal(hits({ "server/app.py": py("    if account['role'] != 'admin': return {'error': 'no'}, 403") }, IDOR).length, 0);
  assert.equal(hits({ "server/app.py": py("    print(log_user_id)") }, IDOR).length, 1);
});

test("idor r3 and tool-exec r3: course chapter folders and loose netlify files are not deployed handlers", () => {
  assert.equal(hits({ "netlify/save-notes.ts": idorVuln }, IDOR).length, 0);
  assert.equal(hits({ "netlify/functions/save-notes.ts": idorVuln }, IDOR).length, 1);
  const agent = lines(
    "import json, subprocess",
    "from openai import OpenAI",
    "client = OpenAI()",
    "def run_bash(command):",
    "    return subprocess.run(command, shell=True, capture_output=True).stdout",
    "def loop(messages):",
    "    response = client.chat.completions.create(model='x', messages=messages)",
    "    call = response.choices[0].message.tool_calls[0]",
    "    args = json.loads(call.function.arguments)",
    "    return run_bash(args['command'])",
  );
  assert.equal(hits({ "6.1/01AgentLoop/agent.py": agent }, "agent.tool-arg-to-exec").length, 0);
  assert.equal(hits({ "chapter-3/agent.py": agent }, "agent.tool-arg-to-exec").length, 0);
  assert.equal(hits({ "src/agent/agent.py": agent }, "agent.tool-arg-to-exec").length, 1);
});
