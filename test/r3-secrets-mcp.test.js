// Round-3 precision fixes (9 Dec 2026) for secrets, env files, browser-exposed names, Firebase rules,
// MCP servers and CORS. Each cause found in the fresh-3 and fresh-2 blind labels has a pair: the
// false alarm that must stop, and a realistic twin that must still fire. Fixtures are built at runtime;
// key-shaped values are assembled from pieces.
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
  const dir = mkdtempSync(path.join(tmpdir(), "r3-sec-"));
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
const GOOGLE = j("AIza", "SyQm7vR2kLw9Xc4Tn8Bp1Hs6Jd3Fg5Zy0Ue");
const AWS = j("AKIA", "Q7RZ2LWK9XN4TB8P");
const GITHUB = j("ghp_", "Qm7vR2kLw9Xc4Tn8Bp1Hs6Jd3Fg5Zy0Ue7Ia");
const OPENAI = j("sk-proj-", "Ab3_dE5-gH7jK9mN1pQ3", "sT5vW7yZ9bC1dF3_hJ5-kM7nP9");
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const jwt = (payload) => j(b64({ alg: "HS256", typ: "JWT" }), ".", b64(payload), ".", "Qm7vR2kLw9Xc4Tn8Bp1Hs6Jd3Fg5Zy0Ue7Ia2Ko4");
const MCP_TS = j('import { McpServer } from "@modelcontextprotocol/', 'sdk/server/mcp.js";');
const HTTP_TS = j('import { StreamableHTTPServerTransport } from "@modelcontextprotocol/', 'sdk/server/streamableHttp.js";');

test("secrets.google-api: Google's APIs Explorer key and a Firebase config object are public; a Gemini key is not", () => {
  const explorer = (referer) => lines(
    "async def search(q):",
    "    async with session.get(",
    `        f"https://content-customsearch.googleapis.com/customsearch/v1?q={q}&key=${GOOGLE}",`,
    `        headers={"x-referer": "${referer}"},`,
    "    ) as r:",
    "        return await r.json()",
  );
  assert.equal(hits({ "bot/search.py": explorer("https://explorer.apis.google.com") }, "secrets.google-api").length, 0);
  assert.equal(hits({ "bot/search.py": explorer("https://mybot.example.com") }, "secrets.google-api").length, 1);
  const config = lines("import { initializeApp } from 'firebase/app';", "const firebaseConfig = {", `  apiKey: "${GOOGLE}",`, "  projectId: 'demo-app'", "};", "initializeApp(firebaseConfig);");
  assert.equal(hits({ "migrate.mjs": config }, "secrets.google-api").length, 0);
  const gemini = lines(`const KEY = "${GOOGLE}";`, "export const ask = (q) => fetch(`https://example.com/v1/models?key=${KEY}`, { method: 'POST', body: q });");
  assert.equal(hits({ "migrate.mjs": gemini }, "secrets.google-api").length, 1);
});

test("secrets.aws-akia: the key id inside a pre-signed S3 URL is not a credential; an assigned key id is", () => {
  const presigned = lines("# Example usage", `# image_url = "https://b.s3.amazonaws.com/x.png?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=${AWS}%2F20250101%2Fus-east-1%2Fs3%2Faws4_request"`);
  assert.equal(hits({ "clients/upload.py": presigned }, "secrets.aws-akia").length, 0);
  assert.equal(hits({ "clients/upload.py": lines(`aws_access_key_id = "${AWS}"`, "s3 = boto3.client('s3', aws_access_key_id=aws_access_key_id)") }, "secrets.aws-akia").length, 1);
});

test("secrets.in-docs: a contributing guide's format example is test data; a pasted token note is not", () => {
  const doc = lines("## Fixture hygiene", "", "Use random-looking values:", "", "```ts", `${GITHUB}   // detected`, "```");
  assert.equal(hits({ "CONTRIBUTING.md": doc }, "secrets.in-docs").length, 0);
  assert.equal(hits({ "attached_assets/pasted-note.txt": lines("this is my github token, push the changes with it:", GITHUB) }, "secrets.in-docs").length, 1);
});

test("env.not-ignored: supabase-demo keys, placeholder sentences and course folders are not leaks; a live key is", () => {
  const demo = lines("NEXT_PUBLIC_SUPABASE_URL=http://127.0.0.1:54321", `SUPABASE_SERVICE_ROLE_KEY=${jwt({ iss: "supabase-demo", role: "service_role" })}`);
  assert.equal(hits({ "apps/web/.env.development": demo }, "env.not-ignored").length, 0);
  const live = lines("NEXT_PUBLIC_SUPABASE_URL=https://abc.supabase.co", `SUPABASE_SERVICE_ROLE_KEY=${jwt({ iss: "supabase", ref: "abcdefgh", role: "service_role" })}`);
  assert.equal(hits({ "apps/web/.env.development": live }, "env.not-ignored").length, 1);
  assert.equal(hits({ ".env.production": lines("OPENAI_API_KEY=provide-real-secret", "FASTAPI_AUTH_KEY=local-dev-only-change-me") }, "env.not-ignored").length, 0);
  assert.equal(hits({ ".env.production": lines(`OPENAI_API_KEY=${OPENAI}`) }, "env.not-ignored").length, 1);
  assert.equal(hits({ "3.2/websearch/.env": lines(`OPENAI_API_KEY=${OPENAI}`) }, "env.not-ignored").length, 0);
  assert.equal(hits({ "websearch/.env": lines(`OPENAI_API_KEY=${OPENAI}`) }, "env.not-ignored").length, 1);
});

test("browser.public-secret-name: flags, Node scripts, dead modules, server-only helpers and RPC keys are quiet", () => {
  const B = "browser.public-secret-name";
  const main = lines("import { ask } from './lib/ai';", "ask('hi');");
  const ai = lines("export const ask = (q) => fetch('https://api.openai.com/v1/chat', { headers: { Authorization: `Bearer ${import.meta.env.VITE_OPENAI_API_KEY}` }, body: q });");
  // Twin: the read in a module the browser entry imports still fires.
  assert.equal(hits({ "src/main.ts": main, "src/lib/ai.ts": ai }, B).length, 1);
  // A module nothing imports never reaches the bundle.
  assert.equal(hits({ "src/main.ts": lines("import { x } from './lib/other';", "x();"), "src/lib/other.ts": "export const x = () => 1;\n", "src/lib/ai.ts": ai }, B).length, 0);
  // An archived copy that imports the module does not put it in a bundle; a live client import does.
  const other = { "src/main.ts": lines("import { x } from './lib/other';", "x();"), "src/lib/other.ts": "export const x = () => 1;\n", "src/lib/ai.ts": ai };
  assert.equal(hits({ ...other, "archive_old/executor.ts": lines("import { ask } from '../src/lib/ai';", "ask('x');") }, B).length, 0);
  assert.equal(hits({ ...other, "src/lib/executor.ts": lines("import { ask } from './ai';", "ask('x');"), "src/main.ts": lines("import { x } from './lib/other';", "import './lib/executor';", "x();") }, B).length, 1);
  // A helper only a server route imports is server code.
  const helper = lines("export const gen = (p) => fetch('https://api.novelai.net/x', { headers: { Authorization: `Bearer ${process.env.NEXT_PUBLIC_NOVELAI_API_KEY}` }, body: p });");
  const route = lines("import { gen } from '../../../utils/queue';", "export async function POST(req) { return Response.json(await gen(await req.text())); }");
  const page = lines("import { Button } from '../components/button';", "export default function Page() { return Button(); }");
  assert.equal(hits({ "src/app/page.tsx": page, "src/components/button.tsx": "export const Button = () => null;\n", "src/app/api/gen/route.ts": route, "src/utils/queue.ts": helper }, B).length, 0);
  assert.equal(hits({ "src/app/page.tsx": page.replace("../components/button", "../utils/queue").replace("Button }", "gen as Button }"), "src/app/api/gen/route.ts": route, "src/utils/queue.ts": helper }, B).length, 1);
  // A feature flag compared with "true" is a switch.
  assert.equal(hits({ "src/main.ts": lines("export const auth = { password: import.meta.env.VITE_AUTH_PASSWORD === 'true' };") }, B).length, 0);
  assert.equal(hits({ "src/main.ts": lines("export const auth = { password: import.meta.env.VITE_AUTH_PASSWORD };", "login(auth.password);") }, B).length, 1);
  // A .cjs file is a Node script.
  const svc = lines("const key = process.env.VITE_SUPABASE_SERVICE_ROLE_KEY;", "run(key);");
  assert.equal(hits({ "check-db.cjs": svc }, B).length, 0);
  assert.equal(hits({ "src/main.ts": svc }, B).length, 1);
  // Blockchain RPC keys are embedded by dApp frontends by design.
  assert.equal(hits({ "src/main.ts": lines("const rpc = `https://rpc.ankr.com/bsc/${process.env.NEXT_PUBLIC_ANKR_API_KEY}`;", "fetch(rpc, { headers: { 'x-api-key': 'a' } });") }, B).length, 0);
});

test("firebase.open-rule: expired test mode, by-id access, public avatars and author-stamped reviews are quiet", () => {
  const F = "firebase.open-rule";
  const wrap = (body) => lines("rules_version = '2';", "service cloud.firestore {", "  match /databases/{database}/documents {", body, "  }", "}");
  const testMode = (y) => wrap(`    match /{document=**} {\n      allow read, write: if request.time < timestamp.date(${y}, 8, 30);\n    }`);
  assert.equal(hits({ "firestore.rules": testMode(2020) }, F).length, 0);
  assert.equal(hits({ "firestore.rules": testMode(2099) }, F).length, 1);
  const byId = (list) => wrap(`    match /pushSubscriptions/{id} {\n      allow get: if true;\n${list}      allow delete: if true;\n    }`);
  assert.equal(hits({ "firestore.rules": byId("      allow list: if false;\n") }, F).length, 0);
  assert.equal(hits({ "firestore.rules": byId("") }, F).length, 1);
  const storage = (folder) => lines("rules_version = '2';", "service firebase.storage {", "  match /b/{bucket}/o {", `    match /users/{userId}/${folder}/{fileName} {`, "      allow read: if true;", "      allow write: if request.auth.uid == userId;", "    }", "  }", "}");
  assert.equal(hits({ "storage.rules": storage("avatar") }, F).length, 0);
  assert.equal(hits({ "storage.rules": storage("documents") }, F).length, 1);
  // A collection with a neutral name: an author stamped on create is not a read restriction, an owner
  // field of the stored document is.
  const entries = (cond) => wrap(`    match /entries/{entryId} {\n      allow read: if true;\n      allow create: if request.auth != null && ${cond} == request.auth.uid;\n    }`);
  assert.equal(hits({ "firestore.rules": entries("request.resource.data.authorUid") }, F).length, 0);
  assert.equal(hits({ "firestore.rules": entries("resource.data.authorUid") }, F).length, 1);
  // Reviews of a restaurant are published content even when only their author may edit them; a
  // collection of characters whose owner edits them keeps the finding.
  const owned = (name) => wrap(`    match /${name}/{id} {\n      allow read: if true;\n      allow update, delete: if request.auth.uid == resource.data.authorUid;\n    }`);
  assert.equal(hits({ "firestore.rules": owned("reviews") }, F).length, 0);
  assert.equal(hits({ "firestore.rules": owned("characters") }, F).length, 1);
});

test("cors.credentialed-wildcard: Starlette's own Lax cookies and non-cookie sessions are quiet; a cookie read with no Lax default fires", () => {
  const C = "cors.credentialed-wildcard";
  const app = (...body) => lines(
    "from fastapi import FastAPI, Request, Response",
    "from fastapi.middleware.cors import CORSMiddleware",
    "app = FastAPI()",
    "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True, allow_methods=['*'])",
    ...body,
  );
  const reads = ["@app.get('/me')", "def me(request: Request):", "    return {'s': request.cookies.get('admin_session')}"];
  assert.equal(hits({ "server.py": app(...reads) }, C).length, 1);
  assert.equal(hits({ "server.py": app(...reads, "@app.post('/login')", "def login(response: Response):", "    response.set_cookie('admin_session', 'x', httponly=True)") }, C).length, 0);
  assert.equal(hits({ "server.py": app(...reads, "@app.post('/login')", "def login(response: Response):", "    response.set_cookie('admin_session', 'x', httponly=True, samesite='none', secure=True)") }, C).length, 1);
  assert.equal(hits({ "server.py": app("@app.get('/x')", "def x():", "    return session.get('http://upstream/api')") }, C).length, 0);
});

test("mcp.http-no-auth: a host constant or Python FastMCP default of localhost, and course folders, are quiet", () => {
  const M = "mcp.http-no-auth";
  const ts = (host) => lines(MCP_TS, HTTP_TS, "import http from 'node:http';", `const DEFAULT_HOST = '${host}';`, "const host = process.env.MCP_HOST || DEFAULT_HOST;",
    "http.createServer(async (req, res) => { const t = new StreamableHTTPServerTransport({}); await t.handleRequest(req, res); }).listen(3000, host);");
  assert.equal(hits({ "src/mcp/server.ts": ts("127.0.0.1") }, M).length, 0);
  assert.equal(hits({ "src/mcp/server.ts": ts("0.0.0.0") }, M).length, 1);
  const py = (args) => lines("from mcp.server.fastmcp import FastMCP", `mcp = FastMCP("tools"${args})`, "@mcp.tool()", "def delete_record(record_id: str) -> str:", "    return db.delete(record_id)", "mcp.run(transport='streamable-http')");
  assert.equal(hits({ "server.py": py(", port=9000") }, M).length, 0);
  assert.equal(hits({ "server.py": py(", host='0.0.0.0', port=9000") }, M).length, 1);
  assert.equal(hits({ "3.3/thinking/server.py": py(", host='0.0.0.0', port=9000") }, M).length, 0);
});

test("mcp.token-passthrough: the server's own token, the app's own Supabase project and an MCP gateway are quiet", () => {
  const T = "mcp.token-passthrough";
  const own = (fn) => lines("from mcp.server.fastmcp import FastMCP", "import httpx", "def _get_access_token() -> str:", "    return fetch_client_credentials()",
    "async def call(path):", `    headers = {"Authorization": f"Bearer {${fn}()}"}`, "    return httpx.get('https://api.example.gov/' + path, headers=headers)");
  assert.equal(hits({ "mcp/server.py": own("_get_access_token") }, T).length, 0);
  assert.equal(hits({ "mcp/server.py": own("get_access_token").replace("def _get_access_token", "def _unused") }, T).length, 1);
  const route = (client) => lines(HTTP_TS.replace("streamableHttp", "webStandardStreamableHttp"),
    "export async function POST(request) {", "  const auth = request.headers.get('authorization');", "  const token = auth.slice(7);", client, "}");
  assert.equal(hits({ "src/app/api/mcp/route.ts": route("  const sb = createSupabaseClient(env.supabaseUrl, env.anonKey, { global: { headers: { Authorization: `Bearer ${token}` } } });") }, T).length, 0);
  assert.equal(hits({ "src/app/api/mcp/route.ts": route("  const r = await fetch('https://api.github.com/user', { headers: { Authorization: `Bearer ${token}` } });") }, T).length, 1);
  const gateway = (extra) => lines("from mcp.server.fastmcp import FastMCP", extra, "async def state(ctx):", "    auth_value = ctx.request.headers.get('authorization')",
    "    auth_headers = {'Authorization': auth_value}", "    return await httpx.AsyncClient(headers=auth_headers).post(UPSTREAM)");
  assert.equal(hits({ "proxy.py": gateway("from mcp.client.session import ClientSession") }, T).length, 0);
  assert.equal(hits({ "proxy.py": gateway("import httpx") }, T).length, 1);
});

test("mcp.auth-default-off: picking a provider key from config is not an auth check; comparing a request header is", () => {
  const A = "mcp.auth-default-off";
  const py = (cond) => lines("import os", "from mcp.server.fastmcp import FastMCP", "API_KEY = os.getenv('MCP_API_KEY')", "mcp = FastMCP('notes', host='0.0.0.0')",
    "async def check(request, call_next):", `    if API_KEY and ${cond}:`, "        return JSONResponse({'error': 'unauthorized'}, status_code=401)", "    return await call_next(request)", "mcp.run(transport='streamable-http')");
  assert.equal(hits({ "server.py": py("API_KEY not in invalid_keys") }, A).length, 0);
  assert.equal(hits({ "server.py": py("request.headers.get('x-api-key') != API_KEY") }, A).length, 1);
});
