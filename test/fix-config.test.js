// Fixers for secrets, env files and database rules. Each positive case goes through the same harness:
// build ctx, collect proposals, apply them in memory, write a temp copy, rescan, and require that the
// finding is gone and nothing new appeared. All keys are synthetic and assembled at runtime.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { fixers } from "../lib/fix/fixers-config.js";
import { lexJs, lexPy } from "../lib/fix/config-lex.js";
import { createGitLookup } from "../lib/git.js";
import { aiSpendFacts, scanContent, scanProject } from "../lib/rules.js";
import { scanDir, score } from "../lib/scan.js";
import { demoApp } from "./demo-app.js";

const j = (...p) => p.join("");
const body = "Qz7Lm2Vx9Rk4Tb6Wn8Yc3Hd5Jf1Gs0PaUeIoKvMrXtBw";
const OPENAI = j("sk", "-proj-", body, "Zq");
const OPENAI2 = j("sk", "-proj-", [...body].reverse().join(""), "Zq");
const STRIPE = j("sk", "_live_", body.slice(0, 30));
const GITHUB = j("ghp", "_", body.slice(0, 36));
const AKIA = j("AK", "IA", "Q7LM2VX9RK4TB6WN");
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const SERVICE = j(b64({ alg: "HS256", typ: "JWT" }), ".", b64({ role: "service_role", ref: "qzlmvxrktbwnychdjfgs" }), ".", body.slice(0, 32));
const PEM = ["-----BEGIN", " PRIVATE KEY-----\n", Array.from({ length: 6 }, (_, i) => (body + body).slice(i, i + 64)).join("\n"), "\n-----END", " PRIVATE KEY-----"].join("");

function project(t, files, { git = true, track = [] } = {}) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "caelo-cfg-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  write(root, files);
  if (git) {
    execFileSync("git", ["-C", root, "init", "-q"], { windowsHide: true });
    if (track.length) execFileSync("git", ["-C", root, "-c", "core.autocrlf=false", "add", "-f", ...track], { windowsHide: true, stdio: "pipe" });
  }
  return root;
}
function write(root, files) {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  }
}
function context(root, candidates) {
  const lookup = createGitLookup(root);
  const full = (rel) => path.join(root, ...rel.split("/"));
  const list = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(d ? full(d) : root, { withFileTypes: true })) {
      const rel = d ? `${d}/${e.name}` : e.name;
      if (e.isDirectory()) { if (!/^(?:node_modules|\.git|\.vercel)$/.test(e.name)) walk(rel); } else if (e.name !== ".git") list.push(rel);
    }
  };
  walk("");
  return {
    root, findings: scanDir(root, { candidates }).findings,
    read: (rel) => { try { return fs.readFileSync(full(rel), "utf8"); } catch { return null; } },
    exists: (rel) => fs.existsSync(full(rel)), files: () => list.slice(),
    tracked: (rel) => lookup(full(rel)).tracked, ignored: (rel) => lookup(full(rel)).ignored,
  };
}
const propose = (ctx, f) => { for (const x of fixers) if (x.rules.includes(f.ruleId)) { const p = x.propose(ctx, f); if (p) return p; } return null; };

/** Applies the proposals to the project. Returns the proposals, and the findings before and after. */
function run(t, files, opts = {}) {
  const root = project(t, files, opts);
  const ctx = context(root, opts.candidates);
  const got = ctx.findings.filter((f) => !opts.rule || f.ruleId.startsWith(opts.rule)).map((f) => ({ f, p: propose(ctx, f) }));
  const edits = new Map();
  for (const { p } of got) {
    if (!p) continue;
    assert.ok(["safe", "review", "manual"].includes(p.tier));
    assert.equal(p.tier === "manual", p.edits.length === 0, "manual means no edit, and only manual");
    const words = [p.title, p.why, ...p.manual].join("\n");
    assert.ok(!/[\u2013\u2014]/.test(words), "no long dashes");
    for (const raw of [OPENAI, OPENAI2, STRIPE, GITHUB, AKIA, SERVICE]) {
      assert.ok(!words.includes(raw), "no raw secret in the words");
      for (const e of p.edits) if ((e.text + (e.create ? "" : ctx.read(e.file))).includes(raw)) assert.ok(p.secrets.includes(raw), "a raw secret in a touched file is listed for masking");
    }
    for (const e of p.edits) edits.set(JSON.stringify(e), e);
  }
  const byFile = new Map();
  for (const e of edits.values()) (byFile.get(e.file) || byFile.set(e.file, []).get(e.file)).push(e);
  for (const [file, list] of byFile) {
    if (list[0].create) { assert.equal(list.length, 1); assert.ok(!ctx.exists(file), "create only a missing file"); write(root, { [file]: list[0].text }); continue; }
    let text = ctx.read(file);
    list.sort((a, b) => b.start - a.start);
    for (let i = 1; i < list.length; i++) assert.ok(list[i].end <= list[i - 1].start, "edits do not overlap");
    for (const e of list) text = text.slice(0, e.start) + e.text + text.slice(e.end);
    write(root, { [file]: text });
  }
  const after = scanDir(root, { candidates: opts.candidates });
  assert.equal(after.status, "completed");
  return { root, ctx, got, p: got[0]?.p, before: ctx.findings, after: after.findings, read: (rel) => (fs.existsSync(path.join(root, rel)) ? fs.readFileSync(path.join(root, rel), "utf8") : null) };
}
const key = (f) => `${f.ruleId}|${f.file}`;
function fixed(r, tier) {
  assert.ok(r.got.length, "the scanner reports the case");
  for (const { f, p } of r.got) {
    assert.ok(p, `${f.ruleId} has a proposal`);
    assert.equal(p.tier, tier, p.title + ": " + p.why);
    assert.ok(!r.after.some((a) => key(a) === key(f)), `${key(f)} is gone`);
  }
  const was = new Set(r.before.map(key));
  assert.deepEqual(r.after.filter((a) => !was.has(key(a))).map(key), [], "nothing new");
}
function refused(r, name = "") {
  assert.ok(r.got.length, "the scanner reports the case: " + name);
  for (const { p } of r.got) { assert.equal(p?.tier, "manual", name); assert.ok(p.manual.length); }
  assert.deepEqual(r.after.map(key).sort(), r.before.map(key).sort());
}

const PKG = (o = {}) => JSON.stringify({ name: "app", type: "module", private: true, ...o });
const NEXT = PKG({ dependencies: { next: "15.0.0", openai: "5.0.0" } });
const E = 'import express from "express";\n';
const ROUTE = "app/api/chat/route.ts";
const route = (lit) => `import OpenAI from "openai";\n\nconst client = new OpenAI({ apiKey: ${lit}, timeout: 20000 });\n\nexport async function GET() {\n  return Response.json(await client.models.list());\n}\n`;

// ---- env files ------------------------------------------------------------------------------------

const ENV = `STRIPE_SECRET_KEY=${STRIPE}\n`;
const gitIgnores = (root, f) => spawnSync("git", ["-C", root, "check-ignore", "-q", f], { windowsHide: true }).status === 0;

test("env.not-ignored: untracked in git, exact rule, safe, and .env.example stays visible", (t) => {
  const r = run(t, { ".env": ENV, ".gitignore": "node_modules\ndist", ".env.example": "STRIPE_SECRET_KEY=\n" });
  fixed(r, "safe");
  assert.equal(r.read(".gitignore"), "node_modules\ndist\n/.env");
  assert.ok(gitIgnores(r.root, ".env"));
  assert.ok(!gitIgnores(r.root, ".env.example"));
});

test("env.not-ignored: creates .gitignore, covers several files in one edit, escapes names, keeps CRLF", (t) => {
  fixed(run(t, { ".env": ENV }), "safe");
  const r = run(t, { ".env": ENV, "apps/web [1]/.env.local": ENV, ".gitignore": "dist\r\n" });
  fixed(r, "safe");
  assert.equal(r.read(".gitignore"), "dist\r\n/.env\r\n/apps/web\\ \\[1\\]/.env.local\r\n");
  assert.ok(gitIgnores(r.root, "apps/web [1]/.env.local"));
});

test("env.not-ignored: review, not safe, without git or where an upload or build tool reads .gitignore", (t) => {
  fixed(run(t, { ".env": ENV }, { git: false }), "review");
  for (const extra of [{ "vercel.json": "{}" }, { ".vercel/project.json": "{}" }, { "turbo.json": "{}" }, { "eas.json": "{}" }, { "README.md": "Run `railway up` to deploy.\n" },
    { "package.json": PKG({ scripts: { deploy: "gcloud run deploy app --source ." } }) }])
    fixed(run(t, { ".env": ENV, ...extra }), "review");
});

test("env.not-ignored: a nested .gitignore that re-includes the file, or a nested repository, gets steps only", (t) => {
  refused(run(t, { "apps/web/.env": ENV, "apps/web/.gitignore": "!.env\n" }));
  fixed(run(t, { "apps/web/.env": ENV, "apps/web/.gitignore": "dist\n" }), "safe");
  const root = project(t, { "sub/.env": ENV });
  execFileSync("git", ["-C", path.join(root, "sub"), "init", "-q"], { windowsHide: true });
  const ctx = context(root);
  assert.ok(ctx.findings.length);
  for (const f of ctx.findings) assert.equal(propose(ctx, f).tier, "manual");
});

test("env.committed: steps only, with the exact rule, and never an edit that leaves the finding", (t) => {
  const r = run(t, { ".env": ENV }, { track: [".env"] });
  refused(r);
  const steps = r.got.find((x) => x.f.ruleId === "env.committed").p.manual.join("\n");
  for (const want of [/\/\.env/, /git rm --cached/, /history/i, /revoke|rotate/i]) assert.match(steps, want);
});

// ---- keys in code ---------------------------------------------------------------------------------

const LOAD = 'import "dotenv/config";\n' + E + 'import Stripe from "stripe";\n';
const SERVER = { "package.json": PKG({ dependencies: { express: "5.0.0", stripe: "18.0.0", dotenv: "17.0.0" } }), ".gitignore": ".env*\n!.env.example\n" };
const CLIENT = `const stripe = new Stripe("${STRIPE}");\n`;

test("secrets: a key in server code gets steps, and no file is written", (t) => {
  const py = `from dotenv import load_dotenv\nimport stripe\nload_dotenv()\nclient = stripe.StripeClient("${STRIPE}")\n`;
  const cases = [
    ["Express", { ...SERVER, "server.js": LOAD + CLIENT }, /process\.env\.STRIPE_SECRET_KEY/],
    ["Next.js route", { "package.json": NEXT, ".gitignore": ".env*\n", [ROUTE]: route(`"${OPENAI}"`) }, /process\.env\.OPENAI_API_KEY/],
    ["helper that only a server imports", { "package.json": NEXT, "lib/ai.ts": `import OpenAI from "openai";\nexport const ai = new OpenAI({ apiKey: "${OPENAI}", timeout: 20000 });\n`, [ROUTE]: 'import { ai } from "@/lib/ai";\nexport async function GET() { return Response.json(await ai.models.list()); }\n' }, /process\.env\.OPENAI_API_KEY/],
    ["edge function", { "supabase/functions/admin/index.ts": `import { createClient } from "npm:@supabase/supabase-js@2";\nconst db = createClient(Deno.env.get("SUPABASE_URL")!, "${SERVICE}");\nDeno.serve(() => new Response(String(db)));\n` }, /Deno\.env\.get\("SUPABASE_SERVICE_ROLE_KEY"\)/],
    ["Python", { ".gitignore": ".env\n", "main.py": py }, /os\.environ\["STRIPE_SECRET_KEY"\][^]*pydantic/],
    ["private key", { ...SERVER, "server.js": LOAD + `const k = "${PEM.replace(/\n/g, "\\n")}";\n` }, /secret store/],
    // Found in the second review: each app sent the key to visitors, or stopped, once the key was in its env file.
    ["environment under another name", { ...SERVER, "server.js": LOAD + CLIENT, "debug.js": 'import { env } from "node:process";\nexport const debug = () => ({ env });\n' }, /whole environment/],
    ["env file read by the app", { ...SERVER, "server.js": LOAD + CLIENT, "config.js": 'import fs from "node:fs";\nexport const publicConfig = parseEnv(fs.readFileSync(".env", "utf8"));\n' }, /env file/],
    ["pydantic settings", { ".gitignore": ".env\n", "main.py": py, "config.py": 'from pydantic_settings import BaseSettings, SettingsConfigDict\nclass Settings(BaseSettings):\n    database_url: str\n    model_config = SettingsConfigDict(env_file=".env")\n' }, /extra="ignore"/],
    ["address chosen by the caller", { "package.json": NEXT, "app/api/x/route.js": `export async function POST(req) {\n  const { target } = await req.json();\n  return fetch(target, { headers: { Authorization: "Bearer ${OPENAI}" } });\n}\n` }, /process\.env/],
  ];
  for (const [name, files, want] of cases) {
    const r = run(t, files, { rule: "secrets." });
    refused(r, name);
    const steps = r.p.manual.join("\n");
    assert.equal(r.p.title, "Move this key out of the code", name);
    assert.match(steps, /^Revoke/, name);
    assert.match(steps, want, name);
    assert.doesNotMatch(steps, /is now in/, "nothing was stored");
    for (const [file, text] of Object.entries(files)) assert.equal(r.read(file), text, name);
    assert.equal(r.read(".env"), null, name);
  }
});

test("secrets: a key in a served or data file gets steps to remove it and use an endpoint, never a variable", (t) => {
  for (const [rel, text] of [["public/config.json", `{ "openaiKey": "${OPENAI}" }\n`], ["static/settings.yaml", `openai_key: ${OPENAI}\n`], ["config/app.json", `{ "key": "${OPENAI}" }\n`], ["www/index.html", `<script>const k = "${OPENAI}";</script>\n`], ["views/page.ejs", `<p data-k="${OPENAI}"></p>\n`]]) {
    const r = run(t, { "package.json": PKG({ dependencies: { express: "5.0.0" } }), [rel]: text }, { rule: "secrets." });
    refused(r, rel);
    const steps = r.p.manual.join("\n");
    assert.notEqual(r.p.title, "Move this key out of the code", rel);
    assert.doesNotMatch(steps, /read the new one from a server-side variable/, rel);
    assert.match(steps, new RegExp(`(?:Remove|Delete) every copy of the old key from ${rel.replace(/\./g, "\\.")}`), rel);
    assert.match(steps, /endpoint/, rel);
    assert.match(steps, /[Nn]ever [^\n]*public variable/, rel);
  }
});

test("secrets: Supabase edge functions are never told to use a secret name starting with SUPABASE_", (t) => {
  const SB_SECRET = j("sb_secret_", body.slice(0, 32));
  // In an edge function, the secret key is already there: Supabase injects SUPABASE_SECRET_KEYS.
  let r = run(t, { "supabase/functions/admin/index.ts": `import { createClient } from "npm:@supabase/supabase-js@2";\nconst db = createClient(Deno.env.get("SUPABASE_URL")!, "${SB_SECRET}");\nDeno.serve(() => new Response(String(db)));\n` }, { rule: "secrets." });
  let steps = r.p.manual.join("\n");
  assert.doesNotMatch(steps, /Deno\.env\.get\("SUPABASE_SECRET_KEY"\)/);
  assert.match(steps, /SUPABASE_SECRET_KEYS/);
  // Browser code in a Supabase project is sent to a new edge function: the variable it is told to set must be one Supabase accepts.
  r = run(t, { "package.json": PKG({ dependencies: { "@supabase/supabase-js": "2.0.0", vite: "6.0.0" } }), "src/App.jsx": `export const k = "${SB_SECRET}";\n` }, { rule: "secrets." });
  steps = r.p.manual.join("\n");
  assert.match(steps, /edge function/);
  assert.doesNotMatch(steps, /server-side variable SUPABASE_/);
});

test("secrets: a module that browser code also imports counts as browser code", (t) => {
  const r = run(t, { "package.json": NEXT, "lib/ai.ts": `import OpenAI from "openai";\nexport const ai = new OpenAI({ apiKey: "${OPENAI}", timeout: 20000 });\n`, [ROUTE]: 'import { ai } from "@/lib/ai";\nexport async function GET() { return Response.json(await ai.models.list()); }\n',
    "components/Chat.tsx": '"use client";\nimport { ai } from "../lib/ai";\nexport const Chat = () => <b>{String(ai)}</b>;\n' }, { rule: "secrets." });
  refused(r);
  assert.equal(r.p.title, "Move this call to a server");
});

test("secrets: browser code gets steps to move the call, never a public variable", (t) => {
  for (const rel of ["src/App.jsx", "components/Chat.tsx", "src/lib/ai.ts", "public/app.js"]) {
    const r = run(t, { "package.json": PKG({ dependencies: { vite: "6.0.0" } }), [rel]: `"use client";\nexport const k = "${OPENAI}";\n` }, { rule: "secrets." });
    refused(r, rel);
    const steps = r.p.manual.join("\n");
    assert.match(steps, /revoke/i);
    assert.match(steps, /server/i);
    assert.ok(!/(?:set|use|add) (?:NEXT_PUBLIC_|VITE_)/i.test(steps));
  }
});

test("secrets: test files are not findings, so nothing is proposed", (t) => {
  const r = run(t, { "tests/server.test.js": `${E}const k = "${STRIPE}";\n` });
  assert.deepEqual(r.got, []);
});

test("secrets.in-docs and .env.example: placeholder in place of every copy", (t) => {
  const r = run(t, { "SETUP.md": `# Setup\r\n\r\nexport KEY=${STRIPE}\r\nthen ${STRIPE} again\r\n\r\nAWS_ACCESS_KEY_ID=${AKIA}\r\nAWS_SECRET_ACCESS_KEY=${body.slice(0, 40)}\r\n` });
  fixed(r, "review");
  assert.equal(r.read("SETUP.md"), "# Setup\r\n\r\nexport KEY=YOUR_STRIPE_SECRET_KEY\r\nthen YOUR_STRIPE_SECRET_KEY again\r\n\r\nAWS_ACCESS_KEY_ID=YOUR_AWS_ACCESS_KEY_ID\r\nAWS_SECRET_ACCESS_KEY=YOUR_AWS_SECRET_ACCESS_KEY\r\n");
  const pem = run(t, { "NOTES.md": `Key:\n\n${PEM}\n\nEnd.\n` });
  fixed(pem, "review");
  assert.equal(pem.read("NOTES.md"), "Key:\n\nYOUR_PRIVATE_KEY\n\nEnd.\n");
  assert.ok(PEM.split("\n").slice(1, -1).every((l) => pem.p.secrets.includes(l)), "each line of the key is masked");
  const ex = run(t, { ".env.example": `A=1\nSTRIPE_SECRET_KEY="${STRIPE}"\n` });
  fixed(ex, "review");
  assert.equal(ex.read(".env.example"), "A=1\nSTRIPE_SECRET_KEY=\n");
});

// ---- database -------------------------------------------------------------------------------------

const SB = { "package.json": PKG({ dependencies: { "@supabase/supabase-js": "2.0.0" } }), "src/main.ts": 'import { createClient } from "@supabase/supabase-js";\nexport const db = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_ANON_KEY);\n' };
const M = "supabase/migrations/";
// Client code that reads and writes notes: without a read in the client there is never a policy.
const USE = { "src/use.ts": 'import { db } from "./main";\nexport const all = () => db.from("notes").select();\nexport const add = (n) => db.from("notes").insert(n);\nexport const drop = () => db.from("notes").delete();\n' };

test("rls: new migration after the last one, owner policy only for a proven owner column", (t) => {
  const old = 'create table public.notes (\n  id uuid primary key,\n  user_id uuid not null references auth.users(id) on delete cascade,\n  body text\n);\ncreate table "Chat-Rooms" (id uuid primary key, user_id text);\ncreate table if not exists public."order" (id bigint);\n';
  const r = run(t, { ...SB, [M + "20240131235959_init.sql"]: old, "src/notes.ts": 'import { db } from "./main";\nexport const add = (n) => db.from("notes").insert(n).then(() => db.from("notes").select());\n' });
  fixed(r, "review");
  assert.equal(r.read(M + "20240131235959_init.sql"), old, "old migration untouched");
  const sql = r.read(M + "20240201000000_enable_rls.sql");
  assert.match(sql, /alter table if exists public\.notes enable row level security;/);
  assert.match(sql, /alter table if exists public\."Chat-Rooms" enable row level security;/);
  assert.match(sql, /alter table if exists public\."order" enable row level security;/);
  assert.match(sql, /on public\.notes\s+for select to authenticated\s+using \(\(select auth\.uid\(\)\) = user_id\);/);
  assert.equal(sql.match(/create policy/g).length, 1);
  assert.match(r.p.why, /block/i);
});

test("rls: a policy that a later migration drops does not count", (t) => {
  const make = "create table notes (id uuid, body text);\ncreate policy \"own\" on notes for select using (auth.uid() = id);\n";
  const said = (later) => run(t, { ...SB, [M + "001_a.sql"]: make, [M + "002_b.sql"]: later }).p.manual.join("\n");
  assert.match(said('drop policy if exists "own" on public.notes;\n'), /No policy yet: notes/);
  assert.doesNotMatch(said("select 1;\n"), /No policy yet/);
  assert.doesNotMatch(said('drop policy "own" on notes;\ncreate policy "own" on notes for select using (auth.uid() = id);\n'), /No policy yet/);
});

test("rls: every check reads only the policies left after all migrations, and a dropped table loses its own", (t) => {
  const USE_TODOS = { "src/client.js": 'import { db } from "./main";\nexport const load = () => db.from("todos").select("*");\n' };
  const go = (first, later) => run(t, { ...SB, ...USE_TODOS, [M + "001_init.sql"]: first, [M + "002_drop.sql"]: later }, { rule: "supabase.rls" });
  const open = 'create table public.todos (id bigint primary key, body text);\ncreate policy "Read todos" on public.todos for select using (true);\n';
  const own = 'create table public.todos (id bigint primary key, user_id uuid, body text);\ncreate policy "Own todos" on public.todos for select using (auth.uid() = user_id);\n';
  // An open policy that a later migration drops no longer lets anyone in.
  let r = go(open, 'DROP POLICY IF EXISTS "Read todos" ON "public"."todos";\n');
  fixed(r, "review");
  assert.match(r.p.manual.join("\n"), /No policy yet: todos/);
  assert.doesNotMatch(r.p.why, /still lets everyone in/);
  // Dropped, then made again with a real condition: the new one is what counts.
  r = go("create table public.todos (id bigint primary key, body text);\ncreate policy Read_Todos on public.todos for select using (true);\n", "drop policy read_todos on todos;\ncreate policy read_todos on public.todos for select using (auth.uid() is not null);\n");
  assert.doesNotMatch([r.p.why, ...r.p.manual].join("\n"), /still lets everyone in/);
  assert.doesNotMatch(r.p.manual.join("\n"), /No policy yet/);
  // Renamed, then dropped under its new name.
  r = go(open + 'alter policy "Read todos" on public.todos rename to "Old read";\n', 'drop policy "Old read" on public.todos;\n');
  fixed(r, "review");
  assert.match(r.p.manual.join("\n"), /No policy yet: todos/);
  // DROP TABLE takes the table's policies with it, with or without cascade.
  for (const drop of ["drop table public.todos cascade;", "DROP TABLE IF EXISTS todos;"]) {
    r = go(own, `${drop}\ncreate table public.todos (id bigint primary key, user_id uuid, body text);\n`);
    assert.match(r.p.manual.join("\n"), /No policy yet: todos/, drop);
  }
});

test("rls: numbering, more than eight tables, several files in one migration", (t) => {
  const many = Array.from({ length: 19 }, (_, i) => `create table t${i} (id int);`).join("\r\n") + "\r\n";
  const r = run(t, { ...SB, [M + "001_init.sql"]: many, [M + "002-more.sql"]: "create table extra (id int);\r\n" });
  fixed(r, "review");
  const sql = r.read(M + "003-enable_rls.sql");
  assert.equal(sql.match(/enable row level security;\r\n/g).length, 20);
});

test("rls: no owner policy when ownership is not certain", (t) => {
  const cases = {
    "no reference": "create table notes (id uuid, user_id uuid);",
    "own users table": "create table users (id uuid primary key);\ncreate table notes (id uuid, user_id uuid references users(id));",
    "two people": "create table notes (id uuid, user_id uuid references auth.users, owner_id uuid references auth.users);",
    "shared by a team": "create table notes (id uuid, team_id uuid, user_id uuid references auth.users);",
    "author of shared content": "create table notes (id uuid, created_by uuid references auth.users);",
    "holds a secret": "create table notes (id uuid, user_id uuid references auth.users, refresh_token text);",
    "holds a secret added later": "create table notes (id uuid, user_id uuid references auth.users);\nalter table notes add column if not exists api_key text;",
    "shared since later": "create table notes (id uuid, user_id uuid references auth.users);\nalter table notes\n  add column body text,\n  add column team_id uuid;",
    "has policies": "create table notes (id uuid, user_id uuid references auth.users);\ncreate policy p on notes for select using (auth.uid() = user_id);",
  };
  for (const [name, sql] of Object.entries(cases)) {
    const r = run(t, { ...SB, ...USE, [M + "001_a.sql"]: sql + "\n" }, { rule: "supabase." });
    fixed(r, "review");
    assert.ok(!/create policy/.test(r.read(M + "002_enable_rls.sql")), name);
  }
  const owned = { ...SB, [M + "001_a.sql"]: "create table notes (id uuid, user_id uuid references auth.users);\n" };
  const server = run(t, owned);
  fixed(server, "review");
  assert.ok(!/create policy/.test(server.read(M + "002_enable_rls.sql")), "no client reads the table");
});

test("rls: ownership proven through a profile table", (t) => {
  const chain = run(t, { ...SB, ...USE, [M + "001_a.sql"]: "create table profiles (id uuid primary key references auth.users on delete cascade);\nalter table profiles enable row level security;\ncreate table notes (id uuid, user_id uuid references public.profiles(id));\n" });
  fixed(chain, "review");
  assert.match(chain.read(M + "002_enable_rls.sql"), /on public\.notes/);
});

test("rls: steps only when the table name or the file order is not certain", (t) => {
  for (const files of [
    { [M + "001_a.sql"]: "create table a (id int);\nalter table a rename to b;\n" },
    { [M + "001_a.sql"]: 'create table users (id int);\ncreate table "Users" (id int);\n' },
    { [M + "001_a.sql"]: "set search_path to app;\ncreate table a (id int);\n" },
    { [M + "000001_a.up.sql"]: "create table a (id int);\n" },
    { [M + "9_a.sql"]: "create table a (id int);\n", [M + "10_b.sql"]: "select 1;\n" },
    { "supabase/schemas/a.sql": "create table a (id int);\n" },
    { [M + "001_a.sql"]: "create function f() returns void language plpgsql as $$ begin create table a (id int); end $$;\n" },
  ]) refused(run(t, { ...SB, ...files }), JSON.stringify(files));
  const loose = run(t, { ...SB, "db/schema.sql": "create table a (id int);\n" });
  fixed(loose, "review");
  assert.ok(loose.read("db/schema_enable_rls.sql"));
});

// ---- the independent review of 2026-12-10 ---------------------------------------------------------

test("review 4: every secret in a touched file is listed for masking, quoted or not", (t) => {
  const pass = j("hunter", "22!x"), token = j("tok", "-81hdk2"), smtp = j("s3", "nd"), basic = j("dXNl", "cjpwYXNz");
  const doc = run(t, { "README.md": `DB_PASSWORD=${pass}\nADMIN_TOKEN: ${token}\nSTRIPE_SECRET_KEY=${STRIPE}\nSMTP_PASS=${smtp}\nAuthorization: Basic ${basic}\n` });
  fixed(doc, "review");
  for (const s of [pass, token, smtp, basic, STRIPE]) assert.ok(doc.p.secrets.includes(s));
  const ex = run(t, { "env.example": `DB_PASSWORD=${pass}\nPLAIN=${token}\nSTRIPE_SECRET_KEY=${STRIPE}\n` });
  assert.equal(ex.p.tier, "review");
  for (const s of [pass, token, STRIPE]) assert.ok(ex.p.secrets.includes(s));
});

const SIZE = 1_400_000;
const fill = (unit, size = SIZE) => unit.repeat(Math.ceil(size / unit.length));
/** Milliseconds that the fixers take on one file, without the scan. The finding is made by hand, so a slow rule cannot hide a slow fixer. */
function timed(files, findings) {
  const names = Object.keys(files);
  const ctx = { root: "x", findings, read: (f) => files[f] ?? null, exists: (f) => f in files, files: () => names.slice(), tracked: () => false, ignored: () => true };
  const at = performance.now();
  for (const f of findings) propose(ctx, f);
  return performance.now() - at;
}

test("review 5: long runs in any file cost linear time", (t) => {
  const secret = (file, line = 1) => ({ ruleId: "secrets.stripe-secret", file, line });
  const runs = ["token", "key=", "password='", "password=\"", "Basic ", "://", "://a:", " ", "\t", "\n", " \n", "#", " #", "a#", "-----BEGIN PRIVATE KEY-----", "-----END ", "import ", "import{", "import type ", "from ", "require(",
    "`${", "`", "=/[", "/*", "(", "{", "[", "<script ", "export{", "export ", "const ", "process.env ", "process.env[", "window ", "typeof ", "def a(", "x,", "''", "\"\"", "'''", "f'", "vercel@", "vercel ", "npx ", "\"", "env", "a", "$", ",", "=", "||", "fetch(", "dotenv.config(", "load_dotenv("];
  const slow = [];
  const check = (name, files, findings, limit = 2500) => { const ms = timed(files, findings); if (ms > limit) slow.push(`${name}: ${Math.round(ms)} ms`); };
  for (const u of runs) {
    const tag = JSON.stringify(u);
    const long = fill(u);
    check(`docs ${tag}`, { "README.md": `${STRIPE}\n${long}` }, [{ ruleId: "secrets.in-docs", provider: "stripe-secret", file: "README.md", line: 1 }]);
    check(`example ${tag}`, { ".env.example": `K=${STRIPE}\nB=b${long}b\n` }, [secret(".env.example")]);
    // The edited file itself, at the largest size the fixer accepts, and another file of the project at the scanner's limit.
    check(`js ${tag}`, { ...SERVER, "server.js": `${LOAD}${CLIENT}${fill(u, 190_000)}` }, [secret("server.js", 4)]);
    check(`py ${tag}`, { "main.py": `from dotenv import load_dotenv\nimport stripe\nload_dotenv()\nc = stripe.StripeClient("${STRIPE}")\n${fill(u, 190_000)}` }, [secret("main.py", 4)]);
    // With line breaks the file is read in full, also by two detectors that the fixer asks. Their own time is the yardstick.
    if (!u.endsWith("\n")) for (const [file, head] of [["server.js", LOAD + CLIENT], ["main.py", `from dotenv import load_dotenv\nimport stripe\nload_dotenv()\nc = stripe.StripeClient("${STRIPE}")\n`]]) {
      const text = head + fill(u + "\n", 30_000);
      const at = performance.now();
      try { scanContent(file, text); aiSpendFacts(file, text); } catch { /* nested too deeply for the detector, so no finding and no yardstick */ }
      check(`${file} lines ${tag}`, { ...(file === "main.py" ? {} : SERVER), [file]: text }, [secret(file, 4)], 1000 + (performance.now() - at) * 6);
    }
    check(`neighbours ${tag}`, { ...SERVER, "server.js": LOAD + CLIENT, "lib/a.js": long, "vite.config.js": long, "index.html": long, "b.py": long, "README.md": long, ".env": long }, [secret("server.js", 4)], 5000);
    check(`ignore ${tag}`, { ".env": "A=1", "README.md": long }, [{ ruleId: "env.not-ignored", file: ".env", line: 1 }]);
  }
  for (const u of ["create table a;", "create table a (", "create table a(b int);", "alter table a add ", "alter table a ", "alter table a rename ", "alter table ", "create policy p on a using (", "create policy \"", "auth.uid() ", "auth.uid()", "'", "$$", "$a$", "\"", " ", "a", "references a(", ";", "; set ", "(", ","]) {
    const tag = JSON.stringify(u);
    const sql = `create table n (id int);\n${fill(u)}`;
    const ctxFiles = { ...SB, "supabase/migrations/001_a.sql": sql };
    // The detector runs inside this fixer, so its own time on the same text is the yardstick.
    const at = performance.now();
    scanProject([{ relPath: "supabase/migrations/001_a.sql", text: sql }], { supabase: true, supabaseUses: true, supabaseBrowser: true });
    const base = performance.now() - at;
    check(`sql ${tag}`, ctxFiles, [{ ruleId: "supabase.rls-not-enabled", file: "supabase/migrations/001_a.sql", line: 1 }], 2500 + base * 6);
  }
  const keys = Array.from({ length: 4000 }, (_, i) => j("sk", "_live_", body.slice(0, 24), String(i).padStart(5, "0")));
  check("many keys in docs", { "README.md": keys.join("\n") }, keys.map((_, i) => ({ ruleId: "secrets.in-docs", provider: "stripe-secret", file: "README.md", line: i + 1 })), 6000);
  check("many keys in code", { ...SERVER, "server.js": LOAD + keys.map((k) => `new Stripe("${k}");`).join("\n") }, keys.map((_, i) => secret("server.js", i + 4)), 6000);
  assert.deepEqual(slow, []);
});

test("review 6: no write policy, an owner select only with a foreign key, writes as steps", (t) => {
  const use = { "src/p.ts": 'import { db } from "./main";\ndb.from("profiles").select();\ndb.from("profiles").insert(x);\ndb.from("profiles").update(x);\ndb.from("profiles").upsert(x);\ndb.from("profiles").delete();\n' };
  const table = "create table public.profiles (\n  id uuid primary key references auth.users(id) on delete cascade,\n  name text,\n  is_premium boolean not null default false,\n  is_staff boolean not null default false,\n  trial_ends_at timestamptz\n);\n";
  const r = run(t, { ...SB, ...use, [M + "001_a.sql"]: table });
  fixed(r, "review");
  const sql = r.read(M + "002_enable_rls.sql");
  assert.deepEqual(sql.match(/for \w+ to \w+/g), ["for select to authenticated"]);
  const steps = r.p.manual.join("\n");
  assert.match(steps, /add, change or delete/);
  assert.match(steps, /role|staff|plan/);
  assert.match(steps, /profiles/);
  // The name of a column is no proof of whose row it is.
  const named = run(t, { ...SB, ...USE, [M + "001_a.sql"]: "create table a (id uuid, user_id uuid);\nalter table a enable row level security;\ncreate policy p on a for select using (auth.uid() = user_id);\ncreate table notes (id uuid, user_id uuid);\n" });
  fixed(named, "review");
  assert.ok(!/create policy/.test(named.read(M + "002_enable_rls.sql")));
});

test("review 6: a table with an open policy is not presented as protected", (t) => {
  const table = "create table notes (id uuid, user_id uuid references auth.users);\n";
  for (const policy of ["create policy \"all\" on notes for select using (true);", "create policy p on public.notes for all using (1=1) with check (true);", "create policy p on notes for insert with check (true);", "create policy p on notes for select using (auth.role() = 'authenticated');",
    "create policy p on notes using (auth.uid() = user_id or true);", "create policy p on notes using (auth.uid() is not null);", "create policy p on notes using (auth.uid() = user_id);\nalter policy p on notes using (true);", "do $$ begin execute 'create policy p on notes using (true)'; end $$;",
    // One open policy after very many good ones, and an opening at the end of a very long condition.
    Array.from({ length: 120 }, (_, i) => `create policy p${i} on notes using (auth.uid() = user_id);\n`).join("") + "create policy last on notes using (true);",
    `create policy p on notes using (auth.uid() = user_id and id not in (${"'00000000-0000-0000-0000-000000000000', ".repeat(120)}null) or true);`]) {
    const r = run(t, { ...SB, ...USE, [M + "001_a.sql"]: table + policy + "\n" }, { rule: "supabase.rls" });
    refused(r, policy);
    assert.match([r.p.why, ...r.p.manual].join("\n"), /policy/);
  }
  const open = run(t, { ...SB, [M + "001_a.sql"]: table + "create policy \"all\" on notes for select using (true);\n" }, { rule: "supabase.rls" });
  assert.match(open.p.why, /still/);
  assert.match(open.p.manual.join("\n"), /"all" on notes/);
  fixed(run(t, { ...SB, [M + "001_a.sql"]: table + "create policy p on notes for select using (auth.uid() = user_id);\ncreate policy s on notes to service_role using (true);\n" }, { rule: "supabase.rls" }), "review");
});

// ---- rules that are off by default ----------------------------------------------------------------

test("off-by-default rules give steps only", (t) => {
  const r = run(t, {
    ...SB,
    [M + "001_a.sql"]: "create table orders (id uuid, user_id uuid);\nalter table orders enable row level security;\ncreate policy a on orders for all to authenticated using (true);\ncreate policy b on orders for select to anon using (true);\n",
    "firestore.rules": "service cloud.firestore {\n  match /databases/{d}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}\n",
    "src/ai.ts": `export const k = import.meta.env.${j("VITE_", "OPENAI_API_KEY")};\n`, "src/App.tsx": 'import { k } from "./ai";\nimport { db } from "./main";\nconsole.log(k, db);\n',
  }, { candidates: ["supabase.permissive-policy", "supabase.public-read-policy", "firebase.open-rule", "browser.public-secret-name"] });
  assert.deepEqual([...new Set(r.got.map((x) => x.f.ruleId))].sort(), ["browser.public-secret-name", "firebase.open-rule", "supabase.permissive-policy", "supabase.public-read-policy"]);
  refused(r);
});

test("demo app: the score goes up and the browser key stays as a manual step", (t) => {
  const r = run(t, demoApp);
  const was = score(r.before), now = score(r.after);
  t.diagnostic(`demo score ${was} before, ${now} after; left: ${r.after.map((f) => f.ruleId).join(", ")}`);
  assert.ok(now > was);
  assert.deepEqual(r.after.map((f) => f.ruleId), ["secrets.supabase-service-role"]);
  assert.equal(r.got.find((x) => x.f.ruleId === "secrets.supabase-service-role").p.tier, "manual");
});

test("lexers: strings, comments, templates and regular expressions", () => {
  const a = lexJs('const a = /["\'`]/g; // "x"\nconst b = `t ${f("}`")} u`; const c = "k";');
  assert.equal(a.ok, true);
  assert.equal(a.strings.length, 1);
  assert.equal(lexJs("const a = 'open\n").ok, false);
  const p = lexPy('a = """x "y" z""" # "c"\nb = \'k\'');
  assert.equal(p.ok, true);
  assert.equal(p.strings.length, 2);
});

// The same rules as "shipped text follows the house rules" in roast.test.js, which reads lib/ itself.
test("the fixers follow the house rules for shipped text", () => {
  const dir = new URL("../lib/fix/", import.meta.url);
  for (const name of fs.readdirSync(dir).filter((n) => /^(?:config-.*|fixers-config)\.js$/.test(n))) {
    const text = fs.readFileSync(new URL(name, dir), "utf8");
    assert.doesNotMatch(text, /[\u2012-\u2015]/, name);
    assert.doesNotMatch(text, /pentest|guarantee|will secure/i, name);
    assert.deepEqual(text.match(/\$\d[\d,]*\d/g) ?? [], [], name);
  }
});
