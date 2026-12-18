// Precision round 2 of 9 Dec 2026 for the data-layer rules, from the blind held-out labels: public
// Firebase collections, RLS switched on by an event trigger, update policies with no USING clause,
// browser Supabase clients nothing imports, env templates beside server-only Supabase code, nested
// copies of an app outside the workspaces, and keys pasted into markdown. Each cause has a vulnerable
// case that must still be reported and a safe twin that must not be.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir as scanDefault } from "../lib/scan.js";
import { DOWNGRADED_RULES } from "../lib/candidate-rules.js";
// The Supabase policy rules were downgraded by the fresh-3 gate (9 Dec 2026); these tests select them
// so their detection logic stays covered. Default behaviour is tested in test/precision-gate.test.js.
const scanDir = (dir, opts = {}) => scanDefault(dir, { candidates: DOWNGRADED_RULES, ...opts });
import { scanContent, scanProject, workspaceGlobs } from "../lib/rules.js";
import { formatReport, toJson } from "../lib/report.js";

process.env.GIT_CEILING_DIRECTORIES = tmpdir();
delete process.env.CAELO_CANDIDATE_RULES;

const made = [];
function fixture(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "data-rules-r2-"));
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
const rules = (body) => `rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n${body}\n  }\n}\n`;
const fb = (body) => scanContent("firestore.rules", rules(body)).filter((f) => f.ruleId === "firebase.open-rule");

// ---- Firebase: public on purpose --------------------------------------------------------------------

test("Firebase: open reads of public dashboards and leaderboards are not reported", () => {
  // Named for public content, writes closed.
  for (const name of ["leaderboard", "rankings_daily", "scores", "publicPosts", "stats", "feed", "alerts", "reports"]) {
    assert.deepEqual(fb(`    match /${name}/{id} {\n      allow read: if true;\n      allow write: if false;\n    }`), [], name);
  }
  // No per-user field anywhere in its rules: published data (a crawler-fed incident list).
  assert.deepEqual(fb("    match /incidents/{id} {\n      allow read: if true;\n      allow write: if false;\n    }"), []);
  // Curated by staff: only an admin may write, nothing ties a document to a visitor.
  assert.deepEqual(fb("    match /disasters/{id} {\n      allow read: if true;\n      allow create: if isAdmin() && request.resource.data.status in ['APPROVED'];\n    }"), []);
});

test("Firebase: open reads of private data are still reported", () => {
  // A private collection name.
  for (const name of ["users", "profiles", "sharedChatRooms", "messages", "payments", "privateNotes", "orders"]) {
    assert.equal(fb(`    match /${name}/{id} {\n      allow read: if true;\n      allow write: if request.auth != null;\n    }`).length, 1, name);
  }
  // A neutral name whose rules tie each document to its creator: someone's own data.
  const owned = fb("    match /characters/{id} {\n      allow read: if true;\n      allow update: if resource.data.creatorId == request.auth.uid;\n    }");
  assert.equal(owned.length, 1);
  assert.equal(owned[0].severity, "medium");
  // A per-user path segment.
  assert.equal(fb("    match /uploads/{userId}/{file} {\n      allow read: if true;\n    }").length, 1);
  // The whole database or bucket.
  assert.equal(fb("    match /{document=**} {\n      allow read: if true;\n    }").length, 1);
  const storage = scanContent("storage.rules", "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n    match /{allPaths=**} {\n      allow read: if true;\n    }\n  }\n}\n");
  assert.equal(storage.length, 1);
  assert.equal(storage[0].severity, "high");
});

test("Firebase: open writes and test-mode rules are reported even on public collections", () => {
  const write = fb("    match /leaderboard/{id} {\n      allow read, write: if true;\n    }");
  assert.equal(write.length, 1);
  assert.equal(write[0].severity, "critical");
  const testMode = fb("    match /stats/{id} {\n      allow read: if request.time < timestamp.date(2027, 1, 1);\n    }");
  assert.equal(testMode.length, 1);
});

test("Firebase: the innermost match block decides, not a sibling block that closed earlier", () => {
  const body = j(
    "    match /teams/{teamId} {\n",
    "      match /members/{memberId} {\n        allow read: if request.auth != null;\n      }\n",
    "      allow read: if true;\n",
    "      allow update: if resource.data.ownerId == request.auth.uid;\n",
    "    }",
  );
  // `teams` has an owner field, so its open read is reported even though `members` closed above it.
  assert.equal(fb(body).length, 1);
});

// ---- Secrets in markdown -------------------------------------------------------------------------

const GEMINI = j("AIza", "SyQm7vR2kLw9Xc4Tn8Bp1Hs6Jd3Fg5Zy0Ue");

test("a real-looking key in a markdown doc is an info item to remove from the docs, not a leak finding", () => {
  const r = scanDir(fixture({ "README.md": `## Setup\n\nGEMINI_API_KEY=${GEMINI}\n`, "client/app.json": `{ "extra": { "GEMINI_API_KEY": "${GEMINI}" } }\n` }));
  const docs = byRule(r, "secrets.in-docs");
  assert.equal(docs.length, 1);
  assert.equal(docs[0].file, "README.md");
  assert.equal(docs[0].severity, "info");
  assert.match(docs[0].fix, /placeholder/);
  // The same key where the app reads it is still the leak finding.
  assert.deepEqual(byRule(r, "secrets.google-api").map((f) => f.file), ["client/app.json"]);
  // Info items are listed in the text report but neither counted nor scored.
  const json = toJson(r);
  assert.equal(json.counts.info, undefined);
  assert.match(formatReport(r), /INFO \(1\)[\s\S]*secrets\.in-docs/);
  const onlyDocs = scanDir(fixture({ "README.md": `GEMINI_API_KEY=${GEMINI}\n` }));
  assert.equal(toJson(onlyDocs).score, 100);
});

test("placeholders and public-by-design keys in markdown keep their existing notes", () => {
  const placeholder = scanContent("SETUP.md", "OPENAI_API_KEY=sk-proj-your-key-here-xxxxxxxxxxxxxxxxxxxxxxxx\n");
  assert.equal(placeholder.filter((f) => f.ruleId === "secrets.in-docs").length, 0);
  const firebase = scanContent("README.md", `const firebaseConfig = { apiKey: "${GEMINI}", authDomain: "demo.firebaseapp.com" };\n`);
  assert.deepEqual(firebase.map((f) => f.ruleId), ["secrets.public-key"]);
});

// ---- Supabase: RLS switched on by the database ---------------------------------------------------

const BROWSER_CLIENT = j(
  'import { createClient } from "@supabase/supabase-js";\n',
  "export const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY);\n",
);
const rlsHits = (files) => byRule(scanDir(fixture({ "src/lib/supabase.ts": BROWSER_CLIENT, ...files })), "supabase.rls-not-enabled");

test("RLS auto-enabled by an event trigger (Supabase rls_auto_enable, or the project's own) covers every table", () => {
  const tables = { "supabase/migrations/001.sql": "create table public.orders (id int, user_id uuid);\n" };
  assert.equal(rlsHits(tables).length, 1, "without the trigger the table is reported");
  assert.equal(rlsHits({ ...tables, "supabase/migrations/000_advisors.sql": "revoke execute on function public.rls_auto_enable() from anon, authenticated, public;\n" }).length, 0);
  const own = j(
    "create or replace function public.auto_rls() returns event_trigger language plpgsql as $$\n",
    "declare obj record; begin for obj in select * from pg_event_trigger_ddl_commands() where command_tag = 'CREATE TABLE' loop\n",
    "  execute format('alter table %s enable row level security', obj.object_identity);\nend loop; end $$;\n",
    "create event trigger auto_rls on ddl_command_end execute function public.auto_rls();\n",
  );
  // A later migration: the trigger is live state, so file order does not matter.
  assert.equal(rlsHits({ ...tables, "supabase/migrations/999_auto_rls.sql": own }).length, 0);
  // An event trigger that does something else gives no credit; nor does a comment naming the function.
  const other = "create event trigger log_ddl on ddl_command_end execute function public.log_ddl();\n";
  assert.equal(rlsHits({ ...tables, "supabase/migrations/002.sql": other }).length, 1);
  assert.equal(rlsHits({ ...tables, "supabase/migrations/002.sql": "-- TODO: turn on rls_auto_enable in the dashboard\n" }).length, 1);
});

test("a keep-alive table with no user data is not reported for missing RLS; one with user data is", () => {
  const keepalive = "create table public.keepalive (id integer primary key default 1, last_ping timestamptz not null default now());\n";
  assert.equal(rlsHits({ "supabase/migrations/001.sql": keepalive }).length, 0);
  assert.equal(rlsHits({ "supabase/migrations/001.sql": "create table public.heartbeat (id int, user_id uuid, email text);\n" }).length, 1);
});

// ---- Supabase: update policies with no USING clause ---------------------------------------------

test("an UPDATE policy with only WITH CHECK (true) updates no row; with USING (true) it is open", () => {
  const values = (stmt) => scanProject([{ relPath: "supabase/migrations/1.sql", text: stmt }], { supabase: true }).findings.map((f) => f.value);
  assert.deepEqual(values("create policy p on audit for update with check (true);"), []);
  assert.deepEqual(values("create policy p on audit for update using (true) with check (true);"), ["audit: for update to public, condition is (true)"]);
  assert.deepEqual(values("create policy p on audit for update using (true);"), ["audit: for update to public, condition is (true)"]);
  // Insert and all keep their meaning.
  assert.deepEqual(values("create policy p on audit for insert with check (true);"), ["audit: for insert to public, condition is (true)"]);
  assert.deepEqual(values("create policy p on audit for all with check (true);"), ["audit: for all to public, condition is (true)"]);
});

// ---- Supabase: does the anon key reach a browser? ------------------------------------------------

const OPEN_POLICY = { "supabase/migrations/001.sql": "create table public.trades (id int, user_id uuid);\nalter table public.trades enable row level security;\ncreate policy allow_all on public.trades for all using (true);\n" };
const SERVER_CLIENT = j(
  'import { createServerClient } from "@supabase/ssr";\nimport { cookies } from "next/headers";\n',
  "export async function createClient() { return createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY, { cookies: await cookies() }); }\n",
);
const BROWSER_HELPER = j(
  'import { createBrowserClient } from "@supabase/ssr";\n',
  "export function createClient() { return createBrowserClient(process.env.NEXT_PUBLIC_SUPABASE_URL, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY); }\n",
);
const ROUTE = 'import { createClient } from "@/lib/supabase/server";\nexport async function GET() { const sb = await createClient(); return Response.json(await sb.from("trades").select()); }\n';
const permissive = (files) => byRule(scanDir(fixture({ ...OPEN_POLICY, ...files })), "supabase.permissive-policy");

test("a browser Supabase client that nothing imports, beside a server client the routes import, ships no key", () => {
  const app = { "lib/supabase/client.ts": BROWSER_HELPER, "lib/supabase/server.ts": SERVER_CLIENT, "app/api/trades/route.ts": ROUTE };
  assert.equal(permissive(app).length, 0);
  // Once a component imports the browser client (alias, relative or with an extension), the key ships.
  for (const spec of ["@/lib/supabase/client", "../../lib/supabase/client", "../../lib/supabase/client.js"]) {
    const page = `"use client";\nimport { createClient } from "${spec}";\nexport default function Trades() { createClient(); return null; }\n`;
    assert.equal(permissive({ ...app, "components/trades/List.tsx": page }).length, 1, spec);
  }
});

test("a lone browser helper with no importer in view is still trusted (a partial checkout, a snippet)", () => {
  assert.equal(permissive({ "lib/supabase/client.ts": BROWSER_HELPER }).length, 1);
  assert.equal(permissive({ "src/lib/supabase.ts": BROWSER_CLIENT }).length, 1);
});

test("an env template with the public anon key does not count when every Supabase module is server-only", () => {
  const env = { ".env.example": "NEXT_PUBLIC_SUPABASE_ANON_KEY=your-anon-key\n" };
  const serverOnly = j(
    "import 'server-only';\nimport { createClient } from '@supabase/supabase-js';\n",
    "export function admin() { return createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY); }\n",
  );
  const tables = { "supabase/migrations/001.sql": "create table public.memory (id int, user_id uuid);\n" };
  assert.equal(byRule(scanDir(fixture({ ...env, ...tables, "src/utils/supabaseClient.ts": serverOnly })), "supabase.rls-not-enabled").length, 0);
  // A client-side module that uses Supabase picks the key up from the env file.
  const component = '"use client";\nimport { createClient } from "@supabase/supabase-js";\nexport const sb = createClient(url, key);\n';
  assert.equal(byRule(scanDir(fixture({ ...env, ...tables, "src/utils/supabaseClient.ts": serverOnly, "src/components/Chat.tsx": component })), "supabase.rls-not-enabled").length, 1);
});

// ---- Supabase: project structure -----------------------------------------------------------------

const ROOT_SCHEMA = { "supabase/config.toml": 'project_id = "app"\n', "supabase/migrations/001.sql": "create table public.notes (id int, user_id uuid);\nalter table public.notes enable row level security;\n" };
const NESTED_OPEN = "create table public.events (id int, user_id uuid);\nalter table public.events enable row level security;\ncreate policy anything on public.events for all using (true);\n";

test("SQL in a nested copy of the app outside the root workspaces is not the deployed schema", () => {
  const mono = { "package.json": '{ "workspaces": ["apps/*", "packages/*"] }\n', "src/lib/supabase.ts": BROWSER_CLIENT, ...ROOT_SCHEMA };
  const legacy = { "old-app/package.json": '{ "name": "old-app" }\n', "old-app/supabase/config.toml": 'project_id = "old"\n', "old-app/supabase/migrations/002.sql": NESTED_OPEN };
  assert.equal(byRule(scanDir(fixture({ ...mono, ...legacy })), "supabase.permissive-policy").length, 0);
  // The same SQL inside a workspace member is part of the build.
  const member = { "apps/web/package.json": '{ "name": "web" }\n', "apps/web/supabase/config.toml": 'project_id = "web"\n', "apps/web/supabase/migrations/002.sql": NESTED_OPEN };
  assert.equal(byRule(scanDir(fixture({ ...mono, ...member })), "supabase.permissive-policy").length, 1);
  // With no workspaces declared, a subfolder app is just an app.
  const plain = { "src/lib/supabase.ts": BROWSER_CLIENT, ...ROOT_SCHEMA, ...legacy };
  assert.equal(byRule(scanDir(fixture(plain)), "supabase.permissive-policy").length, 1);
  // When the nested copy is the only schema, it is kept.
  const only = { "package.json": '{ "workspaces": ["apps/*"] }\n', "src/lib/supabase.ts": BROWSER_CLIENT, ...legacy };
  assert.equal(byRule(scanDir(fixture(only)), "supabase.permissive-policy").length, 1);
});

test("a supabase/ folder without config.toml is not applied when the project has a linked one", () => {
  const copy = { "apps/web/supabase/migrations/002.sql": NESTED_OPEN };
  assert.equal(byRule(scanDir(fixture({ "src/lib/supabase.ts": BROWSER_CLIENT, ...ROOT_SCHEMA, ...copy })), "supabase.permissive-policy").length, 0);
  // No config.toml anywhere: every supabase/ folder counts, as before.
  const { "supabase/config.toml": _cfg, ...unlinked } = ROOT_SCHEMA;
  assert.equal(byRule(scanDir(fixture({ "src/lib/supabase.ts": BROWSER_CLIENT, ...unlinked, ...copy })), "supabase.permissive-policy").length, 1);
});

test("workspace globs are read from package.json and pnpm-workspace.yaml", () => {
  assert.deepEqual(workspaceGlobs("package.json", '{ "workspaces": ["apps/*", "packages/*"] }'), ["apps/*", "packages/*"]);
  assert.deepEqual(workspaceGlobs("package.json", '{ "workspaces": { "packages": ["web"] } }'), ["web"]);
  assert.equal(workspaceGlobs("package.json", '{ "name": "x" }'), null);
  assert.equal(workspaceGlobs("apps/web/package.json", '{ "workspaces": ["a"] }'), null, "only the root declares workspaces");
  assert.deepEqual(workspaceGlobs("pnpm-workspace.yaml", "packages:\n  - 'apps/*'\n  # tools\n  - \"packages/**\"\n\noverrides:\n  a: b\n"), ["apps/*", "packages/**"]);
});
