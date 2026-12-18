// Precision fixes of 9 Dec 2026 for the data-layer rules (Supabase RLS and policies, Firebase rules,
// env files, Google keys). Each cause found while labelling has a vulnerable case that must still be
// reported and a safe twin that must not be.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir as scanDefault } from "../lib/scan.js";
import { DOWNGRADED_RULES } from "../lib/candidate-rules.js";
// The Supabase policy rules were downgraded by the fresh-3 gate (9 Dec 2026); these tests select them
// so their detection logic stays covered. Default behaviour is tested in test/precision-gate.test.js.
const scanDir = (dir, opts = {}) => scanDefault(dir, { candidates: DOWNGRADED_RULES, ...opts });
import { readEnv, scanContent } from "../lib/rules.js";

process.env.GIT_CEILING_DIRECTORIES = tmpdir();
delete process.env.CAELO_CANDIDATE_RULES;

const made = [];
function fixture(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "data-rules-"));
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
const byRule = (r, id) => r.findings.filter((f) => f.ruleId === id);

// A browser app holding the anon key: every public table without RLS is open to it.
const BROWSER_CLIENT = {
  "src/supabase.js": lines(
    'import { createClient } from "@supabase/supabase-js";',
    "export const sb = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_ANON_KEY);",
  ),
};
// Supabase used only by a server, with the service key.
const SERVER_CLIENT = {
  "package.json": '{ "dependencies": { "@supabase/supabase-js": "^2.0.0" } }\n',
  "server/db.js": lines(
    'import { createClient } from "@supabase/supabase-js";',
    "export const sb = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);",
  ),
};

// ---- supabase.rls-not-enabled ----------------------------------------------------------------------

test("RLS enabled in a file that sorts before the CREATE TABLE file still counts", () => {
  const create = "create table public.documents (id uuid primary key, user_id uuid, body text);\n";
  const safe = scanDir(fixture({ ...BROWSER_CLIENT, "rls.sql": "alter table public.documents enable row level security;\n", "schema.sql": create }));
  assert.deepEqual(byRule(safe, "supabase.rls-not-enabled"), []);
  const vuln = scanDir(fixture({ ...BROWSER_CLIENT, "rls.sql": "alter table public.other enable row level security;\n", "schema.sql": create }));
  assert.equal(byRule(vuln, "supabase.rls-not-enabled").length, 1);
});

test("RLS enabled outside the supabase folder (a root schema file) counts for the same table", () => {
  const files = { ...BROWSER_CLIENT, "supabase/finance.sql": "create table finance_periods (id int);\n" };
  assert.equal(byRule(scanDir(fixture(files)), "supabase.rls-not-enabled").length, 1);
  files["finance-schema.sql"] = "create table finance_periods (id int);\nalter table finance_periods enable row level security;\n";
  assert.deepEqual(byRule(scanDir(fixture(files)), "supabase.rls-not-enabled"), []);
});

test("a later migration that enables RLS in a loop over named tables covers them, and only them", () => {
  const loop = lines(
    "do $$ declare t text; tables text[] := array['orders', 'cooks']; begin",
    "  foreach t in array tables loop",
    "    execute format('alter table %I enable row level security', t);",
    "  end loop;",
    "end $$;",
  );
  const r = scanDir(fixture({
    ...BROWSER_CLIENT,
    "supabase/migrations/0001_init.sql": "create table orders (id int);\n",
    "supabase/migrations/0019_cooks.sql": "create table cooks (id int);\ncreate table payouts (id int);\n",
    "supabase/migrations/0039_tenancy.sql": loop,
  }));
  const found = byRule(r, "supabase.rls-not-enabled");
  assert.equal(found.length, 1);
  assert.match(found[0].value, /payouts/);
  assert.doesNotMatch(found[0].value, /cooks|orders/);
});

test("a loop over the catalog enables RLS on every table created so far", () => {
  const r = scanDir(fixture({
    ...BROWSER_CLIENT,
    "supabase/migrations/1.sql": "create table a (id int);\ncreate table b (id int);\n",
    "supabase/migrations/2.sql": "do $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop execute format('alter table %I enable row level security', r.tablename); end loop; end $$;\n",
  }));
  assert.deepEqual(byRule(r, "supabase.rls-not-enabled"), []);
});

test("archived, vendored and context-only SQL is not the live schema", () => {
  const create = "create table legal_hold (id int, note text);\n";
  for (const rel of ["supabase/migrations_archive/037.sql", "supabase/legacy/037.sql", ".claude/skills/db/migrations/1.sql"]) {
    assert.deepEqual(byRule(scanDir(fixture({ ...BROWSER_CLIENT, [rel]: create })), "supabase.rls-not-enabled"), [], rel);
  }
  const dump = "-- WARNING: This schema is for context only and is not meant to be run.\n" + create;
  assert.deepEqual(byRule(scanDir(fixture({ ...BROWSER_CLIENT, "supabase/migrations/current.sql": dump })), "supabase.rls-not-enabled"), []);
  assert.equal(byRule(scanDir(fixture({ ...BROWSER_CLIENT, "supabase/migrations/037.sql": create })), "supabase.rls-not-enabled").length, 1);
});

test("an anon key behind a public prefix reaches the browser whatever the variable is called", () => {
  const files = {
    "src/supabase.js": lines(
      'import { createClient } from "@supabase/supabase-js";',
      "export const sb = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_KEY);",
    ),
    "supabase/migrations/1.sql": "create table notes (id int, user_id uuid);\n",
  };
  assert.equal(byRule(scanDir(fixture(files)), "supabase.rls-not-enabled").length, 1);
});

// ---- supabase.permissive-policy and supabase.public-read-policy --------------------------------------

test("a later loop that drops a named policy on listed tables retires it", () => {
  const init = lines(
    "create table customers (id int, email text, phone text);",
    "alter table customers enable row level security;",
    'create policy "public read" on customers for select using (true);',
  );
  const drop = "do $$ declare t text; begin foreach t in array array['customers'] loop execute format('drop policy if exists \"public read\" on %I', t); end loop; end $$;\n";
  const vuln = scanDir(fixture({ ...BROWSER_CLIENT, "supabase/migrations/1.sql": init }));
  assert.equal(byRule(vuln, "supabase.public-read-policy").length, 1);
  const safe = scanDir(fixture({ ...BROWSER_CLIENT, "supabase/migrations/1.sql": init, "supabase/migrations/2.sql": drop }));
  assert.deepEqual(byRule(safe, "supabase.public-read-policy"), []);
});

test("a loop over pg_policies that drops every policy retires the open ones", () => {
  const init = "create table jobs (id int);\nalter table jobs enable row level security;\ncreate policy p on jobs for all using (true);\n";
  const drop = "do $$ declare r record; begin for r in select policyname, tablename from pg_policies where schemaname = 'public' loop execute format('drop policy %I on %I', r.policyname, r.tablename); end loop; end $$;\n";
  assert.equal(byRule(scanDir(fixture({ ...BROWSER_CLIENT, "supabase/migrations/1.sql": init })), "supabase.permissive-policy").length, 1);
  assert.deepEqual(byRule(scanDir(fixture({ ...BROWSER_CLIENT, "supabase/migrations/1.sql": init, "supabase/migrations/2.sql": drop })), "supabase.permissive-policy"), []);
});

test("server-only Supabase: a default-role true policy reaches no visitor; an explicit anon one still counts", () => {
  const policy = "create table backups (id int);\nalter table backups enable row level security;\ncreate policy p on backups for update using (true);\n";
  assert.deepEqual(byRule(scanDir(fixture({ ...SERVER_CLIENT, "supabase/schema.sql": policy })), "supabase.permissive-policy"), []);
  assert.equal(byRule(scanDir(fixture({ ...BROWSER_CLIENT, "supabase/schema.sql": policy })), "supabase.permissive-policy").length, 1);
  const anon = "create table bottles (id int);\nalter table bottles enable row level security;\ncreate policy p on bottles for all to anon using (true) with check (true);\n";
  assert.equal(byRule(scanDir(fixture({ ...SERVER_CLIENT, "supabase/schema.sql": anon })), "supabase.permissive-policy").length, 1);
});

test("a schema ported off Supabase (auth.uid() only, no Supabase anywhere) is plain Postgres", () => {
  const sql = lines(
    "create table messages (id int, user_id text);",
    "alter table messages enable row level security;",
    "create policy own on messages for select using (user_id = auth.uid()::text);",
    "create policy service_all on messages for all using (true) with check (true);",
  );
  assert.deepEqual(byRule(scanDir(fixture({ "database/schema.sql": sql })), "supabase.permissive-policy"), []);
});

test("signed-in read of a directory is fine; signed-in read of contact details is not", () => {
  const make = (cols) => ({
    ...BROWSER_CLIENT,
    "supabase/schema.sql": `create table profiles (id uuid, user_id uuid, ${cols});\nalter table profiles enable row level security;\ncreate policy r on profiles for select to authenticated using (true);\n`,
  });
  assert.deepEqual(byRule(scanDir(fixture(make("nickname text"))), "supabase.public-read-policy"), []);
  assert.equal(byRule(scanDir(fixture(make("nickname text, email text"))), "supabase.public-read-policy").length, 1);
});

test("anonymous insert into an intake table (tickets, clicks, events) is intended; into an audit log it is not", () => {
  const make = (table) => ({
    ...BROWSER_CLIENT,
    "supabase/schema.sql": `create table ${table} (id int, body text);\nalter table ${table} enable row level security;\ncreate policy i on ${table} for insert with check (true);\n`,
  });
  for (const t of ["support_tickets", "affiliate_clicks", "funnel_events", "complaints"]) {
    assert.deepEqual(byRule(scanDir(fixture(make(t))), "supabase.permissive-policy"), [], t);
  }
  assert.equal(byRule(scanDir(fixture(make("audit_log"))), "supabase.permissive-policy").length, 1);
});

test("token counts and limits are not credentials; a token column is", () => {
  const make = (cols) => ({
    ...BROWSER_CLIENT,
    "supabase/schema.sql": `create table subscription_plans (id int, ${cols});\nalter table subscription_plans enable row level security;\ncreate policy r on subscription_plans for select using (true);\n`,
  });
  assert.deepEqual(byRule(scanDir(fixture(make("monthly_token_limit bigint, input_tokens int"))), "supabase.public-read-policy"), []);
  assert.equal(byRule(scanDir(fixture(make("access_token text"))), "supabase.public-read-policy").length, 1);
});

// ---- firebase.open-rule ----------------------------------------------------------------------------

const rules = (body) => `rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n${body}\n  }\n}\n`;

test("Firebase test-mode rule (open until a date) is reported", () => {
  const f = scanContent("firestore.rules", rules("    match /{document=**} {\n      allow read, write: if request.time < timestamp.date(2027, 6, 1);\n    }"));
  assert.equal(f.length, 1);
  assert.equal(f[0].ruleId, "firebase.open-rule");
  assert.equal(f[0].severity, "critical");
  assert.match(f[0].why, /test-mode/);
});

test("Firebase get-only rule (read one document by its id) is not reported; list and read are", () => {
  assert.deepEqual(scanContent("firestore.rules", rules("    match /invitations/{id} {\n      allow get: if true;\n      allow list: if request.auth != null;\n    }")), []);
  const owned = "\n      allow update: if request.auth.uid == resource.data.ownerId;";
  assert.equal(scanContent("firestore.rules", rules(`    match /invitations/{id} {\n      allow list: if true;${owned}\n    }`)).length, 1);
  assert.equal(scanContent("firestore.rules", rules(`    match /invitations/{id} {\n      allow read: if true;${owned}\n    }`)).length, 1);
});

test("Firebase rules quoted in docs or used by CI and test projects are not deployed rules", () => {
  const open = rules("    match /{document=**} {\n      allow read, write: if true;\n    }");
  for (const rel of ["README.md", "skills/firebase/SKILL.md", ".github/workflows/scripts/firestore.rules", "test/firestore.rules"]) {
    assert.deepEqual(scanContent(rel, open), [], rel);
  }
  assert.deepEqual(scanContent(".github/workflows/scripts/database.rules.json", '{ "rules": { ".read": true, ".write": true } }'), []);
  assert.equal(scanContent("firestore.rules", open).length, 1);
  assert.equal(scanContent("database.rules.json", '{ "rules": { ".read": true, ".write": true } }').length, 2);
});

// ---- Google keys -----------------------------------------------------------------------------------

const MAPS_KEY = j("AIza", "gHKN-39CtG9Nj4xVcp4Ox4EEffUzauD8l-1");

test("a Google key passed to a browser maps component is the public-by-design note", () => {
  const tsx = lines(
    'import { APIProvider, Map } from "@vis.gl/react-google-maps";',
    `export const StoreMap = () => <APIProvider apiKey="${MAPS_KEY}"><Map /></APIProvider>;`,
  );
  assert.deepEqual(scanContent("src/components/StoreMap.tsx", tsx).map((f) => f.ruleId), ["secrets.public-key"]);
  // The same key in server code calling Gemini is still a secret.
  const py = `import google.generativeai as genai\ngenai.configure(api_key="${MAPS_KEY}")\n`;
  assert.deepEqual(scanContent("server.py", py).map((f) => f.ruleId), ["secrets.google-api"]);
});

// ---- env files -------------------------------------------------------------------------------------

test("filler values and docker service hostnames are not live secrets", () => {
  const filler = readEnv("AUTH_SECRET='some44charactersstringsome44charactersstring'\n");
  assert.deepEqual(filler.liveSecretNames, []);
  // A trailing comment after the closing quote is not part of the value.
  assert.deepEqual(readEnv("AUTH_SECRET='some44charactersstringsome44charactersstring' # session key\n").liveSecretNames, []);
  assert.deepEqual(readEnv('AUTH_SECRET="Zq8rT2vLp9xKw4Hm7Ns1" # session key\n').liveSecretNames, ["AUTH_SECRET"]);
  assert.deepEqual(readEnv("PG_CONN=postgresql://user:hunter2pass@pgvector:5432/db\n").liveSecretNames, []);
  assert.deepEqual(readEnv("PG_CONN=postgresql://user:Zq8rT2vLp9xK@db.acmecorp-prod.net:5432/db\n").liveSecretNames, ["PG_CONN"]);
});

test("env.not-ignored skips fixture folders and files that say their values are fake", () => {
  const live = j("OPENAI_API_KEY=", "sk-proj-", "Qm7Tz2Lw9Xc4Vb8Nk3Rp6Hs1Jd5Fg0Ay2Ue7Io4Pq9Wt3Zx", "\n");
  assert.equal(byRule(scanDir(fixture({ ".env": live })), "env.not-ignored").length, 1);
  assert.deepEqual(byRule(scanDir(fixture({ "testing/fixtures/insecure/.env": live })), "env.not-ignored"), []);
  assert.deepEqual(byRule(scanDir(fixture({ ".env": "# Fake values only, for the scanner demo.\n" + live })), "env.not-ignored"), []);
});

test("env.committed: a tracked env file with only public values is a note, not a finding", (t) => {
  if (spawnSync("git", ["--version"]).status !== 0) return t.skip("git not available");
  const dir = fixture({ ".env.development": "NEXT_PUBLIC_APP_NAME=Acme\nNEXT_PUBLIC_API_BASE=http://localhost:4000\nPORT=3000\n" });
  const git = (...a) => assert.equal(spawnSync("git", a, { cwd: dir }).status, 0, a.join(" "));
  git("init", "-q");
  git("add", "-f", ".env.development");
  const r = scanDir(dir);
  assert.deepEqual(byRule(r, "env.committed"), []);
  assert.ok(r.notes.some((n) => /\.env\.development/.test(n) && /only public-looking values/.test(n)), r.notes.join(" | "));
  writeFileSync(path.join(dir, ".env.development"), "NEXT_PUBLIC_APP_NAME=Acme\nAUTH_SECRET=Zq8rT2vLp9xKw4Hm7Ns1\n");
  git("add", "-f", ".env.development");
  assert.equal(byRule(scanDir(dir), "env.committed").length, 1);
});
