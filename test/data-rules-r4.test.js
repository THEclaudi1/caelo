// Precision round 4 of 10 Dec 2026 for the Supabase rules, from the fresh-4 blind labels: the anon key
// only reaches a browser when the module that builds the client is pulled into a bundle. A helper that
// only API routes import (directly or through a repository and a barrel), a helper only dead code
// imports, and an admin client built from the service-role key ship no key. Each cause has a case that
// must stop firing and a realistic twin that must still fire.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir as scanDefault } from "../lib/scan.js";
import { DOWNGRADED_RULES } from "../lib/candidate-rules.js";

const scanDir = (dir, opts = {}) => scanDefault(dir, { candidates: DOWNGRADED_RULES, ...opts });
process.env.GIT_CEILING_DIRECTORIES = tmpdir();
delete process.env.CAELO_CANDIDATE_RULES;

const made = [];
function fixture(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "data-rules-r4-"));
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
const hits = (files, rule) => scanDir(fixture(files)).findings.filter((f) => f.ruleId === rule);

const SCHEMA = {
  "supabase/migrations/001_init.sql":
    "create table notes (id uuid primary key, user_id uuid, body text);\n" +
    "create table projects (id uuid primary key, owner_id uuid, name text);\n" +
    "alter table projects enable row level security;\n" +
    'create policy "projects all" on projects for all using (true) with check (true);\n',
};
const ANON_CLIENT =
  'import { createClient } from "@supabase/supabase-js";\n' +
  "export function getSupabaseClient() {\n  return createClient(process.env.NEXT_PUBLIC_SUPABASE_URL, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY);\n}\n";
const REPO = 'import { getSupabaseClient } from "@/lib/supabase/client";\nexport async function listNotes() {\n  return getSupabaseClient().from("notes").select("*");\n}\n';
const BARREL = 'export * from "./notes";\n';
const ROUTE = 'import { listNotes } from "@/lib/db";\nexport async function GET() {\n  return Response.json(await listNotes());\n}\n';
const PAGE = '"use client";\nimport { listNotes } from "@/lib/db";\nexport default function Page() {\n  listNotes();\n  return null;\n}\n';

// ---- A client module only server code imports ---------------------------------------------------

test("an anon client reached only from an API route through a repository and a barrel ships no key", () => {
  const serverOnly = { ...SCHEMA, "src/lib/supabase/client.ts": ANON_CLIENT, "src/lib/db/notes.ts": REPO, "src/lib/db/index.ts": BARREL, "src/app/api/notes/route.ts": ROUTE };
  assert.deepEqual(hits(serverOnly, "supabase.rls-not-enabled"), []);
  assert.deepEqual(hits(serverOnly, "supabase.permissive-policy"), []);
  // Twin: a client page imports the same repository, so the anon client is in the browser bundle.
  const twin = { ...serverOnly, "src/app/notes/page.tsx": PAGE };
  assert.equal(hits(twin, "supabase.rls-not-enabled").length, 1);
  assert.equal(hits(twin, "supabase.permissive-policy").length, 1);
});

test("an anon client imported only by a script or by a helper nothing imports ships no key", () => {
  const script = 'import { getSupabaseClient } from "../src/lib/supabase/client";\ngetSupabaseClient().from("notes").insert({ body: "x" });\n';
  const viaScript = { ...SCHEMA, "src/lib/supabase/client.ts": ANON_CLIENT, "scripts/seed.ts": script };
  assert.deepEqual(hits(viaScript, "supabase.rls-not-enabled"), []);
  // A repository module nothing imports is dead code; the route beside it imports something else.
  const dead = { ...SCHEMA, "src/lib/supabase/client.ts": ANON_CLIENT, "src/lib/db/notes.ts": REPO, "src/lib/other.ts": "export const listNotes = async () => [];\n" };
  assert.deepEqual(hits({ ...dead, "src/app/api/notes/route.ts": ROUTE.replace("@/lib/db", "@/lib/other") }, "supabase.rls-not-enabled"), []);
  // Twin: a component the page renders imports the client helper itself.
  const component = 'import { getSupabaseClient } from "@/lib/supabase/client";\nexport function Notes() {\n  getSupabaseClient().from("notes").select("*");\n  return null;\n}\n';
  const page = 'import { Notes } from "@/components/Notes";\nexport default function Page() {\n  return Notes();\n}\n';
  const twin = { ...viaScript, "src/components/Notes.tsx": component, "src/app/page.tsx": page };
  assert.equal(hits(twin, "supabase.rls-not-enabled").length, 1);
});

// ---- An admin client and a public env line --------------------------------------------------------

test("a service-role client outside a server folder does not ship the anon key from an env example", () => {
  const admin =
    'import { createClient } from "@supabase/supabase-js";\n' +
    "export function getAdmin() {\n  return createClient(process.env.NEXT_PUBLIC_SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY, { auth: { persistSession: false } });\n}\n";
  const env = "NEXT_PUBLIC_SUPABASE_URL=\nNEXT_PUBLIC_SUPABASE_ANON_KEY=\nSUPABASE_SERVICE_ROLE_KEY=\n";
  const files = { ...SCHEMA, ".env.example": env, "lib/store/supabase.ts": admin };
  assert.deepEqual(hits(files, "supabase.rls-not-enabled"), []);
  // Twin: the same module builds its client from the public anon key read through a variable.
  const anon = admin.replace("process.env.SUPABASE_SERVICE_ROLE_KEY, { auth: { persistSession: false } }", "key").replace("export function getAdmin() {", "const key = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;\nexport function getAdmin() {");
  assert.equal(hits({ ...files, "lib/store/supabase.ts": anon }, "supabase.rls-not-enabled").length, 1);
});
