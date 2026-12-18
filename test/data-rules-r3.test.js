// Precision round 3 of 9 Dec 2026 for the Supabase policy rules, from the fresh-3 blind labels:
// bundled migration copies replayed in version order, a catalog loop that drops one table's policies,
// write-only intake tables, and public-read tables judged from their columns. Each cause has a case
// that must stop firing and a realistic twin that must still fire.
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
  const dir = mkdtempSync(path.join(tmpdir(), "data-rules-r3-"));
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
const byRule = (r, id) => r.findings.filter((f) => f.ruleId === id);
const BROWSER_CLIENT = {
  "src/lib/supabase.ts":
    'import { createClient } from "@supabase/supabase-js";\nexport const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY);\n',
};
const hits = (files, rule) => byRule(scanDir(fixture({ ...BROWSER_CLIENT, ...files })), rule);
const M = "supabase/migrations/";

// ---- Bundled copies of migrations ----------------------------------------------------------------

test("a bundle of migrations 123-134 replays before a later migration that rescopes its policy", () => {
  const create = "create table links (id int, user_id uuid);\nalter table links enable row level security;\ncreate policy \"Service manages links\" on links for all using (true);\n";
  const review = 'drop policy if exists "Service manages links" on public.links;\ncreate policy links_service on public.links for all to service_role using (true);\n';
  const safe = { [`${M}128_links.sql`]: create, [`${M}346_review.sql`]: review, [`${M}combined_123_134.sql`]: create };
  assert.deepEqual(hits(safe, "supabase.permissive-policy"), []);
  // The bundle holds a policy no later migration touches: still reported, at the bundle.
  const twin = { [`${M}128_links.sql`]: "select 1;\n", [`${M}346_review.sql`]: "select 1;\n", [`${M}combined_123_134.sql`]: create };
  const h = hits(twin, "supabase.permissive-policy");
  assert.equal(h.length, 1);
  assert.equal(h[0].file, `${M}combined_123_134.sql`);
  // A bundle up to the newest migration still replays last.
  const last = hits({ [`${M}022_notes.sql`]: create, [`${M}combined_017_to_022.sql`]: create }, "supabase.permissive-policy");
  assert.equal(last.length, 1);
  assert.equal(last[0].file, `${M}combined_017_to_022.sql`);
});

// ---- A catalog loop that drops one table's policies ------------------------------------------------

test("a pg_policies loop dropping the insert policies of one named table retires them", () => {
  const init = "create table price_logs (id int, user_id uuid);\nalter table price_logs enable row level security;\ncreate policy \"Anyone can insert logs\" on public.price_logs for insert with check (true);\n";
  const drop = "do $$ declare p record; begin\n  for p in select policyname from pg_policies where schemaname='public' and tablename='price_logs' and cmd='INSERT'\n  loop execute format('DROP POLICY %I ON public.price_logs', p.policyname); end loop;\nend $$;\n";
  assert.equal(hits({ [`${M}1_init.sql`]: init }, "supabase.permissive-policy").length, 1);
  assert.deepEqual(hits({ [`${M}1_init.sql`]: init, [`${M}2_drop.sql`]: drop }, "supabase.permissive-policy"), []);
  // The same loop for update policies leaves the open insert in place.
  const other = drop.replace("cmd='INSERT'", "cmd='UPDATE'");
  assert.equal(hits({ [`${M}1_init.sql`]: init, [`${M}2_drop.sql`]: other }, "supabase.permissive-policy").length, 1);
});

// ---- Write-only intake tables ---------------------------------------------------------------------

test("anonymous insert into an intake table whose rows nobody can read back is not reported", () => {
  for (const t of ["csp_violations", "visitor_tracking", "search_logs", "page_views", "token_purchase_requests"]) {
    const sql = `create table ${t} (id int, data jsonb);\nalter table ${t} enable row level security;\ncreate policy "anon insert" on ${t} for insert to anon, authenticated with check (true);\ncreate policy "admin read" on ${t} for select using (is_admin());\n`;
    assert.deepEqual(hits({ [`${M}1.sql`]: sql }, "supabase.permissive-policy"), [], t);
  }
});

test("open insert is still reported when the intake table is also readable, or is not intake", () => {
  const readable = "create table search_logs (id int, query text);\nalter table search_logs enable row level security;\ncreate policy i on search_logs for insert with check (true);\ncreate policy r on search_logs for select using (true);\n";
  assert.equal(hits({ [`${M}1.sql`]: readable }, "supabase.permissive-policy").length, 1);
  const audit = "create table audit_logs (id int);\nalter table audit_logs enable row level security;\ncreate policy i on audit_logs for insert with check (true);\n";
  assert.equal(hits({ [`${M}1.sql`]: audit }, "supabase.permissive-policy").length, 1);
  // Open update on an intake table is never intended.
  const upd = "create table csp_violations (id int);\nalter table csp_violations enable row level security;\ncreate policy u on csp_violations for update using (true);\n";
  assert.equal(hits({ [`${M}1.sql`]: upd }, "supabase.permissive-policy").length, 1);
});

// ---- Public read judged from columns --------------------------------------------------------------

const readAll = (table, cols, to = "") =>
  `create table ${table} (${cols});\nalter table ${table} enable row level security;\ncreate policy r on ${table} for select ${to}using (true);\n`;

test("public read of reference data whose columns only sound sensitive is not reported", () => {
  const cases = [
    readAll("provider_models", "id int, name text, input_price_per_token numeric, output_price_per_token numeric"),
    readAll("carousel_config", "id int, visible_mobile boolean, position int"),
    readAll("party_expense", "id int, amount numeric, payment_date date"),
    readAll("spot_diagnoses", "id int, title text, diagnosis text, explanation text"),
    readAll("worker_health_scores", "worker text primary key, health_score int, updated_at timestamptz", "to authenticated "),
    readAll("review_helpful_votes", "id int, review_id int, user_id uuid"),
  ];
  for (const sql of cases) assert.deepEqual(hits({ [`${M}1.sql`]: sql }, "supabase.public-read-policy"), [], sql.split("\n")[0]);
});

test("public read of personal data is still reported", () => {
  const cases = [
    readAll("profiles", "id uuid, email text, wallet_balance numeric"),
    readAll("contacts", "id int, mobile text"),
    readAll("payments", "id int, user_id uuid, amount numeric, payment_date date"),
    readAll("patient_notes", "id int, patient_id int, diagnosis text"),
    readAll("health_records", "id int, user_id uuid, notes text", "to authenticated "),
    readAll("api_clients", "id int, access_token text"),
    readAll("orders", "id int, total numeric"),
  ];
  for (const sql of cases) assert.equal(hits({ [`${M}1.sql`]: sql }, "supabase.public-read-policy").length, 1, sql.split("\n")[0]);
});
