// Decisions of the 8 Dec 2026 precision gate (ops/reports/caelo-precision-gate-2026-12-08.md): a
// candidate rule that passed runs in every scan as an ordinary finding; a shipped rule that failed is
// off by default, still selectable, and then reported as a candidate.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";
import { CANDIDATE_RULES, DEFAULT_RULES, DOWNGRADED_RULES, candidateSelection } from "../lib/candidate-rules.js";

process.env.GIT_CEILING_DIRECTORIES = tmpdir();
delete process.env.CAELO_CANDIDATE_RULES;

const made = [];
function fixture(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "gate-"));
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
const ids = (r) => r.findings.map((f) => f.ruleId);
const FAKE_STRIPE = j("sk_live_", "51H8xWpackedQ7rLkeyR4n9w2Tz6Mb8vC3dEF");
const FAKE_SB_SECRET = j("sb_secret_", "9aZ2bQ7xK1mN4pR8sT6uV3wY5cD0eF1gH");
const OPENAI_ROUTE = lines(
  'import OpenAI from "openai";',
  "const openai = new OpenAI();",
  "export async function POST(req) {",
  "  const { prompt } = await req.json();",
  j("  const c = await openai.chat.", 'completions.create({ model: "gpt-5-mini", messages: [{ role: "user", content: prompt }] });'),
  "  return Response.json({ text: c.choices[0].message.content });",
  "}",
);

test("the gate lists are consistent: passed rules are not candidates, downgraded rules are selectable", () => {
  // Fresh-5 gate (10 Dec 2026, 300 unseen repos, 80% bar).
  assert.deepEqual([...DEFAULT_RULES], ["ai-reliability.no-timeout", "ai-spend.no-rate-limit"]);
  for (const id of DEFAULT_RULES) assert.ok(!CANDIDATE_RULES.includes(id), id);
  for (const id of DOWNGRADED_RULES) assert.ok(CANDIDATE_RULES.includes(id), id);
  assert.deepEqual([...DOWNGRADED_RULES], ["ai-spend.no-usage-cap", "supabase.permissive-policy", "supabase.public-read-policy", "ai-spend.unauthenticated-route", "firebase.open-rule", "browser.public-secret-name", "browser.next-config-env"]);
  assert.ok(candidateSelection("secrets").has("secrets.test-data"), "a family prefix selects the off-by-default notes");
});

test("rules that passed the fresh-5 gate run by default as ordinary findings", () => {
  const r = scanDir(fixture({ "app/api/chat/route.ts": OPENAI_ROUTE }));
  for (const id of ["ai-reliability.no-timeout", "ai-spend.no-rate-limit"]) {
    const [f] = r.findings.filter((x) => x.ruleId === id);
    assert.ok(f, `${id} is on by default`);
    assert.equal(f.candidate, undefined);
  }
});

test("a downgraded rule is silent by default, and reported as a candidate when selected", () => {
  const files = { "app/api/chat/route.ts": OPENAI_ROUTE };
  assert.ok(!ids(scanDir(fixture(files))).includes("ai-spend.unauthenticated-route"), "downgraded rule is off by default");
  const picked = scanDir(fixture(files), { candidates: ["ai-spend.unauthenticated-route"] });
  const [f] = picked.findings.filter((x) => x.ruleId === "ai-spend.unauthenticated-route");
  assert.ok(f, "selected downgraded rule fires");
  assert.equal(f.candidate, true);
});

test("the secret rules fixed on 8 Dec 2026 run by default again, as ordinary findings", () => {
  const files = { "src/pay.js": `const k = "${FAKE_STRIPE}";
`, "src/admin.js": `const s = "${FAKE_SB_SECRET}";
` };
  const r = scanDir(fixture(files));
  for (const id of ["secrets.stripe-secret", "secrets.supabase-secret"]) {
    const f = r.findings.find((x) => x.ruleId === id);
    assert.ok(f, id);
    assert.equal(f.candidate, undefined);
  }
});

test("env.not-ignored runs by default for a live-looking secret, not for placeholders", () => {
  const live = scanDir(fixture({ ".env": `STRIPE_SECRET_KEY=${FAKE_STRIPE}
` }));
  const f = live.findings.find((x) => x.ruleId === "env.not-ignored");
  assert.ok(f, "on by default");
  assert.equal(f.confidence, "needs_review");
  assert.equal(f.candidate, undefined);
  const placeholder = scanDir(fixture({ ".env": "STRIPE_SECRET_KEY=sk_live_your_key_here\nNEXT_PUBLIC_SITE_URL=http://localhost:3000\n" }));
  assert.ok(!ids(placeholder).includes("env.not-ignored"));
});
