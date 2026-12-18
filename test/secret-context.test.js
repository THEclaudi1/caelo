// Secret context (detector fix of 8 Dec 2026, after the precision gate): a provider key is a finding
// only where a running app can read it. The same value in a test, fixture, example, dataset or
// scanner test corpus is a low "secret-shaped value in test data" note that is off by default.
// Both directions are tested: test data is not a finding, and a real key in src/ or config still is.
//
// Every key-shaped value is assembled at runtime from pieces, like test/roast.test.js.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";
import { looksSynthetic, secretFileContext, classifyPublicVar } from "../lib/rules.js";

process.env.GIT_CEILING_DIRECTORIES = tmpdir();
delete process.env.CAELO_CANDIDATE_RULES;

const made = [];
function fixture(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "secret-ctx-"));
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
const ids = (r) => r.findings.filter((f) => f.ruleId.startsWith("secrets.")).map((f) => `${f.ruleId} ${f.file}`).sort();
const ANTHROPIC = j("sk-ant-", "api03-", "Qm7vR2kLw9Xc4Tn8Bp1Hs6Jd3Fg5Zy0Ue7Ia2Ko4");
const OPENAI = j("sk-proj-", "Ab3_dE5-gH7jK9mN1pQ3", "sT5vW7yZ9bC1dF3_hJ5-kM7nP9");
const AWS = j("AKIA", "Q7RZ2LWK9XN4TB8P");
const GITHUB = j("ghp_", "Qm7vR2kLw9Xc4Tn8Bp1Hs6Jd3Fg5Zy0Ue7Ia");
const STRIPE = j("sk_live_", "51H8xWpackedQ7rLkeyR4n9w2Tz6Mb8vC3dEF");
const SLACK = j("xoxb-", "8270153946-", "Qm7vR2kLw9Xc4Tn8Bp1Hs6Jd");

test("a real key in src/ or config is still a finding (recall)", () => {
  const r = scanDir(
    fixture({
      "src/lib/ai.ts": `const anthropic = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY || "${ANTHROPIC}" });\n`,
      "configs/app.json": `{ "openai_key": "${OPENAI}" }\n`,
      "deploy/aws.yml": `aws_access_key_id: ${AWS}\n`,
      "README.md": `Use this token: ${GITHUB}\n`,
    }),
  );
  assert.deepEqual(ids(r), [
    "secrets.anthropic src/lib/ai.ts",
    "secrets.aws-akia deploy/aws.yml",
    "secrets.in-docs README.md",
    "secrets.openai configs/app.json",
  ]);
  for (const f of r.findings.filter((x) => x.ruleId.startsWith("secrets.") && x.ruleId !== "secrets.in-docs")) assert.equal(f.confidence, "confirmed");
});

test("keys in tests, fixtures, examples, docs and datasets are not findings (precision)", () => {
  const key = `const k = "${ANTHROPIC}";\n`;
  const files = {
    "tests/redact.py": `KEY = "${ANTHROPIC}"\n`,
    "src/__tests__/a.ts": key,
    "src/export.test.ts": key,
    "src/export.spec.js": key,
    "fixtures/keys.json": `{ "k": "${OPENAI}" }\n`,
    "testdata/env.txt": `AWS=${AWS}\n`,
    "examples/basic.js": key,
    "docs/setup.md": `token: ${GITHUB}\n`,
    "datasets/leaks.jsonl": `{"text": "${SLACK}"}\n`,
    "gui/tests-web/check.ts": key,
    "src/__snapshots__/a.snap": key,
  };
  const r = scanDir(fixture(files));
  assert.deepEqual(ids(r), [], "no default finding for test data");
  const notes = scanDir(fixture(files), { candidates: ["secrets.test-data"] }).findings;
  assert.equal(notes.length, Object.keys(files).length, "each one is a test-data note when selected");
  for (const n of notes) {
    assert.equal(n.ruleId, "secrets.test-data");
    assert.equal(n.severity, "low");
    assert.equal(n.note, true);
    assert.ok(!JSON.stringify(n).includes(ANTHROPIC.slice(10, 30)), "a note never holds the raw value");
  }
});

test("content context: a scanner test corpus, a leak-test file name, test code outside a test folder", () => {
  const corpus = [ANTHROPIC, OPENAI, AWS, GITHUB, STRIPE, SLACK].map((k) => `{"prompt": "my key is ${k}"}`).join("\n") + "\n";
  const r = scanDir(
    fixture({
      "data/prompts.jsonl": corpus,
      "src/components/security/LeakTry.tsx": `const k = "${OPENAI}";\n`,
      "src/canary.ts": `export const CANARY = "${STRIPE}";\n`,
      "scripts/check-redaction.ts": j(
        'import { test, expect } from "vitest";\n',
        `test("redacts", () => {\n  expect(redact("${ANTHROPIC}")).not.toContain("sk-ant");\n});\n`,
      ),
    }),
  );
  assert.deepEqual(ids(r), []);
  // A real .env with keys of several providers is not a corpus: env files are where live keys sit.
  const env = scanDir(fixture({ ".env": `ANTHROPIC_API_KEY=${ANTHROPIC}\nOPENAI_API_KEY=${OPENAI}\nAWS_ACCESS_KEY_ID=${AWS}\nSTRIPE_SECRET_KEY=${STRIPE}\n` }));
  assert.equal(env.findings.filter((f) => f.ruleId.startsWith("secrets.") && f.ruleId !== "secrets.test-data").length, 4);
});

test("sentinel and synthetic values are test data wherever they sit", () => {
  assert.ok(looksSynthetic(j("sk-ant-", "api03-", "FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE")));
  assert.ok(looksSynthetic(j("sk_live_", "abcdefghijklmnopqrstuvwxyz0123")));
  assert.ok(looksSynthetic(j("ghp_", "000000000000000000000000000000000000")));
  assert.ok(looksSynthetic(j("AKIA", "TESTKEYQ7RZ2LWK9")));
  assert.ok(looksSynthetic(j("xoxb-", "1234567890-", "abcdefghij")));
  for (const real of [ANTHROPIC, OPENAI, AWS, GITHUB, STRIPE, SLACK]) assert.ok(!looksSynthetic(real), real.slice(0, 8));
  const r = scanDir(fixture({ "src/config.ts": `export const k = "${j("sk_live_", "abcdefghijklmnopqrstuvwxyz0123")}";\n` }));
  assert.deepEqual(ids(r), []);
});

test("a format example in prose and a truncated private key are test data; a whole key block is a finding", () => {
  const pem = (lines) => j("-----BEGIN RSA PRIVATE", " KEY-----\n", lines.join("\n"), "\n-----END RSA PRIVATE", " KEY-----\n");
  const body = ["MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun", "VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK", "LxoS2tFczGkPLPgizskuemMghRniWaoLcyehkd3qqGElvW/VDL5AaWTg0nLVkjRo", "9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ0iT9wCS0DRTXu269V264Vf/3jvre"];
  const r = scanDir(
    fixture({
      "deploy/key.pem": pem(body),
      "SETUP.md": `Your key file will look like this:\n\n${pem(["MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun"])}`,
      "GUIDE.md": `Google will generate a key that looks like this:\n\`\`\`\n${j("AIza", "SyBq7vR2kLw9Xc4Tn8Bp1Hs6Jd3Fg5Zy0Ue")}\n\`\`\`\n`,
    }),
  );
  assert.deepEqual(ids(r), ["secrets.private-key deploy/key.pem"]);
});

test("secretFileContext names the reason, and runtime paths have none", () => {
  assert.equal(secretFileContext("src/app.ts", "export const x = 1;\n"), null);
  assert.equal(secretFileContext(".env", ""), null);
  assert.equal(secretFileContext(".env.test", ""), "test env file");
  assert.equal(secretFileContext("docs/leak-test/prompts.jsonl", ""), "test or example path");
  assert.equal(secretFileContext("src/x.ts", "", true), "secret-scanner test corpus (keys of many providers in one file)");
});

test("browser.public-secret-name: public-by-design client keys and server-only files are not findings", () => {
  for (const name of ["NEXT_PUBLIC_STREAM_CHAT_API_KEY", "NEXT_PUBLIC_PADDLE_CLIENT_TOKEN", "NEXT_PUBLIC_TINYMCE_API_KEY", "REACT_APP_GOOGLE_API_KEY"]) {
    assert.equal(classifyPublicVar(name), null, name);
  }
  const sel = { candidates: ["browser.public-secret-name"] };
  const r = scanDir(
    fixture({
      "src/lib/stream.ts": "const k = process.env.NEXT_PUBLIC_STREAM_CHAT_API_KEY;\n",
      "app/api/admin/route.ts": "const p = process.env.NEXT_PUBLIC_ADMIN_PASSWORD;\n",
      "src/utils/supabase/server.ts": "const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n",
      "scripts/sync.js": "const k = process.env.NEXT_PUBLIC_FOOTBALL_DATA_API_KEY;\n",
      "tests/qa.test.ts": "const k = import.meta.env.VITE_GEMINI_API_KEY;\n",
      "lib/security/names.ts": "export const FORBIDDEN = ['NEXT_PUBLIC_OPENAI_API_KEY', 'NEXT_PUBLIC_STRIPE_SECRET_KEY'];\n",
      "api.ts": "interface Env { VITE_API_KEY?: string }\n",
      "vite-env.d.ts": "readonly VITE_OPENAI_API_KEY: string;\n",
      ".env.example": "# VITE_ISP_API_KEY=\n",
    }),
    sel,
  );
  assert.deepEqual(r.findings.filter((f) => f.ruleId === "browser.public-secret-name").map((f) => f.value), []);

  const leak = scanDir(
    fixture({
      "app/ai-cover/page.tsx": "const k = process.env.NEXT_PUBLIC_OPENAI_API_KEY;\n",
      "src/services/n8n.ts": "const k = import.meta.env.VITE_N8N_API_KEY;\n",
      ".env.example": "VITE_ANTHROPIC_API_KEY=\n",
    }),
    sel,
  );
  // A name declared only in an env file reaches no bundle until client code reads it; the read is reported.
  assert.deepEqual(leak.findings.filter((f) => f.ruleId === "browser.public-secret-name").map((f) => f.value).sort(), [
    "NEXT_PUBLIC_OPENAI_API_KEY",
    "VITE_N8N_API_KEY",
  ]);
});

test("browser.public-secret-name: only a live secret read in browser code, not guards, dev values, documented public keys or server modules", () => {
  const sel = { candidates: ["browser.public-secret-name"] };
  const values = (files) => scanDir(fixture(files), sel).findings.filter((f) => f.ruleId === "browser.public-secret-name").map((f) => f.value).sort();
  const E = (n) => `process.env.${n}`;
  const V = (n) => `import.meta.env.${n}`;
  assert.deepEqual(values({
    // A guard that reports the variable as a mistake is not a use.
    "src/lib/check.ts": `if (${E("NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY")}) {\n  errors.push('service role key should not be public');\n}\n`,
    // Development only values and debug or demo names.
    "src/main.ts": `const t = isProd\n  ? ""\n  : ${V("VITE_APPCHECK_DEBUG_TOKEN")};\nconst p = ${V("VITE_DEMO_PASSWORD")};\n`,
    // A whole word: SECRETARY is not SECRET.
    "src/stores/secretary.ts": `const on = ${V("VITE_SECRETARY_PHASE5_HARDENING")} ?? 'true';\n`,
    // The author documents a publishable key.
    "src/lib/genius.ts": `/** Publishable project key. Safe for the browser. */\nexport const K = ${E("NEXT_PUBLIC_GENIUS_PROJECT_KEY")};\n`,
    // A module that imports server-only code never runs in a browser.
    "lib/firebase-admin.ts": `import * as admin from "firebase-admin";\nadmin.initializeApp({ credential: admin.credential.cert({ privateKey: ${E("NEXT_PUBLIC_FIREBASE_PRIVATE_KEY")} }) });\n`,
    // A key of unknown kind used as an OAuth client id or an RTC join token is not sent as a credential.
    "src/env.ts": `export const env = { VITE_DROPBOX_APP_KEY: ${V("VITE_DROPBOX_APP_KEY")} };\n`,
    "src/call.tsx": `const DEFAULT_TOKEN = ${E("NEXT_PUBLIC_AGORA_TOKEN")} || '';\nclient.join(appId, channel, DEFAULT_TOKEN);\n`,
    // Declared only in a Dockerfile: no client code reads it.
    "Dockerfile": "ARG VITE_NEW_RELIC_LICENSE_KEY\n",
  }), []);
  assert.deepEqual(values({
    "src/lib/ai.ts": `const r = await fetch(url, { headers: { Authorization: \`Bearer \${${V("VITE_OPENROUTER_API_KEY")}}\` } });\n`,
    "src/lib/nutrition.ts": `const apiKey = ${E("NEXT_PUBLIC_NUTRITIONIX_API_KEY")};\nawait fetch(u, { headers: { 'x-app-key': apiKey } });\n`,
    "src/lib/edamam.ts": `const appKey = ${E("NEXT_PUBLIC_EDAMAM_API_KEY")};\nawait fetch(\`https://api.edamam.com/x?app_key=\${appKey}\`);\n`,
    "src/lib/admin.ts": `const k = ${E("NEXT_PUBLIC_STRIPE_SECRET_KEY")};\n`,
  }), ["NEXT_PUBLIC_EDAMAM_API_KEY", "NEXT_PUBLIC_NUTRITIONIX_API_KEY", "NEXT_PUBLIC_STRIPE_SECRET_KEY", "VITE_OPENROUTER_API_KEY"]);
});

test("browser.public-secret-name: an API key handed to a client as apiKey is a use; code that also reads server secrets is server code", () => {
  const sel = { candidates: ["browser.public-secret-name"] };
  const values = (files) => scanDir(fixture(files), sel).findings.filter((f) => f.ruleId === "browser.public-secret-name").map((f) => f.value);
  const read = (n) => `import.meta.env.${n}`;
  assert.deepEqual(values({ "src/hooks/useAvatar.ts": `const KEY = ${read("VITE_SIMLI_API_KEY")} || '';\nconst t = await generateSessionToken({ apiKey: KEY, faceId });\n` }), ["VITE_SIMLI_API_KEY"]);
  const upload = (secret) => `const apiKey = process.env.NEXT_PUBLIC_CLOUDINARY_API_KEY;\n${secret}\nform.append('api_key', apiKey);\nawait fetch(url, { method: 'POST', body: form, headers: { 'x-api-key': apiKey } });\n`;
  assert.deepEqual(values({ "src/lib/upload.ts": upload("const apiSecret = process.env.CLOUDINARY_API_SECRET;") }), []);
  assert.deepEqual(values({ "src/lib/upload.ts": upload("") }), ["NEXT_PUBLIC_CLOUDINARY_API_KEY"]);
});
