// browser.next-config-env: Next.js inlines every entry of next.config `env` into client code, prefix or not.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";

process.env.GIT_CEILING_DIRECTORIES = tmpdir();
delete process.env.CAELO_CANDIDATE_RULES;
const R = "browser.next-config-env";
const sel = { candidates: [R] };
const made = [];
function fixture(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "nce-"));
  made.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, content);
  }
  return dir;
}
test.after(() => { for (const d of made) rmSync(d, { recursive: true, force: true }); });
const values = (files, opts = sel) => scanDir(fixture(files), opts).findings.filter((f) => f.ruleId === R).map((f) => f.value).sort();

test("next.config env: secret-named and server-only entries are reported, with or without process.env", () => {
  const config = [
    "/** @type {import('next').NextConfig} */",
    "module.exports = {",
    "  reactStrictMode: true,",
    "  env: {",
    "    OPENAI_API_KEY: process.env.OPENAI_API_KEY,",
    "    aiKey: process.env.ANTHROPIC_API_KEY,",
    "    'STRIPE_SECRET': process.env.STRIPE_SECRET,",
    "    SITE_NAME: 'Acme',",
    "    NEXT_PUBLIC_POSTHOG_KEY: process.env.NEXT_PUBLIC_POSTHOG_KEY,",
    "    SUPABASE_ANON_KEY: process.env.SUPABASE_ANON_KEY,",
    "  },",
    "};",
  ].join("\n");
  assert.deepEqual(values({ "next.config.js": config }), ["OPENAI_API_KEY", "STRIPE_SECRET", "aiKey"]);
  const f = scanDir(fixture({ "next.config.mjs": config.replace("module.exports =", "export default") }), sel).findings.find((x) => x.value === "OPENAI_API_KEY");
  assert.equal(f.line, 5);
  assert.equal(f.severity, "high");
  assert.match(f.why, /prefix or not/);
});

test("next.config env: off by default, quiet outside next.config, in comments and without an env block", () => {
  const leak = "module.exports = { env: { OPENAI_API_KEY: process.env.OPENAI_API_KEY } };\n";
  assert.deepEqual(values({ "next.config.js": leak }, {}), [], "off until selected");
  assert.deepEqual(values({ "vite.config.js": leak, "docs/next.config.js.md": leak }), []);
  assert.deepEqual(values({ "next.config.ts": "// env: { OPENAI_API_KEY: process.env.OPENAI_API_KEY }\nexport default { images: { domains: ['a.b'] } };\n" }), []);
  assert.deepEqual(values({ "next.config.js": "module.exports = { serverRuntimeConfig: { OPENAI_API_KEY: process.env.OPENAI_API_KEY } };\n" }), [], "server runtime config stays on the server");
});
