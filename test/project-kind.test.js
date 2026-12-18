// Project kind (round-3 fix, 9 Dec 2026): reviewers mark server-risk warnings false in code that is not a
// deployed product: archived or backup copies, numbered teaching labs, talk demos, and local-only tools.
// Every "goes quiet" case has a realistic twin that must still fire. Code is assembled at runtime.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";
import { isArchivedPath } from "../lib/project-kind.js";

process.env.GIT_CEILING_DIRECTORIES = tmpdir();
delete process.env.CAELO_CANDIDATE_RULES;

const made = [];
function fixture(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "project-kind-"));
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
const ENV = j("process", ".env.");
const OPENAI_CALL = j("openai.chat.", "completions.create");
const UNAUTH = "ai-spend.unauthenticated-route";
const NT = "ai-reliability.no-timeout";
const files = (files, id) => scanDir(fixture(files), { candidates: true }).findings.filter((f) => f.ruleId === id).map((f) => f.file).sort();

// A public Next.js route that calls OpenAI with the app's key and no timeout.
const route = lines(
  'import OpenAI from "openai";',
  j("const openai = new OpenAI({ apiKey: ", ENV, "OPENAI_API_KEY });"),
  "export async function POST(req) {",
  "  const { prompt } = await req.json();",
  j("  const r = await ", OPENAI_CALL, '({ model: "gpt-5-mini", messages: [{ role: "user", content: prompt }] });'),
  "  return Response.json(r.choices[0].message);",
  "}",
);
// A command-line helper that calls OpenAI with no timeout.
const cliHelper = lines(
  'import OpenAI from "openai";',
  j("const openai = new OpenAI({ apiKey: ", ENV, "OPENAI_API_KEY });"),
  "export async function improve(prompt) {",
  j("  const r = await ", OPENAI_CALL, '({ model: "gpt-5-mini", messages: [{ role: "user", content: prompt }] });'),
  "  return r.choices[0].message.content;",
  "}",
);
const SERVER_DOCKERFILE = lines("FROM node:22-alpine", "COPY . .", "RUN npm ci && npm run build", "EXPOSE 3000", 'CMD ["npm", "start"]');

test("archived and backup paths are recognised; feature routes named archive are not", () => {
  for (const p of ["archive/chat.ts", "supabase/functions_archive/obsolete_20251029/index.ts", "legacy/server.py", "backups/api.js", "src/index-old-backup.ts", "consultor-rag-backup.ts", "main_old.py", "route.bak.ts", "app.py.bak"]) {
    assert.ok(isArchivedPath(p), p);
  }
  for (const p of ["app/api/archive/route.ts", "app/(dashboard)/archive/page.tsx", "src/app/api/conversations/archive/route.ts", "src/threshold.ts", "src/hold.py", "src/chat.ts", "supabase/functions/chat/index.ts"]) {
    assert.ok(!isArchivedPath(p), p);
  }
});

test("archived copies lose their findings; the live route and a feature route named archive still fire", () => {
  const hit = files({
    "app/api/chat/route.ts": route,
    "app/api/archive/route.ts": route,
    "archive/app/api/chat/route.ts": route,
    "supabase/functions_archive/obsolete_1/app/api/chat/route.ts": route,
  }, UNAUTH);
  assert.deepEqual(hit, ["app/api/archive/route.ts", "app/api/chat/route.ts"]);
});

test("a leaked key in an archived file is still a finding", () => {
  const key = j("sk-proj-", "Ab3_dE5-gH7jK9mN1pQ3", "sT5vW7yZ9bC1dF3_hJ5-kM7nP9");
  const r = scanDir(fixture({ "archive/config.js": `export const OPENAI_KEY = "${key}";\n`, "package.json": '{"name":"x"}' }), { candidates: true });
  assert.ok(r.findings.some((f) => f.ruleId.startsWith("secrets.") && f.file === "archive/config.js"));
});

test("a numbered lesson series is quiet; the same series with deployment config at the root fires", () => {
  const lessons = {
    "chatbot-v1-text/app/api/chat/route.ts": route,
    "chatbot-v2-streaming/app/api/chat/route.ts": route,
    "chatbot-v3-search/app/api/chat/route.ts": route,
  };
  assert.deepEqual(files(lessons, UNAUTH), []);
  assert.equal(files({ ...lessons, "vercel.json": "{}" }, UNAUTH).length, 3);
  // A lesson that teaches deployment carries its own server Dockerfile; that does not make the course a product.
  assert.deepEqual(files({ ...lessons, "chatbot-v4-docker/backend/Dockerfile": SERVER_DOCKERFILE }, UNAUTH), []);
  // API version folders are not lessons.
  assert.equal(files({ "app/v1/api/chat/route.ts": route, "app/v2/api/chat/route.ts": route, "app/v3/api/chat/route.ts": route }, UNAUTH).length, 3);
  // Two numbered folders are not a series.
  assert.equal(files({ "chatbot-v1-text/app/api/chat/route.ts": route, "chatbot-v2-streaming/app/api/chat/route.ts": route }, UNAUTH).length, 2);
});

test("a talk demo is quiet; with a server Dockerfile it is deployed and fires", () => {
  const talk = { "README.md": "# Coding agents\n\nCode for the talk on building coding agents.\n", "app/api/chat/route.ts": route };
  assert.deepEqual(files(talk, UNAUTH), []);
  // A Dockerfile that only runs a script is not a server.
  assert.deepEqual(files({ ...talk, "sandbox/Dockerfile": lines("FROM python:3.12", "COPY fail.py .", 'CMD ["python", "fail.py"]') }, UNAUTH), []);
  assert.equal(files({ ...talk, Dockerfile: SERVER_DOCKERFILE }, UNAUTH).length, 1);
  // A product that teaches (a course platform) is not teaching material.
  assert.equal(files({ "README.md": "# Gurukul\n\nAn online course platform with AI tutors for every lesson.\n", "app/api/chat/route.ts": route }, UNAUTH).length, 1);
});

test("a local CLI (bin, no server framework) is quiet on no-timeout; a CLI that also serves HTTP still fires", () => {
  const cli = { "package.json": JSON.stringify({ name: "tool", bin: { tool: "dist/index.js" }, dependencies: { openai: "^5.0.0", commander: "^12.0.0" } }), "src/optimize.ts": cliHelper };
  assert.deepEqual(files(cli, NT), []);
  const served = { ...cli, "package.json": JSON.stringify({ name: "tool", bin: { tool: "dist/index.js" }, dependencies: { openai: "^5.0.0", express: "^5.0.0" } }) };
  assert.deepEqual(files(served, NT), ["src/optimize.ts"]);
  const noBin = { ...cli, "package.json": JSON.stringify({ name: "tool", dependencies: { openai: "^5.0.0" } }) };
  assert.deepEqual(files(noBin, NT), ["src/optimize.ts"]);
  // A desktop app with a web framework (Electron shell around a Next.js app) is not local-only.
  const desktopWeb = { ...cli, "package.json": JSON.stringify({ name: "tool", dependencies: { openai: "^5.0.0", electron: "^30.0.0", next: "^15.0.0" } }) };
  assert.deepEqual(files(desktopWeb, NT), ["src/optimize.ts"]);
});
