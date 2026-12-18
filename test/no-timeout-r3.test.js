// Round 3 precision fixes for ai-reliability.no-timeout (9 Dec 2026): platform wall-clock caps of a
// minute or less declared in config (vercel.json globs and crons, Netlify functions, Firebase
// timeoutSeconds, a global Nest timeout interceptor), modules reached only through capped callers,
// clients nothing calls through, and CLI packages. Each "quiet" fixture has a twin that must still fire.
// Code under test is assembled at runtime.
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
  const dir = mkdtempSync(path.join(tmpdir(), "nt-r3-"));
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
const NT = "ai-reliability.no-timeout";
const hits = (files) => scanDir(fixture(files), { candidates: true }).findings.filter((f) => f.ruleId === NT);
const CALL = j("openai.chat.", "completions.create");

// An untimed OpenAI client and one exported function that uses it.
const lib = (fnName) => lines(
  'import OpenAI from "openai";',
  "const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });",
  `export async function ${fnName}(q: string) {`,
  j("  const r = await ", CALL, '({ model: "gpt-5-mini", messages: [{ role: "user", content: q }] });'),
  "  return r.choices[0].message.content;",
  "}",
);
const route = (from, fnName) => lines(
  `import { ${fnName} } from "${from}";`,
  "export async function POST(req: Request) {",
  `  return Response.json({ text: await ${fnName}((await req.json()).q) });`,
  "}",
);
const pkg = (deps, extra = {}) => JSON.stringify({ name: "x", ...extra, dependencies: deps });

test("no-timeout: a vercel.json glob ending in ** caps every function under it", () => {
  const files = (seconds) => ({
    "package.json": pkg({ openai: "^5.0.0" }),
    "vercel.json": JSON.stringify({ functions: { "api/**": { maxDuration: seconds } } }),
    "api/handler/_lib/ask.ts": lib("ask"),
    "api/handler/index.ts": route("./_lib/ask", "ask"),
  });
  assert.equal(hits(files(60)).length, 0);
  assert.equal(hits(files(300)).length, 1);
});

test("no-timeout: a module whose only importers are capped routes or scheduled jobs is capped", () => {
  const base = {
    "package.json": pkg({ next: "^15.0.0", openai: "^5.0.0" }),
    "lib/ai/persona.ts": lib("persona"),
    "app/api/persona/route.ts": route("@/lib/ai/persona", "persona"),
  };
  const capped = JSON.stringify({ functions: { "app/api/persona/**/*.ts": { maxDuration: 30 } } });
  assert.equal(hits({ ...base, "vercel.json": capped }).length, 0);
  // One more importer with no cap (300 s default) keeps it.
  assert.equal(hits({ ...base, "vercel.json": capped, "app/api/other/route.ts": route("@/lib/ai/persona", "persona") }).length, 1);
  // A route that vercel.json runs on a schedule: nobody waits on it.
  const cron = JSON.stringify({ crons: [{ path: "/api/persona", schedule: "*/5 * * * *" }] });
  assert.equal(hits({ ...base, "vercel.json": cron }).length, 0);
  assert.equal(hits({ ...base, "vercel.json": JSON.stringify({ crons: [{ path: "/api/other", schedule: "0 * * * *" }] }) }).length, 1);
});

test("no-timeout: Netlify functions (sync capped at 26 s, -background answered at once) are quiet", () => {
  const fn = lines(
    'import Anthropic from "@anthropic-ai/sdk";',
    "const anthropic = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });",
    "export default async (req: Request) => {",
    j("  const m = await anthropic.", 'messages.create({ model: "claude-sonnet-4-5", max_tokens: 1024, messages: [] });'),
    "  return new Response(JSON.stringify(m));",
    "};",
  );
  const p = pkg({ "@anthropic-ai/sdk": "^0.60.0" });
  assert.equal(hits({ "package.json": p, "netlify/functions/report-background.ts": fn }).length, 0);
  assert.equal(hits({ "package.json": p, "netlify/functions/observe.ts": fn }).length, 0);
  assert.equal(hits({ "package.json": p, "netlify.toml": '[build]\n  functions = "lambdas"\n', "lambdas/observe.ts": fn }).length, 0);
  // The same handler as a plain cloud function folder has no such cap.
  assert.equal(hits({ "package.json": p, "functions/observe/index.ts": fn }).length, 1);
});

test("no-timeout: a helper called only from a Firebase function with timeoutSeconds of 60 or less is capped", () => {
  const index = (opts) => lines(
    'import { onCall } from "firebase-functions/v2/https";',
    'import { extractReceipt } from "./receipt-ai";',
    `export const extract = onCall(${opts}async (req) => {`,
    "  return await extractReceipt(req.data.text);",
    "});",
  );
  // The helper builds its client per call; its signature carries a typed options object with braces.
  const helper = lines(
    'import OpenAI from "openai";',
    "export async function extractReceipt(",
    "  text: string,",
    "  options: { apiKey?: string } = {},",
    "): Promise<string | null> {",
    "  const openai = new OpenAI({ apiKey: options.apiKey });",
    j("  const r = await ", CALL, '({ model: "gpt-5-mini", messages: [{ role: "user", content: text }] });'),
    "  return r.choices[0].message.content;",
    "}",
  );
  const files = (opts) => ({ "functions/package.json": pkg({ "firebase-functions": "^6.0.0", openai: "^5.0.0" }), "functions/src/receipt-ai.ts": helper, "functions/src/index.ts": index(opts) });
  assert.equal(hits(files('{ timeoutSeconds: 60, memory: "512MiB" }, ')).length, 0);
  assert.equal(hits(files("")).length, 0); // the platform default is 60 s
  assert.equal(hits(files('{ timeoutSeconds: 540, memory: "512MiB" }, ')).length, 1);
});

test("no-timeout: a client that nothing calls through is quiet; a used one or a direct provider fetch still fires", () => {
  const gateway = (body) => lines(
    'import OpenAI from "openai";',
    "export class OpenAiGateway {",
    "  private readonly client: OpenAI;",
    "  constructor() {",
    "    this.client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });",
    "  }",
    "  async generateCopy(prompt: string) {",
    body,
    "  }",
    "}",
  );
  const files = (body) => ({
    "package.json": pkg({ express: "^4.0.0", openai: "^5.0.0" }),
    "server/ai/gateway.ts": gateway(body),
    "server/index.ts": lines('import express from "express";', 'import { OpenAiGateway } from "./ai/gateway";', "const app = express();", "const g = new OpenAiGateway();", 'app.post("/copy", async (req, res) => res.json(await g.generateCopy(req.body.prompt)));', "app.listen(3000);"),
  });
  assert.equal(hits(files('    void this.client;\n    throw new Error("copy generation is not implemented");')).length, 0);
  assert.equal(hits(files(j("    return this.client.chat.", 'completions.create({ model: "gpt-5-mini", messages: [{ role: "user", content: prompt }] });'))).length, 1);
  // A module-level client left unused next to an untimed fetch to the provider: the fetch is still untimed.
  const voice = lines(
    'const express = require("express");',
    'const OpenAI = require("openai");',
    "const router = express.Router();",
    "const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });",
    'router.post("/session", async (req, res) => {',
    '  const r = await fetch("https://api.openai.com/v1/realtime/sessions", { method: "POST", headers: { Authorization: `Bearer ${process.env.OPENAI_API_KEY}` } });',
    "  res.json(await r.json());",
    "});",
    "module.exports = router;",
  );
  const quiet = voice.replace(/^\s*const r = await fetch[^\n]*\n/m, "  const r = { json: async () => ({}) };\n");
  const p = pkg({ express: "^4.0.0", openai: "^5.0.0" });
  assert.equal(hits({ "package.json": p, "server/routes/voiceRoutes.js": voice }).length, 1);
  assert.equal(hits({ "package.json": p, "server/routes/voiceRoutes.js": quiet }).length, 0);
});

test("no-timeout: a global Nest timeout interceptor set from a constant caps services, unless a controller writes to @Res()", () => {
  const interceptor = lines(
    'import { Injectable, NestInterceptor, ExecutionContext, CallHandler } from "@nestjs/common";',
    'import { timeout } from "rxjs/operators";',
    "@Injectable()",
    "export class TimeoutInterceptor implements NestInterceptor {",
    "  private readonly TIMEOUT_MS = 30000;",
    "  intercept(_c: ExecutionContext, next: CallHandler) {",
    "    return next.handle().pipe(timeout(this.TIMEOUT_MS));",
    "  }",
    "}",
  );
  const main = lines(
    'import { NestFactory } from "@nestjs/core";',
    'import { AppModule } from "./app.module";',
    'import { TimeoutInterceptor } from "./core/timeout.interceptor";',
    "async function bootstrap() {",
    "  const app = await NestFactory.create(AppModule);",
    "  app.useGlobalInterceptors(",
    "    new LoggingInterceptor(),",
    "    new TimeoutInterceptor(),",
    "  );",
    "  await app.listen(3000);",
    "}",
    "bootstrap();",
  );
  const service = lines(
    'import { Injectable } from "@nestjs/common";',
    'import OpenAI from "openai";',
    "@Injectable()",
    "export class MindMapService {",
    "  private openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });",
    "  async build(topic: string) {",
    j("    const r = await this.", CALL, '({ model: "gpt-5-mini", messages: [{ role: "user", content: topic }] });'),
    "    return r.choices[0].message.content;",
    "  }",
    "}",
  );
  const controller = (res) => lines(
    'import { Controller, Get, Query, Res } from "@nestjs/common";',
    'import { MindMapService } from "./mind-map.service";',
    '@Controller("mind-map")',
    "export class MindMapController {",
    "  constructor(private readonly svc: MindMapService) {}",
    "  @Get()",
    res ? '  async get(@Query("t") t: string, @Res() res) { res.write(await this.svc.build(t)); res.end(); }' : '  async get(@Query("t") t: string) { return this.svc.build(t); }',
    "}",
  );
  const files = (res) => ({
    "package.json": pkg({ "@nestjs/core": "^10.0.0", "@nestjs/common": "^10.0.0", openai: "^5.0.0" }),
    "src/main.ts": main,
    "src/app.module.ts": lines('import { MindMapController } from "./mind-map/mind-map.controller";', 'import { MindMapService } from "./mind-map/mind-map.service";', "export class AppModule {}", "export const parts = [MindMapController, MindMapService];"),
    "src/core/timeout.interceptor.ts": interceptor,
    "src/mind-map/mind-map.service.ts": service,
    "src/mind-map/mind-map.controller.ts": controller(res),
  });
  assert.equal(hits(files(false)).length, 0);
  assert.equal(hits(files(true)).length, 1);
});

test("no-timeout: a package that installs a command and has no web server is a local CLI", () => {
  const files = (deps) => ({ "package.json": pkg(deps, { bin: { autoclaw: "dist/index.js" } }), "src/tools/optimizer.ts": lib("optimize"), "src/index.ts": lines('import { optimize } from "./tools/optimizer";', "export async function main(q: string) { return optimize(q); }", "main(process.argv[2]);") });
  assert.equal(hits(files({ commander: "^12.0.0", openai: "^5.0.0" })).length, 0);
  assert.equal(hits(files({ commander: "^12.0.0", express: "^4.0.0", openai: "^5.0.0" })).length, 1);
});

test("no-timeout: capped callers are followed through a barrel and a shared module, each settled once", () => {
  const files = (seconds) => ({
    "package.json": pkg({ next: "^15.0.0", openai: "^5.0.0" }),
    "vercel.json": JSON.stringify({ functions: { "app/api/**/*.ts": { maxDuration: seconds } } }),
    "lib/rag/core/embed.ts": lib("embed"),
    "lib/rag/core/retrieve.ts": lines('import { embed } from "./embed";', "export async function retrieve(q: string) { return embed(q); }"),
    "lib/rag/workflows/query.ts": lines('import { embed } from "../core/embed";', 'import { retrieve } from "../core/retrieve";', "export async function query(q: string) { return [await embed(q), await retrieve(q)]; }"),
    "lib/rag/index.ts": lines('export { query } from "./workflows/query";', 'export { retrieve } from "./core/retrieve";'),
    "app/api/chat/route.ts": route("@/lib/rag", "query"),
    "app/api/search/route.ts": route("@/lib/rag", "retrieve"),
  });
  assert.equal(hits(files(30)).length, 0);
  assert.equal(hits(files(300)).length, 1);
});

test("no-timeout: a private helper is judged by who imports the exported function that calls it", () => {
  const tools = lines(
    'import Anthropic from "@anthropic-ai/sdk";',
    "export async function sendAlert(text: string) { return text.length > 0; }",
    "export async function executeTool(name: string, input: string) {",
    "  if (name === 'write') return await writeContent(input);",
    "  return null;",
    "}",
    "async function writeContent(prompt: string) {",
    "  const anthropic = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });",
    j("  const m = await anthropic.", 'messages.create({ model: "claude-sonnet-4-5", max_tokens: 1024, messages: [{ role: "user", content: prompt }] });'),
    "  return m.content;",
    "}",
  );
  const job = lines('import { executeTool } from "@/lib/marketing/tools";', "export async function GET() { return Response.json(await executeTool('write', 'weekly post')); }");
  const alert = (fnName) => lines(`import { ${fnName} } from "@/lib/marketing/tools";`, `export async function POST(req: Request) { return Response.json(await ${fnName}("write", await req.text())); }`);
  const base = { "package.json": pkg({ next: "^15.0.0", "@anthropic-ai/sdk": "^0.60.0" }), "lib/marketing/tools.ts": tools, "app/api/cron/content/route.ts": job };
  assert.equal(hits({ ...base, "app/auth/confirm/route.ts": alert("sendAlert") }).length, 0);
  assert.equal(hits({ ...base, "app/auth/confirm/route.ts": alert("executeTool") }).length, 1);
});
