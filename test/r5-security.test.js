// Precision round 5 (10 Dec 2026): pairs for firebase.open-rule, browser.public-secret-name and
// ai-spend.unauthenticated-route. Each cause has a case that must stay quiet and a twin that must fire.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";

const lines = (...l) => l.join("\n") + "\n";
const F = "firebase.open-rule";
const B = "browser.public-secret-name";
const R = "ai-spend.unauthenticated-route";

function hits(files, rule) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "caelo-r5-"));
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), text);
    }
    return scanDir(dir, { candidates: [rule] }).findings.filter((f) => f.ruleId === rule).map((f) => `${f.file}:${f.line}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ---- firebase.open-rule ----------------------------------------------------------------------------
const firestore = (...body) => lines("rules_version = '2';", "service cloud.firestore {", "  match /databases/{database}/documents {",
  "    function isOwner(uid) { return request.auth != null && request.auth.uid == uid; }", ...body, "  }", "}");
const storage = (...body) => lines("rules_version = '2';", "service firebase.storage {", "  match /b/{bucket}/o {",
  "    function isOwner(uid) { return request.auth != null && request.auth.uid == uid; }", ...body, "  }", "}");

test("firebase: published content that only its owner can write is quiet; loose writes and private names fire", () => {
  const folder = (name, write) => ({ "storage.rules": storage(`    match /${name}/{userId}/{file} {`, "      allow read: if true;", `      allow write: if ${write};`, "    }") });
  for (const name of ["post_images", "item-photos", "stories"]) assert.equal(hits(folder(name, "isOwner(userId)"), F).length, 0, name);
  // Any signed-in user may write: nothing shows the author thought about who owns this.
  assert.equal(hits(folder("post_images", "request.auth != null"), F).length, 1);
  for (const name of ["uploads", "receipts", "generatedImages", "chat_media"]) assert.equal(hits(folder(name, "isOwner(userId)"), F).length, 1, name);
  // Every file of a user, whatever it is.
  assert.equal(hits({ "storage.rules": storage("    match /stories/{userId}/{all=**} {", "      allow read: if true;", "      allow write: if isOwner(userId);", "    }") }, F).length, 1);

  const docs = (name, ...more) => ({ "firestore.rules": firestore(`    match /${name}/{userId} {`, "      allow list: if true;", ...more, "    }") });
  assert.equal(hits(docs("businesses", "      allow create, update, delete: if false;"), F).length, 0);
  assert.equal(hits(docs("credits", "      allow create, update, delete: if false;"), F).length, 1);
  assert.equal(hits(docs("users", "      allow write: if isOwner(userId);"), F).length, 1);
});

test("firebase: an open write fires even on published content", () => {
  assert.equal(hits({ "firestore.rules": firestore("    match /posts/{id} {", "      allow read, write: if true;", "    }") }, F).length, 1);
  assert.equal(hits({ "firestore.rules": firestore("    match /posts/{id} {", "      allow read: if true;", "      allow create: if true;", "      allow update: if resource.data.ownerId == request.auth.uid;", "    }") }, F).length, 2);
});

test("firebase: a public profile is quiet only when the rules list the fields it may hold", () => {
  const profile = (extra) => ({ "firestore.rules": firestore("    match /profiles/{id} {", "      allow read: if true;", `      allow write: if request.resource.data.ownerUid == request.auth.uid${extra};`, "    }") });
  assert.equal(hits(profile(" && request.resource.data.keys().hasOnly(['ownerUid', 'name', 'bio'])"), F).length, 0);
  assert.equal(hits(profile(""), F).length, 1);
});

test("firebase: a copy of the rules that firebase.json does not deploy is quiet; undeclared rules still fire", () => {
  const open = firestore("    match /reservations/{id} {", "      allow read, write: if true;", "    }");
  const config = (rules) => JSON.stringify({ firestore: { rules } });
  assert.deepEqual(hits({ "firebase.json": config("firestore.rules"), "firestore.rules": open, "public/assets/firestore_copy.rules": open }, F), ["firestore.rules:6"]);
  // No firebase.json, or one whose rules file is not in the project: nothing says which file is live.
  assert.equal(hits({ "firestore.rules": open }, F).length, 1);
  assert.equal(hits({ "firebase.json": config("missing.rules"), "firestore.rules": open }, F).length, 1);
  // Storage rules are not replaced by declared Firestore rules.
  assert.deepEqual(hits({ "firebase.json": config("firestore.rules"), "firestore.rules": firestore(), "storage.rules": storage("    match /uploads/{f} {", "      allow read, write: if true;", "    }") }, F), ["storage.rules:6"]);
  // Another app of the repository, beside the one with a firebase.json.
  assert.deepEqual(hits({ "web/firebase.json": config("firestore.rules"), "web/firestore.rules": firestore(), "admin/firestore.rules": open }, F), ["admin/firestore.rules:6"]);
});

// ---- browser.public-secret-name --------------------------------------------------------------------
const KEY = "import.meta.env.VITE_OPENAI_API_KEY";
const app = (...body) => ({ "src/main.ts": lines('import OpenAI from "openai";', ...body) });
const use = (key) => `  const client = new OpenAI({ apiKey: ${key}, dangerouslyAllowBrowser: true });`;

test("browser key: code a production build drops is quiet; the same read in shipped code fires", () => {
  const filler = Array.from({ length: 12 }, (_, i) => `    const part${i} = prompt.slice(${i}, ${i + 1}); // it's one part`);
  const inBlock = (cond) => app("export async function ask(prompt) {", `  if (${cond}) {`, ...filler, use(KEY), "    return client;", "  }", "  return fetch('/api/ai');", "}");
  for (const cond of ["import.meta.env.DEV", "!import.meta.env.PROD", "import.meta.env.DEV && prompt"]) assert.equal(hits(inBlock(cond), B).length, 0, cond);
  for (const cond of ["import.meta.env.PROD", "prompt", "prompt || import.meta.env.VITE_DIRECT"]) assert.equal(hits(inBlock(cond), B).length, 1, cond);

  const afterExit = (def) => app(`const viaServer = ${def};`, "export async function ask(prompt) {", "  if (viaServer) {", "    return fetch('/api/ai');", "  }", ...filler, use(KEY), "  return client;", "}");
  assert.equal(hits(afterExit("import.meta.env.PROD || import.meta.env.VITE_SERVER === 'true'"), B).length, 0);
  assert.equal(hits(afterExit("import.meta.env.VITE_SERVER === 'true'"), B).length, 1);
});

test("browser key: a value read first and dropped outside development is quiet; used before the gate it fires", () => {
  const gated = (stages, between = "") => ({ "src/main.ts": lines("export function envKey() {", "  const key = process.env.NEXT_PUBLIC_OPENAI_API_KEY;", "  if (!key) return null;", between,
    "  const stage = process.env.NEXT_PUBLIC_VERCEL_ENV;", "  const local =", `    ${stages};`, "  if (!local) return null;", "  return { provider: 'openai', key };", "}") });
  assert.equal(hits(gated("process.env.NODE_ENV === 'development' ||\n    process.env.NEXT_PUBLIC_VERCEL_ENV === 'preview'"), B).length, 0);
  assert.equal(hits(gated("process.env.NODE_ENV === 'development' ||\n    process.env.NODE_ENV === 'production'"), B).length, 1);
  assert.equal(hits(gated("process.env.NODE_ENV === 'development' ||\n    process.env.NEXT_PUBLIC_VERCEL_ENV === 'preview'", "  connect(key);"), B).length, 1);
});

test("browser key: a name in a comment is quiet; a read below image/* in a string fires", () => {
  assert.equal(hits(app("/**", ` * Flags ${KEY} in client code.`, " */", `// ${KEY}`, "export const x = 1;"), B).length, 0);
  assert.deepEqual(hits(app("export const accept = 'image/*';", use(KEY)), B), ["src/main.ts:3"]);
});

test("browser key: switches, read-only catalogue keys and a Firebase web config are quiet; credentials fire", () => {
  const send = (name) => app(`const value = import.meta.env.${name};`, "fetch('https://api.example.com', { headers: { Authorization: `Bearer ${value}` } });");
  for (const name of ["VITE_ALLOW_PASSWORD", "VITE_TMDB_API_TOKEN", "VITE_RAWG_API_KEY"]) assert.equal(hits(send(name), B).length, 0, name);
  for (const name of ["VITE_ADMIN_PASSWORD", "VITE_IMGBB_KEY", "VITE_RESEND_API_KEY"]) assert.equal(hits(send(name), B).length, 1, name);
  const init = (next) => app("initializeApp({", "  apiKey: import.meta.env.VITE_FB_API_KEY,", `  ${next}: 'x',`, "});");
  assert.equal(hits(init("authDomain"), B).length, 0);
  assert.equal(hits(init("baseURL"), B).length, 1);
});

test("browser key: a define that maps a name to itself is quiet; the client read of it, and a renaming define, fire", () => {
  const config = (as) => ({ "vite.config.ts": lines("export default ({ env }) => ({", `  define: { 'process.env.${as}': JSON.stringify(env.VITE_OPENAI_API_KEY) },`, "});") });
  assert.equal(hits(config("VITE_OPENAI_API_KEY"), B).length, 0);
  assert.deepEqual(hits({ ...config("VITE_OPENAI_API_KEY"), ...app(use("process.env.VITE_OPENAI_API_KEY")) }, B), ["src/main.ts:2"]);
  assert.equal(hits(config("API_KEY"), B).length, 1);
});

test("browser key: an import of the openai package does not keep a dead lib/openai.ts alive; a local import does", () => {
  const files = (main, deps) => ({
    "package.json": JSON.stringify({ name: "app", dependencies: deps }),
    "src/lib/openai.ts": lines('import OpenAI from "openai";', `export const client = new OpenAI({ apiKey: ${KEY}, dangerouslyAllowBrowser: true });`),
    "src/view.ts": "export const view = 1;\n",
    "src/main.ts": lines('import { view } from "./view";', main),
  });
  const deps = { openai: "^5.0.0" };
  assert.equal(hits(files('import type { Chat } from "openai";', deps), B).length, 0);
  for (const main of ['import { client } from "./lib/openai";', 'import { client } from "@/lib/openai";', 'import { client } from "lib/openai";']) assert.equal(hits(files(main, deps), B).length, 1, main);
  // Not an installed package: the bare name may be a base-url path.
  assert.equal(hits(files('import { client } from "openai";', {}), B).length, 1);
});

// ---- ai-spend.unauthenticated-route ----------------------------------------------------------------
const MODEL = ["  const ai = new GoogleGenerativeAI(process.env.GEMINI_API_KEY);", "  const out = await ai.getGenerativeModel({ model: 'm' }).generateContent(req.body.text);"];
const GEMINI = 'import { GoogleGenerativeAI } from "@google/generative-ai";';

test("open route: a 401 after a failed identity check is a sign-in; a presence check or a missing key is not", () => {
  const route = (...gate) => ({ "api/transcribe.js": lines(GEMINI, "export default async function handler(req, res) {", ...gate, ...MODEL, "  return res.status(200).json(out);", "}") });
  const refuse = (what) => `  if (!${what}) {\n    return res.status(401).json({ error: 'no' });\n  }`;
  assert.equal(hits(route("  const user = await verifyFirebaseUser(req.body.idToken);", refuse("user")), R).length, 0);
  assert.equal(hits(route(refuse("(await hasValidSession(req))")), R).length, 0);
  assert.equal(hits(route("  const { userId } = req.body;", refuse("userId")), R).length, 1);
  assert.equal(hits(route("  const key = readKey('GEMINI');", refuse("key")), R).length, 1);
  // The check runs, but a stranger is let through.
  assert.equal(hits(route("  const user = await verifyFirebaseUser(req.body.idToken);", "  if (!user) console.warn('guest');"), R).length, 1);
  assert.equal(hits(route("  const user = await verifyFirebaseUser(req.body.idToken);", "  if (!user && req.body.save) return res.status(401).end();"), R).length, 1);
});

test("open route: a refusal in GET does not cover POST", () => {
  const gate = ["  const user = await verifyFirebaseUser(req);", "  if (!user) return new Response('no', { status: 401 });"];
  const route = (get, post) => ({ "app/api/chat/route.ts": lines(GEMINI, "export async function GET(req) {", ...get, "  return Response.json([]);", "}", "export async function POST(req) {", ...post, ...MODEL, "  return Response.json(out);", "}") });
  assert.equal(hits(route([], gate), R).length, 0);
  assert.equal(hits(route(gate, []), R).length, 1);
});

test("open route: a handler reached only through a dispatcher that checks the session is quiet; an open dispatcher or a second way in fires", () => {
  const files = (check) => ({
    "api/fn.ts": lines('import { dispatch } from "../server/api.js";', "export const POST = (request) => dispatch(request, 'summary');"),
    "server/api.ts": lines('import { hasValidSession } from "./cookies.js";', "export async function dispatch(request, name) {", check,
      '  const { handlers } = await import("./functions/index.js");', "  return handlers[name](request);", "}"),
    "server/functions/index.ts": lines('import summary from "./summary.js";', "export const handlers = { summary };"),
    "server/functions/summary.ts": lines(GEMINI, "export default async function handler(req) {", ...MODEL, "  return Response.json(out);", "}"),
  });
  const checked = files("  if (!(await hasValidSession(request))) return new Response('no', { status: 401 });");
  assert.equal(hits(checked, R).length, 0);
  assert.equal(hits(files("  if (!name) return new Response('no', { status: 404 });"), R).length, 1);
  assert.equal(hits({ ...checked, "api/open.ts": lines('import summary from "../server/functions/summary.js";', "export const POST = summary;") }, R).length, 1);
});

test("browser key: an app's own mode setting and a double slash in a URL do not hide a read", () => {
  assert.equal(hits(app("export function ask() {", "  if (import.meta.env.VITE_AI_MODE === 'local') {", use(KEY), "    return client;", "  }", "}"), B).length, 1);
  assert.equal(hits(app(`export const url = (base) => \`\${base}//v1?key=\${${KEY}}\`;`), B).length, 1);
});

test("hostile input: deep blocks and thousands of rules stay fast", () => {
  const started = performance.now();
  hits(app("{".repeat(20_000), ...Array.from({ length: 300 }, () => `x(${KEY});`)), B);
  hits({ "firestore.rules": firestore("    match /posts/{id} {", ...Array.from({ length: 4000 }, () => "      allow read: if true; allow update: if isOwner(id);"), "    }") }, F);
  hits({ "api/chat.js": lines(GEMINI, "export default async function handler(req, res) {", ...Array.from({ length: 4000 }, () => "  if (!(await hasValidSession(req)) && x) { return res.status(401).end();"), ...MODEL, "}") }, R);
  assert.ok(performance.now() - started < 10_000);
});
