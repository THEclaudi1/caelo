// What the review of 10 December 2026 found in the engine: interrupted work, leaks in what Caelo prints and
// keeps, checks that claimed too much, and buyers who were refused. Key-shaped values are joined from parts.
import test from "node:test";
import assert from "node:assert/strict";
import childProcess, { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import os from "node:os";
import path from "node:path";
import { applyPlan, buildPlan, undo } from "../lib/fix/engine.js";
import { verifyFixes } from "../lib/fix/verify.js";
import { planFixes } from "../lib/mcp.js";

process.env.GIT_CEILING_DIRECTORIES = os.tmpdir();
const KEY = ["sk_live_", "51H8xWpackedQ7rLkeyR4n9w2Tz6Mb8vC3dEF"].join("");
const KEY2 = ["sk_live_", "72Kp4VbnGt9sXqLmW3cYh8RzDf5Jw6Ae1uNo"].join("");
const KEY3 = ["sk_live_", "93Tm6QwzHx2vYcJkP8fBg5LrNs4Dt7Ue0aKi"].join("");
const yes = () => true;

// The check of the private folder starts PowerShell on Windows. It has its own tests, and these open it often.
if (process.platform === "win32") {
  const real = childProcess.spawnSync;
  childProcess.spawnSync = (file, ...rest) => (/powershell\.exe$/i.test(file) && rest[1]?.env?.CAELO_PRIVATE_PLAN_DIR ? { status: 0 } : real(file, ...rest));
  syncBuiltinESMExports();
}

function project(t, files, { git = false } = {}) {
  const parent = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "caelo-fix-r-")));
  t.after(() => fs.rmSync(parent, { recursive: true, force: true }));
  const p = { parent, root: path.join(parent, "work"), dir: path.join(parent, "state") };
  p.at = (rel) => path.join(p.root, ...rel.split("/"));
  p.read = (rel) => fs.readFileSync(p.at(rel), "utf8");
  p.write = (rel, body) => { fs.mkdirSync(path.dirname(p.at(rel)), { recursive: true }); fs.writeFileSync(p.at(rel), body); };
  fs.mkdirSync(p.root);
  for (const [rel, body] of Object.entries(files)) p.write(rel, body);
  if (git) spawnSync("git", ["-C", p.root, "init", "-q"]);
  const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.name === ".git" ? [] : e.isDirectory() ? [path.join(dir, e.name), ...walk(path.join(dir, e.name))] : [path.join(dir, e.name)]));
  p.snapshot = () => Object.fromEntries(walk(p.root).map((f) => [path.relative(p.root, f), fs.statSync(f).isFile() ? fs.readFileSync(f, "utf8") : "dir"]));
  p.saved = () => walk(p.dir).filter((f) => fs.statSync(f).isFile()).map((f) => fs.readFileSync(f, "utf8"));
  /** True when the private folder holds this text, also inside base64. */
  p.holds = (s) => p.saved().some((text) => text.includes(s) || [...text.matchAll(/"([A-Za-z0-9+/]{16,}={0,2})"/g)].some((m) => Buffer.from(m[1], "base64").includes(s)));
  return p;
}

const replaceKey = (ctx, f) => {
  const m = /"(sk_live_[A-Za-z0-9]+)"/.exec(ctx.read(f.file));
  return m && { tier: "review", title: `Read the key in ${f.file}`, why: "The key is in source.", secrets: [m[1]], manual: ["Revoke the old key."],
    edits: [{ file: f.file, start: m.index, end: m.index + m[0].length, text: "process.env.STRIPE_SECRET_KEY" }] };
};
const keyFixer = (want = () => true) => [{ id: "key", rules: ["secrets.stripe-secret"], propose: (ctx, f) => (want(f.file) ? replaceKey(ctx, f) : null) }];

// ---- 3: interrupted work -------------------------------------------------------------------------
const CHANGES = ["openSync", "writeSync", "writeFileSync", "ftruncateSync", "fsyncSync", "fchmodSync", "renameSync", "rmSync", "unlinkSync", "mkdirSync", "rmdirSync"];
/** Runs `work` and stops everything it changes on disk at change number `n`, as the end of the process would. */
function stopAt(n, half, work) {
  const real = Object.fromEntries(CHANGES.map((k) => [k, fs[k]]));
  let count = 0;
  let dead = false;
  for (const k of CHANGES) fs[k] = (...a) => {
    const reads = k === "openSync" && (a[1] === undefined || a[1] === "r" || (typeof a[1] === "number" && !(a[1] & (fs.constants.O_WRONLY | fs.constants.O_RDWR))));
    if (!reads && !dead && ++count === n) {
      dead = true;
      if (half && k === "writeSync") {
        if (typeof a[1] === "string") real.writeSync(a[0], a[1].slice(0, -1));
        else real.writeSync(a[0], a[1], a[2] ?? 0, Math.ceil((a[3] ?? a[1].length) / 2), a[4] ?? null);
      }
    }
    if (!reads && dead) throw new Error("stopped");
    return real[k](...a);
  };
  try { work(); } catch (error) { if (!dead) throw error; } finally { Object.assign(fs, real); }
  return dead;
}
// A reaped child PID can be reused during this long crash matrix. Keep the fixture outside
// the OS PID range and verify it is absent before using it as a dead process.
const gone = 2147483647;
assert.throws(() => process.kill(gone, 0), { code: "ESRCH" });
/** The process of a stopped run is gone, and its files are from some time ago. */
function bury(dir) {
  const old = new Date(Date.now() - 3600_000);
  for (const name of fs.existsSync(dir) ? fs.readdirSync(dir) : []) if (/\.(?:lock|recover)$/.test(name)) {
    if (fs.statSync(path.join(dir, name)).size) fs.writeFileSync(path.join(dir, name), String(gone));
    fs.utimesSync(path.join(dir, name), old, old);
  }
}

test("3: work stopped at any write, in apply or undo, is finished or refused before anything else starts", (t) => {
  const files = { "src/x.js": `const x = "${KEY}";\n// ${"x".repeat(40)}\n`, "src/y.js": `const y = "${KEY2}";\n`, "src/z.js": `const z = "${KEY3}";\n` };
  const xy = [{ id: "key", rules: ["secrets.stripe-secret"], propose(ctx, f) {
    if (f.file === "src/z.js") return null;
    const p = replaceKey(ctx, f);
    if (p && f.file === "src/y.js") p.edits.push({ file: "src/made/new.js", create: true, text: "export const made = 1;\n" });
    return p;
  } }];
  const z = keyFixer((file) => file === "src/z.js");
  let points = 0;
  for (const kind of ["apply", "undo"]) for (const half of [false, true]) for (const next of ["preview", "apply", "undo"]) {
    for (let n = 1; ; n++) {
      const p = project(t, files);
      const start = p.snapshot();
      const apply = () => applyPlan(p.root, { fixers: xy, include: [1, 2], authorize: yes, dir: p.dir });
      fs.mkdirSync(p.dir, { mode: 0o700 });
      buildPlan(p.root, { fixers: xy, dir: p.dir });
      let fixed = null;
      if (kind === "undo") { assert.equal(apply().rolledBack, false); fixed = p.snapshot(); }
      const stopped = stopAt(n, half, kind === "apply" ? apply : () => undo(p.root, { dir: p.dir }));
      if (!stopped) break;
      points++;
      bury(p.dir);
      const name = `${kind} stopped at ${n}${half ? " (half)" : ""}, then ${next}`;
      const broken = p.snapshot();
      const isStart = (s) => JSON.stringify(s) === JSON.stringify(start);
      const whole = (s) => isStart(s) || (s["src" + path.sep + "x.js"].includes("process.env") && s["src" + path.sep + "y.js"] === "const y = process.env.STRIPE_SECRET_KEY;\n" && ("src" + path.sep + "made" + path.sep + "new.js") in s);
      if (next === "preview") {
        let refused = null;
        try { buildPlan(p.root, { fixers: z, dir: p.dir }); } catch (error) { refused = error; }
        assert.deepEqual(p.snapshot(), broken, `${name}: a preview changes nothing`);
        if (refused) assert.match(refused.message, /--undo/, name);
        else assert.ok(whole(broken), `${name}: a preview of half-done work`);
      }
      if (next === "apply") {
        const r = applyPlan(p.root, { fixers: z, include: [1], authorize: yes, dir: p.dir });
        assert.equal(r.rolledBack, false, `${name}: ${r.reason}`);
        assert.ok(!p.read("src/z.js").includes(KEY3), name);
        undo(p.root, { dir: p.dir });
        const after = p.snapshot();
        assert.ok(whole(after), `${name}: torn or mixed files`);
        if (fixed && JSON.stringify(broken) !== JSON.stringify(fixed)) assert.deepEqual(after, start, `${name}: the undo had started`);
        continue;
      }
      try { undo(p.root, { dir: p.dir }); } catch (error) { assert.match(error.message, /nothing to undo/i, name); }
      assert.deepEqual(p.snapshot(), start, name);
    }
  }
  t.diagnostic(`${points} stops`);
  assert.ok(points > 150, String(points));
});

test("3: originals are deleted only after the files on disk were read back", (t) => {
  const p = project(t, { "src/x.js": `const x = "${KEY}";\n` });
  const start = p.snapshot();
  applyPlan(p.root, { fixers: keyFixer(), include: [1], authorize: yes, dir: p.dir });
  // The disk loses the write without an error.
  const real = fs.writeSync;
  fs.writeSync = (fd, b, ...a) => (Buffer.isBuffer(b) && b.includes(KEY) && !b.includes('"files"') ? b.length : real(fd, b, ...a));
  try { assert.throws(() => undo(p.root, { dir: p.dir })); } finally { fs.writeSync = real; }
  undo(p.root, { dir: p.dir, keepEdits: true });
  if (p.read("src/x.js") !== start[path.join("src", "x.js")]) assert.ok(p.holds(KEY), "the original is still there");
});

// ---- 4: what a diff shows ------------------------------------------------------------------------
test("4: a diff holds changed lines only, and no value from the project that is not part of the fix", (t) => {
  const hidden = ["hunter2", "tok-abc", "smtpPw1", "shortpw", "dXNlcjpw", "tmplpw", "cmtpw", "81726354", "rgxpw", "nextline", "proseword", "pypw", "docpw", "copied1"];
  const p = project(t, {
    "README.md": `DB_PASSWORD=hunter2\nADMIN_TOKEN: tok-abc\nSTRIPE_SECRET_KEY=${KEY}\nSMTP_PASS=smtpPw1\nThe password proseword goes with ${KEY2} and hunter2\n`,
    "env.example": `DB_PASSWORD=hunter2\nSTRIPE_SECRET_KEY=${KEY}\nSMTP_PASS=smtpPw1\n`,
    "src/one.js": `const before = "nextline";\nconnect({ pass: "shortpw", auth: 'Basic dXNlcjpw', pin: 81726354, t: \`a \${f("tmplpw")} b\`, r: s.replace(/'/g, 'rgxpw'), key: "${KEY}" }); // cmtpw\nconst after = "nextline";\n`,
    "src/two.py": `x = """\ndocpw """; call(password='pypw', key="${KEY}")  # cmtpw\n`,
    "src/copy.js": `send({ pw: "copied1", key: "${KEY}" });\n`,
  });
  const fixers = [{ id: "any", rules: ["secrets.stripe-secret", "secrets.in-docs", "secrets.test-data"], propose(ctx, f) {
    const text = ctx.read(f.file);
    if (f.file === "src/copy.js") return { tier: "review", title: "t", why: "w", secrets: [], manual: [], edits: [{ file: f.file, start: 0, end: text.length - 1, text: 'send({ pw: "copied1", key: process.env.K, timeout: 60_000, mode: "fixed" });' }] };
    const edits = [...text.matchAll(/"?sk_live_[A-Za-z0-9]+"?/g)].map((m) => ({ file: f.file, start: m.index, end: m.index + m[0].length, text: "FROM_ENV" }));
    return { tier: "review", title: "t", why: "w", secrets: [], manual: [], edits };
  } }];
  const plan = buildPlan(p.root, { fixers, dir: p.dir });
  assert.deepEqual(plan.items.map((i) => i.file).sort(), ["README.md", "env.example", "src/copy.js", "src/one.js", "src/two.py"].filter((f) => plan.items.some((i) => i.file === f)).sort());
  assert.ok(plan.items.length >= 4, plan.items.map((i) => i.file).join());
  const mcp = JSON.stringify(planFixes(p.root, { fixers, dir: p.dir }));
  for (const s of [...hidden, KEY, KEY2]) {
    assert.ok(!JSON.stringify(plan).includes(s), `the plan shows ${s.slice(0, 10)}`);
    assert.ok(!mcp.includes(s), `MCP shows ${s.slice(0, 10)}`);
  }
  for (const i of plan.items) for (const line of i.diff.split("\n")) assert.match(line, /^(?:--- |\+\+\+ |@@ |[-+])/, "no unchanged line");
  const diff = (file) => plan.items.find((i) => i.file === file).diff;
  assert.match(diff("src/one.js"), /^@@ -2,1 \+2,1 @@$/m);
  assert.match(diff("src/one.js"), /^-connect\(\{ pass: "\[redacted\]", auth: '\[redacted\]'/m);
  assert.match(diff("src/one.js"), /^\+connect\(.*FROM_ENV/m);
  assert.match(diff("README.md"), /^\+STRIPE_SECRET_KEY=FROM_ENV$/m);
  assert.match(diff("src/copy.js"), /^\+send\(\{ pw: "\[redacted\]", key: process\.env\.K, timeout: 60_000, mode: "fixed" \}\);$/m, "the fix itself stays readable");
});

// ---- 10: verify ----------------------------------------------------------------------------------
test("10: a key that was split, encoded or moved anywhere in the project is found again", (t) => {
  const source = `const stripe = make("${KEY}");\n`;
  const half = 20, a = KEY.slice(0, half), b = KEY.slice(half);
  const clean = 'const stripe = make(load());\n';
  const hide = {
    "joined with +": { "src/pay.js": `const stripe = make("${a}" +\n  '${b}');\n` },
    "joined from a list": { "src/pay.js": `const stripe = make(["${a}", "${b}"].join(""));\n` },
    "two variables": { "src/pay.js": `const a = "${a}";\nconst b = "${b}";\nconst stripe = make(a + b);\n` },
    "base64": { "src/pay.js": `const stripe = make(atob("${Buffer.from(KEY).toString("base64")}"));\n` },
    "base64 of more text": { "src/pay.js": `const stripe = make(atob("${Buffer.from("key=" + KEY + ";").toString("base64url")}"));\n` },
    "hex": { "src/pay.js": `const stripe = make(hex("${Buffer.from(KEY).toString("hex")}"));\n` },
    "dist": { "src/pay.js": clean, "dist/key.js": `export default "${KEY}";\n` },
    "a test": { "src/pay.js": clean, "tests/key.test.js": `export default "${KEY}";\n` },
    "a lock file": { "src/pay.js": clean, "key.lock": KEY },
    "a dependency": { "src/pay.js": clean, "node_modules/x/index.js": `module.exports="${KEY}"` },
    "a binary file": { "src/pay.js": clean, "key.bin": Buffer.concat([Buffer.from([0, 1, 255]), Buffer.from(KEY)]) },
  };
  for (const [name, files] of Object.entries(hide)) {
    const p = project(t, { "src/pay.js": source, "package.json": '{"name":"a"}\n' });
    const plan = buildPlan(p.root, { fixers: keyFixer(), dir: p.dir });
    assert.ok(!p.holds(KEY), "only a salted hash is kept");
    for (const [rel, body] of Object.entries(files)) p.write(rel, body);
    const v = verifyFixes(p.root, { planId: plan.id, dir: p.dir });
    const where = Object.keys(files).at(-1);
    assert.equal(v.nothingDetected, false, name);
    assert.equal(v.keysNotFound.length, 0, name);
    assert.ok(v.unproven.some((f) => f.file === "src/pay.js" && f.reason.includes(where)), `${name}: ${JSON.stringify(v.unproven)}`);
    assert.ok(!JSON.stringify(v).includes(KEY));
  }
  const p = project(t, { "src/pay.js": source, ".gitignore": ".env\n" }, { git: true });
  const plan = buildPlan(p.root, { fixers: keyFixer(), dir: p.dir });
  p.write("src/pay.js", clean);
  p.write(".env", `STRIPE_SECRET_KEY=${KEY}\n`);
  const v = verifyFixes(p.root, { planId: plan.id, dir: p.dir });
  assert.equal(v.nothingDetected, true, "an ignored env file is where a key belongs");
  assert.deepEqual(v.keysNotFound.map((f) => f.file), ["src/pay.js"]);
  const list = verifyFixes(p.root, { findings: [{ ruleId: "secrets.stripe-secret", file: "src/pay.js" }], dir: p.dir });
  assert.deepEqual([list.keysNotFound.length, list.noLongerDetected.length], [0, 1], "without a plan there is no hash to look for");
  assert.match(list.noLongerDetected[0].reason, /plan_id/);
});

test("10: nothing but a key search is called more than no longer detected, and each says why", (t) => {
  const server = `import OpenAI from "openai";\nimport express from "express";\nconst app = express();\nconst openai = new OpenAI();\napp.post("/api/chat", async (req, res) => {\n  const r = await openai.chat.completions.create({ model: "gpt-4o", messages: req.body.messages });\n  res.json(r);\n});\n`;
  const p = project(t, { "server.js": server, "package.json": '{"name":"a","dependencies":{"express":"4","openai":"4"}}\n', "README.md": "# App\n",
    "supabase/migrations/001_a.sql": "create table public.notes (id uuid primary key, user_id uuid, body text);\n", "src/lib/supabase.ts": 'import { createClient } from "@supabase/supabase-js";\nexport const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY);\n' });
  const plan = buildPlan(p.root, { dir: p.dir });
  const rules = plan.unfixed.map((f) => f.ruleId);
  assert.ok(rules.includes("ai-spend.no-rate-limit") && rules.includes("supabase.rls-not-enabled"), rules.join());
  p.write("server.js", server.replace('const app', 'import rateLimit from "express-rate-limit";\nconst unused = rateLimit({ windowMs: 60000, max: 5 });\nconst app'));
  p.write("notes/todo.sql", "alter table public.notes enable row level security;\n");
  const v = verifyFixes(p.root, { planId: plan.id, dir: p.dir });
  assert.ok(!("verified" in v) && !("fixed" in v));
  const reason = (id) => v.noLongerDetected.find((f) => f.ruleId === id)?.reason ?? "";
  assert.match(reason("ai-spend.no-rate-limit"), /not .*use/i);
  assert.match(reason("supabase.rls-not-enabled"), /database/i);
  assert.ok(v.noLongerDetected.every((f) => f.reason));
  assert.deepEqual(v.keysNotFound, []);
  assert.doesNotMatch(JSON.stringify(v), /\b(?:proven|verified)\b/);
});

// ---- 11: a way out -------------------------------------------------------------------------------
test("11: undo with edited files keeps the user's work and hands over the originals outside the project", (t) => {
  const files = { "src/x.js": `const x = "${KEY}";\n`, "src/y.js": `const y = "${KEY2}";\n` };
  for (const crash of [false, true]) {
    const p = project(t, files);
    const apply = () => applyPlan(p.root, { fixers: keyFixer(), include: [1, 2], authorize: yes, dir: p.dir });
    fs.mkdirSync(p.dir, { mode: 0o700 });
    if (crash) {
      const real = fs.ftruncateSync;
      let n = 0;
      fs.ftruncateSync = (...a) => { real(...a); if (++n === 2) { fs.ftruncateSync = real; fs.renameSync = () => { throw new Error("x"); }; } };
      const rename = fs.renameSync;
      let renames = 0;
      fs.renameSync = (...a) => { if (n === 2) throw new Error("stopped"); renames++; return rename(...a); };
      const over = fs.openSync;
      fs.openSync = (f, flags, ...a) => { if (n === 2 && flags !== "r" && typeof flags === "number" && flags & fs.constants.O_RDWR) throw new Error("stopped"); return over(f, flags, ...a); };
      try { assert.throws(apply); } finally { fs.ftruncateSync = real; fs.renameSync = rename; fs.openSync = over; }
      bury(p.dir);
    } else apply();
    p.write("src/x.js", "my own work\n");
    assert.throws(() => undo(p.root, { dir: p.dir }), (e) => /src\/x\.js/.test(e.message) && /--undo --keep-edits/.test(e.message));
    assert.equal(p.read("src/x.js"), "my own work\n");
    const r = undo(p.root, { dir: p.dir, keepEdits: true });
    assert.deepEqual(r.restored, ["src/y.js"]);
    assert.equal(p.read("src/y.js"), files["src/y.js"]);
    assert.equal(p.read("src/x.js"), "my own work\n");
    assert.deepEqual(r.kept.map((k) => k.file), ["src/x.js"]);
    assert.equal(fs.readFileSync(r.kept[0].original, "utf8"), files["src/x.js"]);
    assert.ok(path.relative(p.root, r.kept[0].original).startsWith(".."), "a copy can hold a secret, so it is never in the project");
    assert.equal(fs.readdirSync(path.dirname(r.kept[0].original)).length, 1, "only the original that was needed");
    buildPlan(p.root, { fixers: keyFixer(), dir: p.dir });
    assert.throws(() => undo(p.root, { dir: p.dir }), /nothing to undo/i);
  }
});

test("11: an undo that keeps edits can be stopped at any write and run again", (t) => {
  const files = { "src/x.js": `const x = "${KEY}";\n`, "src/y.js": `const y = "${KEY2}";\n` };
  for (let n = 1; ; n++) {
    const p = project(t, files);
    applyPlan(p.root, { fixers: keyFixer(), include: [1, 2], authorize: yes, dir: p.dir });
    p.write("src/x.js", "my own work\n");
    if (!stopAt(n, true, () => undo(p.root, { dir: p.dir, keepEdits: true }))) { assert.ok(n > 15, String(n)); break; }
    bury(p.dir);
    try { undo(p.root, { dir: p.dir, keepEdits: true }); } catch (error) { assert.match(error.message, /nothing to undo/i, "stop " + n); }
    assert.equal(p.read("src/x.js"), "my own work\n", "stop " + n);
    assert.equal(p.read("src/y.js"), files["src/y.js"], "stop " + n);
    const kept = fs.readdirSync(p.dir).filter((d) => d.startsWith("originals-")).map((d) => path.join(p.dir, d, "src", "x.js"));
    assert.ok(kept.length && kept.every((f) => fs.readFileSync(f, "utf8") === files["src/x.js"]), "stop " + n);
  }
});

test("11: a leftover lock never blocks for good, and a live one is respected and named", async (t) => {
  const p = project(t, { "src/x.js": `const x = "${KEY}";\n` });
  const apply = () => { const r = applyPlan(p.root, { fixers: keyFixer(), include: [1], authorize: yes, dir: p.dir }); undo(p.root, { dir: p.dir }); return r; };
  const names = [];
  const open = fs.openSync;
  fs.openSync = (f, ...a) => { if (String(f).endsWith(".lock")) names.push(f); return open(f, ...a); };
  try { apply(); } finally { fs.openSync = open; }
  const lock = names.find((f) => !f.includes("salt"));
  const put = (file, text, age) => { fs.writeFileSync(file, text); const at = new Date(Date.now() - age); fs.utimesSync(file, at, at); };
  const other = spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], { stdio: "ignore" });
  t.after(() => other.kill());
  await new Promise((done) => other.on("spawn", done));

  put(lock, String(other.pid), 0);
  fs.utimesSync(lock, new Date(Date.now() + 1000), new Date(Date.now() + 1000));
  assert.throws(apply, (e) => /Another fix is running/.test(e.message) && e.message.includes(lock));
  const kill = process.kill;
  process.kill = () => { throw Object.assign(new Error("kill EPERM"), { code: "EPERM" }); };
  try { assert.throws(apply, /Another fix is running/); } finally { process.kill = kill; }
  fs.unlinkSync(lock);

  put(lock, String(other.pid), 3600_000);
  assert.equal(apply().rolledBack, false, "the number now belongs to a program that started later");
  put(lock, "", 60_000);
  assert.equal(apply().rolledBack, false, "stopped before the number was written");
  put(lock, String(gone), 60_000);
  put(lock + ".recover", "", 3600_000);
  assert.equal(apply().rolledBack, false, "stopped while taking over a lock");
});

// ---- 12 and 13: what is kept for a purchase, and who is refused ------------------------------------
const PAY = `// pay\nimport "dotenv/config";\nconst stripe = make("${KEY}");\nexport default stripe;\n`;
const ENV = "DATABASE_URL=postgres://localhost/unrelatedvalue\nOTHER_TOKEN=unrelated-secret-1\n";
/** Code, example file and env file in one change. No fixer writes a key, so the env line holds a plain setting. */
const mover = [{ id: "move", rules: ["secrets.stripe-secret"], propose(ctx, f) {
  const p = replaceKey(ctx, f);
  if (!p) return null;
  const add = (file, line) => { const now = ctx.read(file); return now === null ? { file, create: true, text: line + "\n" } : { file, start: now.length, end: now.length, text: now.endsWith("\n") ? line + "\n" : "\n" + line }; };
  p.secrets.push("postgres://localhost/unrelatedvalue", "unrelated-secret-1");
  p.edits.push(add(".env.example", "STRIPE_SECRET_KEY="), add(".env", "STRIPE_KEY_SOURCE=vault"));
  return p;
} }];
function bought(t) {
  const p = project(t, { "src/pay.js": PAY, ".env": ENV, ".gitignore": ".env\n" }, { git: true });
  p.preview = () => buildPlan(p.root, { fixers: mover, dir: p.dir, offer: true });
  p.digest = p.preview().digest;
  p.apply = (root = p.root) => applyPlan(root, { fixers: mover, include: [1], dir: p.dir, authorize: (plan, covers) => covers(p.digest) });
  return p;
}

test("12: a saved offer holds no raw value, and saved data goes when nothing needs it", (t) => {
  const p = bought(t);
  const raw = [KEY, "unrelatedvalue", "unrelated-secret-1"];
  for (const s of raw) assert.ok(!p.holds(s), "after the preview");
  p.write("src/extra.js", "export {};\n");
  fs.appendFileSync(p.at("src/pay.js"), "// mine\n"); // the digest is another one now, so the saved offer is used
  assert.equal(p.apply().rolledBack, false);
  assert.ok(p.read(".env").endsWith("STRIPE_KEY_SOURCE=vault\n"));
  assert.ok(!p.read(".env").includes(KEY), "no key is written");
  assert.ok(p.holds(KEY), "undo needs the original");
  undo(p.root, { dir: p.dir });
  for (const s of raw) assert.ok(!p.holds(s), "after undo");

  const offers = () => fs.readdirSync(p.dir).filter((n) => n.startsWith("fix-offer-"));
  p.write("src/pay.js", PAY.replace("// pay", "// other"));
  const unused = p.preview().digest;
  fs.writeFileSync(path.join(p.dir, "fix-x.pending.1.tmp"), KEY); // left by a stopped write
  const old = new Date(Date.now() - 200 * 86400_000);
  for (const n of fs.readdirSync(p.dir)) fs.utimesSync(path.join(p.dir, n), old, old);
  p.write("src/pay.js", PAY.replace("// pay", "// third"));
  p.preview();
  assert.ok(!offers().some((n) => n.includes(unused)), "an offer nobody used expires");
  assert.ok(offers().some((n) => n.includes(p.digest)), "one that was used stays");
  assert.ok(!p.holds(KEY), "a leftover draft is removed");
});

test("13: ordinary work after buying does not block the bought change", (t) => {
  const crlf = (s) => s.replace(/\n/g, "\r\n");
  const cases = {
    "a variable added to .env": (p) => fs.appendFileSync(p.at(".env"), "NEW_FLAG=1\n"),
    "a variable added above": (p) => p.write(".env", "FIRST=1\n" + ENV),
    ".env without a last line break": (p) => p.write(".env", ENV + "NEW_FLAG=1"),
    ".env.example created": (p) => p.write(".env.example", "DATABASE_URL=\n"),
    ".env.example that already names it": (p) => p.write(".env.example", "STRIPE_SECRET_KEY=your-key\n"),
    "CRLF": (p) => { for (const f of ["src/pay.js", ".env", ".gitignore"]) p.write(f, crlf(p.read(f))); },
    "CRLF and an edit above": (p) => p.write("src/pay.js", crlf("// more\n" + PAY)),
  };
  for (const [name, change] of Object.entries(cases)) {
    const p = bought(t);
    change(p);
    const before = p.snapshot();
    const r = p.apply();
    assert.equal(r.rolledBack, false, `${name}: ${r.reason}`);
    assert.ok(p.read("src/pay.js").includes("make(process.env.STRIPE_SECRET_KEY);"), name);
    const eol = p.read(".env").includes("\r\n") ? "\r\n" : "\n";
    const env = before[".env"];
    assert.equal(p.read(".env"), env + (env.endsWith("\n") ? "" : eol) + `STRIPE_KEY_SOURCE=vault${env.endsWith("\n") ? eol : ""}`.trimEnd() + (p.read(".env").endsWith("\n") ? eol : ""), name);
    assert.equal(p.read(".env.example").match(/STRIPE_SECRET_KEY=/g).length, 1, name);
    if (name.startsWith("CRLF")) assert.doesNotMatch(p.read("src/pay.js"), /[^\r]\n/);
    undo(p.root, { dir: p.dir });
    assert.deepEqual(p.snapshot(), before, name);
  }
  const p = bought(t);
  p.write(".env", ENV + "STRIPE_KEY_SOURCE=another-value\n");
  const before = p.snapshot();
  assert.throws(p.apply, (e) => /STRIPE_KEY_SOURCE/.test(e.message) && /\.env/.test(e.message) && !e.message.includes("another-value"));
  assert.deepEqual(p.snapshot(), before, "a value the user set is never replaced");
});

test("13: a renamed or moved folder keeps its purchase and its undo; a copy has neither", (t) => {
  const p = bought(t);
  const start = p.snapshot();
  const first = p.root;
  const copy = path.join(p.parent, "copy");
  fs.cpSync(p.root, copy, { recursive: true });
  const move = (to) => { fs.renameSync(p.root, to); p.root = to; };
  move(path.join(p.parent, "renamed"));
  assert.throws(() => p.apply(copy), /one project folder/);
  assert.equal(p.apply().rolledBack, false);
  fs.mkdirSync(path.join(p.parent, "deeper"));
  move(path.join(p.parent, "deeper", "again"));
  undo(p.root, { dir: p.dir });
  assert.deepEqual(p.snapshot(), start);
  assert.equal(p.apply().rolledBack, false, "still covered after undo and a second move");
  assert.throws(() => p.apply(copy), /one project folder/);
  fs.renameSync(copy, first);
  assert.throws(() => p.apply(first), (e) => /one project folder/.test(e.message) && /original folder/.test(e.message), "a copy at the old path is still a copy");
  assert.throws(() => undo(first, { dir: p.dir }), /nothing to undo/i);
  undo(p.root, { dir: p.dir });
  assert.deepEqual(p.snapshot(), start);
});
