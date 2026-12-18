// The engine behind caelo --fix. Small fake fixers stand in for the real ones; the projects are real
// folders scanned by the real scanner. Key-shaped values are joined from parts, so Caelo scanning its own
// repository still finds nothing.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { applyPlan, buildPlan, fixableCount, purchaseClaims, undo } from "../lib/fix/engine.js";
import { repairReceipt } from "../lib/fix/evidence.js";
import { verifyFixes } from "../lib/fix/verify.js";
import { EXCLUDE_DIRS, BINARY_EXT, SKIP_NAMES, openProject } from "../lib/fix/project.js";
import { placeChanges, recordOf } from "../lib/fix/purchase.js";
import { FIX_RELEASE, grantAuthorizer } from "../lib/fix/release.js";
import { scanDir } from "../lib/scan.js";

process.env.GIT_CEILING_DIRECTORIES = os.tmpdir();
const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const ENGINE = pathToFileURL(path.join(ROOT, "lib", "fix", "engine.js")).href;
const KEY = ["sk_live_", "51H8xWpackedQ7rLkeyR4n9w2Tz6Mb8vC3dEF"].join("");
const KEY2 = ["sk_live_", "72Kp4VbnGt9sXqLmW3cYh8RzDf5Jw6Ae1uNo"].join("");
const KEY3 = ["sk_live_", "93Tm6QwzHx2vYcJkP8fBg5LrNs4Dt7Ue0aKi"].join("");
const PASSWORD = "unitLocalValue3498zQ";
const yes = () => true;

// ---- fake fixers ---------------------------------------------------------------------------------
const ignoreFixer = {
  id: "fake-ignore",
  rules: ["env.not-ignored"],
  propose(ctx, f) {
    const now = ctx.read(".gitignore");
    const base = { tier: "safe", title: "Ignore the env file", why: "Git can see it.", secrets: [], manual: ["Rotate anything already shared."] };
    if (now === null) return ctx.exists(".gitignore") ? null : { ...base, edits: [{ file: ".gitignore", create: true, text: `/${f.file}\n` }] };
    return { ...base, edits: [{ file: ".gitignore", start: now.length, end: now.length, text: `${now && !now.endsWith("\n") ? "\n" : ""}/${f.file}\n` }] };
  },
};
const keyFixer = {
  id: "fake-key",
  rules: ["secrets.stripe-secret"],
  propose(ctx, f) {
    const text = ctx.read(f.file);
    if (text === null) return null;
    let from = 0;
    for (let n = 1; n < f.line; n++) from = text.indexOf("\n", from) + 1;
    const m = /"(sk_live_[A-Za-z0-9]+)"/.exec(text.slice(from));
    if (!m) return null;
    const start = from + m.index;
    return { tier: "review", title: "Read the key from the environment", why: "The key is in source.", secrets: [m[1]], manual: ["Revoke the old key."],
      edits: [{ file: f.file, start, end: start + m[0].length, text: "process.env.STRIPE_SECRET_KEY" }] };
  },
};
const fixers = [ignoreFixer, keyFixer];
const only = (edits, extra = {}) => [{ id: "fake-one", rules: ["secrets.stripe-secret"], propose: (ctx, f) => ({
  tier: "review", title: "t", why: "w", secrets: [KEY], manual: [], edits: typeof edits === "function" ? edits(ctx, f) : edits, ...extra }) }];

function project(t, files, { git = true } = {}) {
  const parent = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "caelo-fix-")));
  t.after(() => fs.rmSync(parent, { recursive: true, force: true }));
  const root = path.join(parent, "work");
  fs.mkdirSync(root);
  const at = (rel) => path.join(root, ...rel.split("/"));
  for (const [rel, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(at(rel)), { recursive: true });
    fs.writeFileSync(at(rel), body);
  }
  const run = (...args) => execFileSync("git", ["-C", root, ...args], { stdio: "pipe", windowsHide: true });
  if (git) run("init", "-q");
  const snapshot = () => {
    const out = {};
    const walk = (dir) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        if (e.name === ".git") continue;
        const full = path.join(dir, e.name), rel = path.relative(root, full).split(path.sep).join("/");
        if (e.isDirectory()) { out[rel + "/"] = "dir"; walk(full); }
        else if (e.isFile()) out[rel] = fs.readFileSync(full).toString("hex") + ":" + (fs.statSync(full).mode & 0o777).toString(8);
      }
    };
    walk(root);
    return out;
  };
  return { parent, root, at, git: run, dir: path.join(parent, "state"), snapshot, read: (rel) => fs.readFileSync(at(rel), "utf8") };
}
const PAY = `// pay\nconst stripe = "${KEY}";\nexport default stripe;\n`;
const basic = () => ({ "src/pay.js": PAY, ".env": `DATABASE_PASSWORD=${PASSWORD}\n`, "readme.txt": "notes\n" });
const numberOf = (plan, id) => plan.items.find((i) => i.id === id).n;

const twoKeys = () => ({ "src/a.js": `const a = "${KEY}";\n`, "src/b.js": `const b = "${KEY2}";\n` });
const twoFixers = [{ ...keyFixer, id: "two" }];
/** A script that applies both changes of twoKeys() in its own process, after `setup` has patched fs. */
function child(p, setup) {
  const file = path.join(p.parent, "child.mjs");
  fs.writeFileSync(file, `
import fs from "node:fs";
import path from "node:path";
const { applyPlan } = await import(${JSON.stringify(ENGINE)});
const root = ${JSON.stringify(p.root)};
const fixers = [{ id: "two", rules: ["secrets.stripe-secret"], propose(ctx, f) {
  const text = ctx.read(f.file), m = /"(sk_live_[A-Za-z0-9]+)"/.exec(text);
  return { tier: "review", title: "t", why: "w", secrets: [m[1]], manual: [], edits: [{ file: f.file, start: m.index, end: m.index + m[0].length, text: "process.env.K" }] };
} }];
const die = () => { process.kill(process.pid, "SIGKILL"); for (;;); };
const isEdit = (b) => Buffer.isBuffer(b) && b.includes("process.env.K");
${setup}
try {
  const r = applyPlan(root, { fixers, include: [1, 2], authorize: () => true, dir: ${JSON.stringify(p.dir)} });
  console.log(r.rolledBack ? "rolled back: " + r.reason : "applied " + r.applied.length);
} catch (error) { console.log("refused: " + error.message); }
`);
  return file;
}

// ---- plan ----------------------------------------------------------------------------------------
test("a plan numbers the changes, masks every secret, writes nothing to the project and keeps its digest", (t) => {
  const p = project(t, basic());
  const before = p.snapshot();
  const plan = buildPlan(p.root, { fixers, dir: p.dir });
  assert.deepEqual(p.snapshot(), before);
  assert.match(plan.digest, /^[a-f0-9]{64}$/);
  assert.equal(plan.status, "completed");
  assert.equal(plan.score, 63);
  assert.deepEqual(plan.items.map((i) => [i.n, i.tier, i.ruleId, i.file]), [[1, "safe", "env.not-ignored", ".env"], [2, "review", "secrets.stripe-secret", "src/pay.js"]]);
  for (const key of ["n", "id", "ruleId", "file", "line", "tier", "title", "why", "diff", "manual"]) assert.ok(key in plan.items[0], key);
  assert.match(plan.items[0].diff, /^\+\/\.env$/m);
  assert.match(plan.items[1].diff, /^-const stripe = "\[redacted\]";$/m);
  assert.match(plan.items[1].diff, /^\+const stripe = process\.env\.STRIPE_SECRET_KEY;$/m);
  assert.match(plan.items[1].diff, /^@@ -2,1 \+2,1 @@$/m);
  assert.equal(buildPlan(p.root, { fixers, dir: p.dir }).digest, plan.digest, "the same project gives the same plan");
  for (const name of fs.readdirSync(p.dir)) {
    const saved = fs.readFileSync(path.join(p.dir, name), "utf8");
    assert.ok(!saved.includes(KEY) && !saved.includes(PASSWORD), "a preview saves no raw value");
  }
  fs.appendFileSync(p.at("src/pay.js"), "// edit\n");
  assert.notEqual(buildPlan(p.root, { fixers, dir: p.dir }).digest, plan.digest, "a touched file changed");
  const other = project(t, basic());
  assert.notEqual(buildPlan(other.root, { fixers, dir: p.dir }).digest, plan.digest, "another project");
});

test("a secret never appears in a plan or a result, even where the fixer forgot to name it", (t) => {
  const jwt = ["eyJ", "hbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.c2lnbmF0dXJlMTIzNDU2"].join("");
  const dbUrl = ["postgres://app:", "hunterTwo99", "@db.internal.net/x"].join("");
  const p = project(t, {
    "src/pay.js": `const near = "${jwt}";\nconst url = "${dbUrl}";\nconst password = "plainWordsOnly";\nconst stripe = "${KEY}";\n`,
    ".env": `DATABASE_PASSWORD=${PASSWORD}\nMULTI="first-part\nsecond-part-value"\n# OLD=${PASSWORD}x\n`,
  });
  const leaky = [{ ...keyFixer, propose: (c, f) => ({ ...keyFixer.propose(c, f), secrets: [], title: `Replace ${KEY}`, why: `It is ${KEY}`, manual: [`Revoke ${KEY}`] }) },
    { id: "env-edit", rules: ["env.not-ignored"], propose: () => ({ tier: "review", title: "t", why: "w", secrets: [], manual: [], edits: [{ file: ".env", start: 0, end: 0, text: "# note\n" }] }) }];
  const clean = (v) => { for (const s of [KEY, PASSWORD, jwt, "hunterTwo99", "plainWordsOnly", "second-part-value", "first-part"]) assert.ok(!JSON.stringify(v).includes(s), `leaked ${s.slice(0, 6)}`); };
  const plan = buildPlan(p.root, { fixers: leaky, dir: p.dir });
  assert.equal(plan.items.length, 2);
  clean(plan);
  let seen;
  const result = applyPlan(p.root, { fixers: leaky, include: [numberOf(plan, "fake-key")], dir: p.dir, authorize: (x) => { seen = x; return true; } });
  assert.equal(result.rolledBack, false, result.reason);
  clean(seen);
  clean(result);
});

test("several findings solved by one edit are one item, and whole-line additions to one ignore file merge", (t) => {
  const p = project(t, { ".env": `A_SECRET=${PASSWORD}\n`, "api/.env": `B_SECRET=${PASSWORD}\n`, "keep.txt": "x" });
  assert.equal(buildPlan(p.root, { fixers, dir: p.dir }).items.length, 2);
  const result = applyPlan(p.root, { fixers, authorize: yes, dir: p.dir });
  assert.equal(result.rolledBack, false, result.reason);
  assert.equal(p.read(".gitignore"), "/.env\n/api/.env\n");
  undo(p.root, { dir: p.dir });
  fs.writeFileSync(p.at(".gitignore"), "build");
  applyPlan(p.root, { fixers, authorize: yes, dir: p.dir });
  assert.equal(p.read(".gitignore"), "build\n/.env\n/api/.env\n");
  undo(p.root, { dir: p.dir });
  assert.equal(p.read(".gitignore"), "build");
  const one = [{ ...ignoreFixer, propose: () => ({ tier: "safe", title: "t", why: "w", secrets: [], manual: [], edits: [{ file: ".gitignore", start: 5, end: 5, text: "\n.env\n" }] }) }];
  const merged = buildPlan(p.root, { fixers: one, dir: p.dir });
  assert.equal(merged.items.length, 1);
  assert.deepEqual(merged.items[0].findings.map((f) => f.file), [".env", "api/.env"]);
});

test("a conflict between two fixers goes to the next run; the rest of the plan stands", (t) => {
  const p = project(t, { "src/pay.js": PAY, ".env": `DATABASE_PASSWORD=${PASSWORD}\n` });
  const rival = { id: "rival", rules: ["env.not-ignored"], propose: (ctx) => {
    const at = ctx.read("src/pay.js").indexOf(KEY);
    return { tier: "review", title: "rival", why: "w", secrets: [], manual: [], edits: [{ file: "src/pay.js", start: at + 3, end: at + 9, text: "zzz" }] };
  } };
  const plan = buildPlan(p.root, { fixers: [keyFixer, rival], dir: p.dir });
  assert.deepEqual(plan.items.map((i) => i.id), ["fake-key"]);
  assert.deepEqual(plan.later.map((i) => i.ruleId), ["env.not-ignored"]);
  const insert = (id, rule, text) => ({ id, rules: [rule], propose: () => ({ tier: "review", title: id, why: "w", secrets: [], manual: [], edits: [{ file: "src/pay.js", start: 6, end: 6, text }] }) });
  const same = buildPlan(p.root, { fixers: [insert("a", "secrets.stripe-secret", "\nlet a;\n"), insert("b", "env.not-ignored", ", b")], dir: p.dir });
  assert.equal(same.items.length, 1, "two partial-line insertions at one point have no safe order");
  assert.equal(same.later.length, 1);
});

test("only an ignore rule for an untracked env file can be applied without being named", (t) => {
  const p = project(t, basic());
  const bold = [{ ...keyFixer, propose: (c, f) => ({ ...keyFixer.propose(c, f), tier: "safe" }) }, ignoreFixer];
  assert.equal(buildPlan(p.root, { fixers: bold, dir: p.dir }).items.find((i) => i.id === "fake-key").tier, "review");
  fs.writeFileSync(p.at(".gitignore"), "abc\n");
  const rewrite = [{ ...ignoreFixer, propose: (c, f) => ({ ...ignoreFixer.propose(c, f), edits: [{ file: ".gitignore", start: 0, end: 3, text: "/.env" }] }) }];
  assert.equal(buildPlan(p.root, { fixers: rewrite, dir: p.dir }).items[0].tier, "review", "replacing existing rules is not safe");
  const bare = project(t, basic(), { git: false });
  assert.equal(buildPlan(bare.root, { fixers, dir: bare.dir }).items.find((i) => i.id === "fake-ignore").tier, "review", "without git nobody knows that the file is untracked");
});

test("a fixer cannot leave the project, touch git data, dependencies or a nested repository, or use a hostile name", (t) => {
  const p = project(t, { "src/pay.js": PAY, "nested/app.js": "x\n", "node_modules/a/index.js": "x\n", "package-lock.json": "{}\n" });
  fs.mkdirSync(p.at("nested/.git"));
  fs.writeFileSync(path.join(p.parent, "outside.js"), "outside\n");
  const names = ["../outside.js", "src/../../outside.js", "/etc/passwd", "C:/Windows/x", "C:x", "..\\outside.js", "src\\new.js", ".git/hooks/post-checkout", ".GIT/config", "git~1/config",
    "src/.git/config", "a//b.js", "./a.js", "a/./b.js", "", "nul", "aux.js", "a.js:stream", "a.js.", "a.js ", "bad\nname.js", "bad\u202ename.js", "bad\u001b[31m.js", "nul\u0000.js",
    "nested/new.js", "node_modules/a/new.js", "dist/new.js", "x".repeat(500), 7, null];
  for (const file of names) {
    const plan = buildPlan(p.root, { fixers: only([{ file, create: true, text: "x\n" }]), dir: p.dir, save: false });
    assert.equal(plan.items.length, 0, `refused: ${JSON.stringify(file)}`);
    assert.equal(plan.unfixed.length, 1);
  }
  for (const file of ["../outside.js", "nested/app.js", "node_modules/a/index.js", "package-lock.json", "SRC/pay.js"])
    assert.equal(buildPlan(p.root, { fixers: only([{ file, start: 0, end: 1, text: "y" }]), save: false }).items.length, 0, file);
  let ctx;
  buildPlan(p.root, { fixers: [{ id: "x", rules: ["secrets.stripe-secret"], propose: (c) => { ctx = c; return null; } }], save: false });
  assert.equal(ctx.read("../outside.js"), null);
  assert.equal(ctx.exists("../outside.js"), false);
  assert.equal(ctx.read("src/pay.js"), PAY);
  assert.deepEqual(ctx.files(), ["nested/app.js", "src/pay.js"]);
  assert.equal(ctx.tracked("src/pay.js"), false);
});

test("malformed, impossible or crashing proposals are dropped and the finding stays open", (t) => {
  const p = project(t, { "src/pay.js": PAY, "data.json": '{"a":1}\n', "wide.js": `${"x".repeat(5000)}\n` });
  const plan = (edits, extra) => buildPlan(p.root, { fixers: only(edits, extra), save: false });
  const e = (o) => [{ file: "src/pay.js", start: 0, end: 0, text: "x\n", ...o }];
  const bad = [e({ start: -1 }), e({ end: 99999 }), e({ start: 5, end: 2 }), e({ start: 1.5, end: 2 }), e({ text: 5 }), e({ create: true }), e({ file: "missing.js" }), [], "no", e({ text: "" }),
    e({ text: "\ud800" }), [null], [{ file: "data.json", start: 0, end: 1, text: "" }], [{ file: "new.json", create: true, text: "{" }], [{ file: "wide.js", start: 1, end: 2, text: "y" }]];
  for (const edits of bad) assert.equal(plan(edits).items.length, 0, JSON.stringify(edits).slice(0, 80));
  assert.equal(plan(e({})).items.length, 1);
  assert.equal(plan(e({}), { tier: "manual" }).items.length, 0);
  assert.equal(plan(e({}), { tier: "sure" }).items.length, 0);
  assert.equal(buildPlan(p.root, { fixers: [{ id: "x", rules: ["secrets.stripe-secret"], propose() { throw new Error(KEY); } }], save: false }).unfixed.length, 1);
  assert.equal(plan([], { tier: "manual", manual: ["Revoke the key."] }).items[0].tier, "manual");
});

test("links and hard links are never read or written", (t) => {
  const p = project(t, { "src/pay.js": PAY });
  const outside = path.join(p.parent, "outside");
  fs.mkdirSync(outside);
  fs.writeFileSync(path.join(outside, "a.js"), "outside\n");
  fs.symlinkSync(outside, p.at("linked"), "junction");
  fs.linkSync(path.join(outside, "a.js"), p.at("src/hard.js"));
  for (const edit of [{ file: "linked/a.js", start: 0, end: 1, text: "y" }, { file: "linked/new.js", create: true, text: "y\n" }, { file: "src/hard.js", start: 0, end: 1, text: "y" }])
    assert.equal(buildPlan(p.root, { fixers: only([edit]), save: false }).items.length, 0, edit.file);
  try {
    fs.symlinkSync(path.join(outside, "a.js"), p.at("src/soft.js"), "file");
    assert.equal(buildPlan(p.root, { fixers: only([{ file: "src/soft.js", start: 0, end: 1, text: "y" }]), save: false }).items.length, 0);
    fs.unlinkSync(p.at("src/soft.js"));
  } catch (error) { if (error.code !== "EPERM") throw error; t.diagnostic("File symlinks need a Windows privilege; junctions were tested."); }
  // The folder becomes a link to a copy after the plan was authorized.
  const moved = path.join(p.parent, "moved");
  assert.throws(() => applyPlan(p.root, { fixers: [keyFixer], include: [1], dir: p.dir, authorize: () => {
    fs.renameSync(p.at("src"), moved); fs.symlinkSync(moved, p.at("src"), "junction"); return true;
  } }), /changed/i);
  assert.equal(fs.readFileSync(path.join(moved, "pay.js"), "utf8"), PAY);
  assert.equal(fs.readFileSync(path.join(outside, "a.js"), "utf8"), "outside\n");
  const link = path.join(p.parent, "project-link");
  fs.symlinkSync(p.root, link, "junction");
  assert.throws(() => buildPlan(link, { fixers, dir: p.dir }), /actual project/);
  assert.throws(() => buildPlan(os.homedir(), { fixers, dir: p.dir }), /project/);
  assert.throws(() => buildPlan(path.parse(p.root).root, { fixers, dir: p.dir }), /project/);
});

// ---- apply and undo ------------------------------------------------------------------------------
test("apply fixes and proves it, keeps mode, and undo restores every byte and removes created files", (t) => {
  const p = project(t, basic());
  if (process.platform !== "win32") fs.chmodSync(p.at("src/pay.js"), 0o750);
  const before = p.snapshot();
  const plan = buildPlan(p.root, { fixers, dir: p.dir });
  const safe = applyPlan(p.root, { fixers, authorize: yes, dir: p.dir });
  assert.deepEqual(safe.applied.map((i) => i.n), [1]);
  assert.equal(p.read("src/pay.js"), PAY, "a review change is never applied unless named");
  undo(p.root, { dir: p.dir });
  assert.deepEqual(p.snapshot(), before);
  const both = applyPlan(p.root, { fixers, include: [numberOf(plan, "fake-key")], authorize: yes, dir: p.dir });
  assert.equal(both.rolledBack, false, both.reason);
  assert.deepEqual([both.before, both.after, both.remaining.length], [63, 100, 0]);
  assert.ok(both.manual.includes("Revoke the old key."));
  assert.equal(p.read("src/pay.js"), PAY.replace(`"${KEY}"`, "process.env.STRIPE_SECRET_KEY"));
  if (process.platform !== "win32") assert.equal(fs.statSync(p.at("src/pay.js")).mode & 0o777, 0o750);
  p.git("check-ignore", "--quiet", "--", ".env");
  assert.deepEqual(undo(p.root, { dir: p.dir }).restored.sort(), [".gitignore", "src/pay.js"]);
  assert.deepEqual(p.snapshot(), before);
  assert.throws(() => undo(p.root, { dir: p.dir }), /nothing to undo/i);
});

test("a new file in a new folder is created, and undo removes both", (t) => {
  const p = project(t, { "src/pay.js": PAY });
  const before = p.snapshot();
  const withHelper = [{ ...keyFixer, propose: (c, f) => { const x = keyFixer.propose(c, f); x.edits.push({ file: "src/lib/deep/key.js", create: true, text: "export const a = 1;\n" }); return x; } }];
  assert.equal(applyPlan(p.root, { fixers: withHelper, include: [1], authorize: yes, dir: p.dir }).rolledBack, false);
  assert.equal(p.read("src/lib/deep/key.js"), "export const a = 1;\n");
  undo(p.root, { dir: p.dir });
  assert.deepEqual(p.snapshot(), before);
});

test("CRLF, a BOM and UTF-16 survive; a file that is not valid text is left alone", (t) => {
  const crlf = `// pay\r\nconst stripe = "${KEY}";\r\nexport default 1;`;
  const utf8Bom = Buffer.from([0xef, 0xbb, 0xbf]), utf16Bom = Buffer.from([0xff, 0xfe]);
  const p = project(t, { "a.js": Buffer.concat([utf8Bom, Buffer.from(crlf)]), "b.js": Buffer.concat([utf16Bom, Buffer.from(crlf.replace(KEY, KEY2), "utf16le")]),
    "c.js": Buffer.concat([Buffer.from(`const k = "${KEY}"; // caf`), Buffer.from([0xe9, 0x0a])]) });
  const before = p.snapshot();
  const add = [{ ...keyFixer, propose: (c, f) => { const x = keyFixer.propose(c, f); if (x) x.edits.push({ file: f.file, start: 0, end: 0, text: "// one\n// two\n" }); return x; } }];
  const plan = buildPlan(p.root, { fixers: add, dir: p.dir });
  assert.deepEqual(plan.items.map((i) => i.file), ["a.js", "b.js"]);
  assert.deepEqual(plan.unfixed.map((f) => f.file), ["c.js"]);
  const result = applyPlan(p.root, { fixers: add, include: [1, 2], authorize: yes, dir: p.dir });
  assert.equal(result.rolledBack, false, result.reason);
  const want = "// one\r\n// two\r\n" + crlf.replace(`"${KEY}"`, "process.env.STRIPE_SECRET_KEY");
  assert.deepEqual(fs.readFileSync(p.at("a.js")), Buffer.concat([utf8Bom, Buffer.from(want)]));
  assert.deepEqual(fs.readFileSync(p.at("b.js")), Buffer.concat([utf16Bom, Buffer.from(want, "utf16le")]));
  undo(p.root, { dir: p.dir });
  assert.deepEqual(p.snapshot(), before);
  const split = only((c) => { const at = c.read("a.js").indexOf("\n"); return [{ file: "a.js", start: at, end: at, text: " // x" }]; });
  assert.equal(buildPlan(p.root, { fixers: split, save: false }).items.length, 0, "an edit between CR and LF would break the line ending");
});

test("a read-only file is not planned, and one that becomes read-only stops the apply before any write", (t) => {
  const p = project(t, twoKeys());
  fs.chmodSync(p.at("src/b.js"), 0o444);
  assert.deepEqual(buildPlan(p.root, { fixers: twoFixers, dir: p.dir }).items.map((i) => i.file), ["src/a.js"]);
  fs.chmodSync(p.at("src/b.js"), 0o644);
  const before = p.read("src/a.js");
  assert.throws(() => applyPlan(p.root, { fixers: twoFixers, include: [1, 2], dir: p.dir, authorize: () => { fs.chmodSync(p.at("src/b.js"), 0o444); return true; } }), /read-only/);
  fs.chmodSync(p.at("src/b.js"), 0o644);
  assert.equal(p.read("src/a.js"), before);
});

test("a stale plan is refused before the first write", (t) => {
  const p = project(t, basic());
  const plan = buildPlan(p.root, { fixers, dir: p.dir });
  const edited = PAY + "// my edit\n";
  for (const change of [() => fs.writeFileSync(p.at("src/pay.js"), edited), () => fs.writeFileSync(p.at(".gitignore"), "mine\n"), () => fs.unlinkSync(p.at("src/pay.js"))]) {
    assert.throws(() => applyPlan(p.root, { fixers, include: [2], dir: p.dir, authorize: () => { change(); return true; } }), /changed/i);
    fs.writeFileSync(p.at("src/pay.js"), PAY);
    if (fs.existsSync(p.at(".gitignore"))) { assert.equal(p.read(".gitignore"), "mine\n"); fs.unlinkSync(p.at(".gitignore")); }
  }
  fs.writeFileSync(p.at("src/pay.js"), edited);
  assert.throws(() => applyPlan(p.root, { fixers, include: [2], dir: p.dir, authorize: (now) => now.digest === plan.digest }), /authorized/);
  assert.equal(p.read("src/pay.js"), edited);
  assert.equal(fs.existsSync(p.at(".gitignore")), false);
});

test("only an exact true from authorize opens the seam, and numbers must name editable changes", (t) => {
  const p = project(t, basic());
  const before = p.snapshot();
  for (const authorize of [undefined, null, () => undefined, () => 1, () => "yes", () => Promise.resolve(true), () => false])
    assert.throws(() => applyPlan(p.root, { fixers, authorize, dir: p.dir }), /authorized/);
  for (const include of [[9], [0], [-1], ["2"], [1.5]]) assert.throws(() => applyPlan(p.root, { fixers, include, authorize: yes, dir: p.dir }), /no change numbered/);
  assert.throws(() => applyPlan(p.root, { fixers: only([], { tier: "manual", manual: ["Do it."] }), include: [1], authorize: yes, dir: p.dir }), /manual/);
  assert.throws(() => applyPlan(p.root, { fixers: [keyFixer], authorize: yes, dir: p.dir }), /--include/);
  assert.deepEqual(p.snapshot(), before);
});

test("a rescan with a new finding, a surviving finding or a hidden finding rolls everything back; a partial scan never starts", (t) => {
  const p = project(t, basic());
  const before = p.snapshot();
  const key = (edits) => [ignoreFixer, { ...keyFixer, propose: (c, f) => { const x = keyFixer.propose(c, f); return { ...x, edits: edits(x.edits, f) }; } }];
  const cases = {
    "new finding": key((e) => [...e, { file: "src/new/other.js", create: true, text: `export const k = "${KEY2}";\n` }]),
    "still there": key((e, f) => [{ file: f.file, start: 0, end: 0, text: "// looks fixed\n" }]),
    "now read as test data": key((e, f) => [{ file: f.file, start: 0, end: 0, text: 'import { test } from "node:test";\n' }]),
  };
  for (const [name, set] of Object.entries(cases)) {
    const r = applyPlan(p.root, { fixers: set, include: [2], authorize: yes, dir: p.dir });
    assert.equal(r.rolledBack, true, name);
    assert.deepEqual(r.applied, [], name);
    assert.ok(r.reason && !r.reason.includes(KEY2), name);
    assert.equal(r.after, r.before);
    const receipt = repairReceipt(r);
    assert.equal(receipt.summary.outcome, "rolled-back");
    assert.equal(receipt.summary.changedFiles, 0);
    assert.deepEqual(receipt.verification.after, receipt.verification.before);
    assert.equal(receipt.verification.restored, true);
    for (const value of [KEY, KEY2, p.root, "src/pay.js"]) assert.ok(!JSON.stringify(receipt).includes(value));
    assert.deepEqual(p.snapshot(), before, name);
  }
  assert.throws(() => undo(p.root, { dir: p.dir }), /nothing to undo/i, "a rolled back apply leaves nothing to undo");
  fs.writeFileSync(p.at("large.txt"), Buffer.alloc(1_500_001, 97));
  const plan = buildPlan(p.root, { fixers, dir: p.dir });
  assert.deepEqual([plan.status, plan.score], ["partial", null]);
  assert.throws(() => applyPlan(p.root, { fixers, authorize: yes, dir: p.dir }), /incomplete/);
});

test("findings whose line moved are not new, and the right one of two equal findings counts as fixed", (t) => {
  const same = KEY.slice(0, -1) + "G";
  const p = project(t, { "src/two.js": `const a = "${KEY}";\nconst b = 1;\nconst c = "${same}";\n` });
  const set = [{ ...keyFixer, propose: (c, f) => { if (f.line !== 1) return null; const x = keyFixer.propose(c, f); x.edits.push({ file: f.file, start: 0, end: 0, text: "// 1\n// 2\n// 3\n" }); return x; } }];
  const r = applyPlan(p.root, { fixers: set, include: [1], authorize: yes, dir: p.dir });
  assert.equal(r.rolledBack, false, r.reason);
  assert.deepEqual(r.remaining.map((f) => f.line), [6]);
});

test("undo refuses to overwrite a file edited after the apply, names it and restores nothing", (t) => {
  const p = project(t, basic());
  applyPlan(p.root, { fixers, include: [2], authorize: yes, dir: p.dir });
  const applied = p.read("src/pay.js");
  fs.writeFileSync(p.at("src/pay.js"), applied + "// my work\n");
  assert.throws(() => undo(p.root, { dir: p.dir }), /src\/pay\.js/);
  assert.equal(p.read("src/pay.js"), applied + "// my work\n");
  assert.equal(p.read(".gitignore"), "/.env\n");
  fs.writeFileSync(p.at("src/pay.js"), applied);
  fs.appendFileSync(p.at(".gitignore"), "mine\n");
  assert.throws(() => undo(p.root, { dir: p.dir }), /\.gitignore/, "a created file with the user's own lines is kept");
  fs.writeFileSync(p.at(".gitignore"), "/.env\n");
  undo(p.root, { dir: p.dir });
  assert.equal(p.read("src/pay.js"), PAY);
  assert.equal(fs.existsSync(p.at(".gitignore")), false);
});

test("a user edit made during an apply is kept, and the originals stay recoverable", (t) => {
  const p = project(t, twoKeys());
  const script = child(p, `const real = fs.writeSync; let n = 0;
fs.writeSync = (fd, b, ...a) => { const r = real(fd, b, ...a); if (isEdit(b) && ++n === 2) fs.writeFileSync(path.join(root, "src", "a.js"), "my own new text\\n"); return r; };`);
  const out = spawnSync(process.execPath, [script], { encoding: "utf8" });
  assert.match(out.stdout, /refused: .*src\/a\.js/, out.stdout + out.stderr);
  assert.equal(p.read("src/a.js"), "my own new text\n");
  assert.throws(() => buildPlan(p.root, { fixers: twoFixers, dir: p.dir }), /--undo/);
  assert.throws(() => undo(p.root, { dir: p.dir }), /src\/a\.js/);
  fs.writeFileSync(p.at("src/a.js"), twoKeys()["src/a.js"]);
  assert.equal(undo(p.root, { dir: p.dir }).interrupted, true);
  assert.deepEqual([p.read("src/a.js"), p.read("src/b.js")], Object.values(twoKeys()));
});

test("a crash between two writes, or inside one, is recovered by undo or by the next apply", (t) => {
  const crashes = {
    "between two writes": "const real = fs.writeSync; let n = 0; fs.writeSync = (fd, b, ...a) => { if (isEdit(b) && ++n === 2) die(); return real(fd, b, ...a); };",
    "inside a write": "const real = fs.writeSync; let n = 0; fs.writeSync = (fd, b, ...a) => { if (isEdit(b) && ++n === 2) { real(fd, b, 0, 15, 0); die(); } return real(fd, b, ...a); };",
    "after the last write": "const real = fs.ftruncateSync; let n = 0; fs.ftruncateSync = (...a) => { real(...a); if (++n === 2) die(); };",
  };
  for (const [name, setup] of Object.entries(crashes)) for (const how of ["undo", "apply"]) {
    const p = project(t, twoKeys());
    const before = p.snapshot();
    const run = spawnSync(process.execPath, [child(p, setup)], { encoding: "utf8" });
    assert.equal(run.stdout, "", `${name}: the child must die, not finish`);
    const broken = p.snapshot();
    assert.notDeepEqual(broken, before, name);
    assert.throws(() => buildPlan(p.root, { fixers: twoFixers, dir: p.dir }), /interrupted/, "a preview writes nothing, so it only reports");
    assert.deepEqual(p.snapshot(), broken);
    if (how === "apply") {
      const r = applyPlan(p.root, { fixers: twoFixers, include: [1, 2], authorize: yes, dir: p.dir });
      assert.equal(r.rolledBack, false, r.reason);
    }
    undo(p.root, { dir: p.dir });
    assert.deepEqual(p.snapshot(), before, `${name}, then ${how}`);
  }
});

test("a crash during undo is finished by the next undo", (t) => {
  const p = project(t, twoKeys());
  const before = p.snapshot();
  applyPlan(p.root, { fixers: twoFixers, include: [1, 2], authorize: yes, dir: p.dir });
  const file = path.join(p.parent, "undo.mjs");
  fs.writeFileSync(file, `import fs from "node:fs";
const { undo } = await import(${JSON.stringify(ENGINE)});
const real = fs.writeSync; let n = 0;
fs.writeSync = (fd, b, ...a) => { if (Buffer.isBuffer(b) && b.includes("const ") && ++n === 2) { real(fd, b, 0, 15, 0); process.kill(process.pid, "SIGKILL"); for (;;); } return real(fd, b, ...a); };
undo(${JSON.stringify(p.root)}, { dir: ${JSON.stringify(p.dir)} }); console.log("finished");`);
  assert.equal(spawnSync(process.execPath, [file], { encoding: "utf8" }).stdout, "");
  assert.notDeepEqual(p.snapshot(), before);
  undo(p.root, { dir: p.dir });
  assert.deepEqual(p.snapshot(), before);
});

test("two processes at once: one applies, the other changes nothing", async (t) => {
  const p = project(t, twoKeys());
  buildPlan(p.root, { fixers: twoFixers, dir: p.dir });
  const script = child(p, "");
  const run = () => new Promise((resolve) => {
    const c = spawn(process.execPath, [script], { stdio: ["ignore", "pipe", "inherit"] });
    let out = ""; c.stdout.on("data", (d) => { out += d; }); c.on("close", () => resolve(out.trim()));
  });
  const results = (await Promise.all([run(), run()])).sort();
  assert.equal(results[0], "applied 2", results.join(" | "));
  assert.match(results[1], /refused: (Another fix is running|There is no change numbered)/);
  undo(p.root, { dir: p.dir });
  assert.deepEqual([p.read("src/a.js"), p.read("src/b.js")], Object.values(twoKeys()));
});

// ---- payment seam --------------------------------------------------------------------------------
const pair = generateKeyPairSync("ed25519");
const config = { enabled: true, kid: "fixture-key", spki: pair.publicKey.export({ type: "spki", format: "der" }).toString("base64url") };
const grant = (claimDigest, fields = {}, key = pair.privateKey) => {
  const body = Buffer.from(JSON.stringify({ v: 1, kid: config.kid, iss: "caelo.sh", aud: "caelo-quick-fix", claimDigest, orderId: "order_fixture123", iat: Math.floor(Date.now() / 1000), ...fields })).toString("base64url");
  return body + "." + sign(null, Buffer.from(body), key).toString("base64url");
};

test("a grant opens only its own plan: not another project, not a change that came later", (t) => {
  assert.equal(FIX_RELEASE.enabled, true, "on since 11 Dec 2026, by founder decision");
  assert.ok(Object.isFrozen(FIX_RELEASE));
  const p = project(t, basic()), other = project(t, basic());
  const plan = buildPlan(p.root, { fixers, dir: p.dir });
  const apply = (token, root = p.root, cfg = config) => applyPlan(root, { fixers, dir: p.dir, authorize: grantAuthorizer(token, cfg) });
  const good = grant(plan.digest);
  const before = p.snapshot();
  assert.throws(() => apply(good, p.root, { ...config, enabled: false }), /not available yet/);
  assert.throws(() => applyPlan(p.root, { fixers, dir: p.dir, authorize: grantAuthorizer(good) }), (e) => !/not available yet/.test(e.message), "the shipped key refuses a test grant");
  for (const token of ["", "nope", undefined, grant("0".repeat(64)), grant(plan.digest, { aud: "x" }), grant(plan.digest, { iat: 0 }), grant(plan.digest, {}, generateKeyPairSync("ed25519").privateKey)])
    assert.throws(() => apply(token));
  assert.throws(() => apply(good, other.root), /different plan/);
  assert.deepEqual(p.snapshot(), before);
  assert.equal(apply(good).rolledBack, false);
  fs.mkdirSync(p.at("api"));
  fs.writeFileSync(p.at("api/.env"), `B_SECRET=${PASSWORD}\n`);
  assert.throws(() => apply(good), /No change of the plan you bought is left/, "a used grant does not cover a later change");
  assert.equal(p.read(".gitignore"), "/.env\n");
});

// One purchase covers every change of its plan. Two keys in one file, so the second apply meets shifted lines.
const SHOP = `// shop\nconst a = "${KEY}";\nconst x = 1;\nconst y = 2;\nconst b = "${KEY2}";\nexport { a, b, x, y };\n`;
// Like the real fixers: one ignore change for every env file. The key change adds lines above what it replaces.
const groupIgnore = { ...ignoreFixer, id: "group-ignore", propose(ctx) {
  const rules = ctx.findings.filter((f) => f.ruleId === "env.not-ignored").map((f) => `/${f.file}\n`).join("");
  const now = ctx.read(".gitignore");
  return { tier: "safe", title: "Ignore env files", why: "w", secrets: [], manual: [], edits: [now === null ? { file: ".gitignore", create: true, text: rules } : { file: ".gitignore", start: now.length, end: now.length, text: rules }] };
} };
const longKey = { ...keyFixer, id: "long-key", propose(ctx, f) {
  const p = keyFixer.propose(ctx, f);
  const e = p.edits[0], line = ctx.read(f.file).lastIndexOf("\n", e.start) + 1;
  return { ...p, edits: [{ file: f.file, start: line, end: line, text: "// The key comes from the environment.\n// Set it on the server.\n" }, e] };
} };
function shop(t) {
  const p = project(t, { "src/shop.js": SHOP, ".env": `DATABASE_PASSWORD=${PASSWORD}\n` });
  const opts = { fixers: [groupIgnore, longKey], dir: p.dir };
  const preview = () => buildPlan(p.root, { ...opts, offer: true });
  const plan = preview();
  assert.deepEqual(plan.items.map((i) => [i.n, i.tier, i.line]), [[1, "safe", plan.items[0].line], [2, "review", 2], [3, "review", 5]]);
  const token = grant(plan.digest);
  const apply = (include = [], tok = token, root = p.root) => applyPlan(root, { ...opts, include, authorize: grantAuthorizer(tok, config) });
  const ok = (include, want) => { const r = apply(include); assert.equal(r.rolledBack, false, r.reason); assert.deepEqual(r.applied.map((i) => i.n), want); return r; };
  const file = path.join(p.dir, fs.readdirSync(p.dir).find((n) => n.endsWith(plan.digest + ".json")));
  return { ...p, opts, preview, plan, token, apply, ok, file };
}
const keysLeft = (p) => [KEY, KEY2].filter((k) => p.read("src/shop.js").includes(k));

test("one grant: safe first, then each review change, in any order, with the same final bytes", (t) => {
  const ends = [[[], [2], [3]], [[3], [2]], [[2], [3]], [[2, 3]]].map((order) => {
    const p = shop(t);
    order.forEach((include, i) => p.ok(include, i ? include : [1, ...include]));
    assert.deepEqual(keysLeft(p), []);
    assert.throws(() => p.apply([2]), /already applied/);
    return [p.read("src/shop.js"), p.read(".gitignore")];
  });
  for (const end of ends) assert.deepEqual(end, ends[0]);
  // Review first and alone: the safe change is left out only when the user undoes it.
  const p = shop(t);
  p.ok([2], [1, 2]);
  const again = p.preview();
  assert.deepEqual(again.items.map((i) => [i.n, i.bought]), [[3, true]], "a bought change keeps its number");
  assert.ok(!JSON.stringify(again).includes(KEY2));
});

test("one grant still works after undo and after a rollback", (t) => {
  const p = shop(t);
  const start = p.snapshot();
  p.ok([2], [1, 2]);
  undo(p.root, { dir: p.dir });
  assert.deepEqual(p.snapshot(), start);
  p.ok([3], [1, 3]);
  const middle = p.snapshot();
  p.ok([2], [2]);
  undo(p.root, { dir: p.dir });
  assert.deepEqual(p.snapshot(), middle);
  // A write error rolls the apply back. The same grant then finishes the job.
  const real = fs.ftruncateSync;
  fs.ftruncateSync = (fd, n) => { fs.ftruncateSync = real; throw Object.assign(new Error("disk"), { code: "EIO" }); };
  try { assert.equal(p.apply([2]).rolledBack, true); } finally { fs.ftruncateSync = real; }
  assert.deepEqual(p.snapshot(), middle);
  p.ok([2], [2]);
  assert.deepEqual(keysLeft(p), []);
});

test("changing the saved plan adds nothing: the signed digest is the hash of the whole record", (t) => {
  for (const used of [false, true]) {
    const p = shop(t);
    if (used) p.ok([], [1]);
    else fs.writeFileSync(p.at("src/new.js"), `const n = "${KEY2}x";\n`); // the plan is no longer the current one
    const record = JSON.parse(fs.readFileSync(p.file, "utf8"));
    record.changes[1].edits.push({ file: "src/evil.js", create: true, start: 0, end: 0, text: "evil\n" });
    record.files.push({ file: "src/evil.js", before: null, how: "create" });
    fs.writeFileSync(p.file, JSON.stringify(record));
    const before = p.snapshot();
    assert.throws(() => p.apply([2]), /changed or is damaged/);
    // A copy under its own, true digest is simply another plan, which nobody signed.
    assert.throws(() => p.apply([2], grant("a".repeat(64))), /different plan/);
    assert.deepEqual(p.snapshot(), before);
    fs.rmSync(p.file);
    assert.throws(() => p.apply([2]), /different plan|no longer saved/);
  }
});

test("a finding added after the purchase is never covered, and never blocks what was bought", (t) => {
  for (const used of [false, true]) {
    const p = shop(t);
    if (used) p.ok([2], [1, 2]);
    fs.mkdirSync(p.at("api"));
    fs.writeFileSync(p.at("api/.env"), `B_SECRET=${PASSWORD}\n`);
    fs.writeFileSync(p.at("src/a-new.js"), `const n = "${KEY}";\n`);
    if (!used) {
      // The numbers of the last preview may mean something else, so the first try only switches to the bought plan.
      const before = p.snapshot();
      assert.throws(() => p.apply([2]), /Preview again, then apply with the same grant/);
      assert.deepEqual(p.snapshot(), before);
    }
    const plan = p.preview();
    const fresh = plan.items.filter((i) => !i.bought);
    assert.ok(plan.items.some((i) => i.bought && i.n === 3));
    assert.ok(fresh.some((i) => i.file === "src/a-new.js") && fresh.every((i) => i.n > 3));
    for (const i of fresh) assert.throws(() => p.apply([i.n]), /was not in the plan/);
    const r = p.apply([3]);
    assert.equal(r.rolledBack, false, r.reason);
    assert.deepEqual(r.applied.map((i) => i.n), used ? [3] : [1, 3]);
    assert.ok(p.read("src/a-new.js").includes(KEY));
    assert.equal(p.read(".gitignore"), "/.env\n", "the new env file is not part of the purchase");
  }
});

test("the user's own edits: fine on one side of a bought change, refused at its lines or on both sides", (t) => {
  const cases = [
    ["above", (s) => "// note\n\n" + s, true],
    ["below", (s) => s + "// end\n", true],
    ["next to the other change", (s) => s.replace("const x = 1;", "const x = 10;\nconst z = 3;"), true],
    ["a new key above it", (s) => `const c = "${KEY3}";\n` + s, true],
    ["on its line", (s) => s.replace("const b = ", "let b = "), false],
    ["above and below", (s) => "// note\n" + s + "// end\n", false],
  ];
  for (const [name, change, works] of cases) {
    const p = shop(t);
    p.ok([2], [1, 2]);
    const edited = change(p.read("src/shop.js"));
    fs.writeFileSync(p.at("src/shop.js"), edited);
    if (!works) {
      assert.throws(() => p.apply([3]), /cannot be applied now.*src\/shop\.js was edited/, name);
      assert.equal(p.read("src/shop.js"), edited, name);
      assert.ok(p.preview().blocked.some((b) => b.n === 3), name);
      continue;
    }
    const r = p.apply([3]);
    assert.equal(r.rolledBack, false, name + ": " + r.reason);
    const lines = p.read("src/shop.js").split("\n");
    assert.ok(lines.includes("const b = process.env.STRIPE_SECRET_KEY;"), name);
    assert.equal(lines.length, edited.split("\n").length + 2, name);
    if (name.startsWith("a new key")) assert.equal(lines[0], `const c = "${KEY3}";`, "the new key was not bought");
  }
});

test("another project and a copied folder are refused, even with the saved plan carried over", (t) => {
  const p = shop(t), other = shop(t);
  p.ok([], [1]);
  const copy = path.join(p.parent, "copy");
  fs.cpSync(p.root, copy, { recursive: true });
  for (const root of [other.root, copy]) {
    assert.throws(() => p.apply([], p.token, root));
    assert.throws(() => p.apply([2], p.token, root), /one project folder/);
    // The record renamed for the other folder still names the first one.
    buildPlan(root, { ...p.opts, offer: true });
    const mine = path.basename(p.file);
    const prefix = fs.readdirSync(p.dir).find((n) => n.startsWith("fix-offer-") && n.slice(0, 26) !== mine.slice(0, 26)).slice(0, 27);
    const planted = path.join(p.dir, prefix + p.plan.digest + ".json");
    fs.copyFileSync(p.file, planted);
    assert.throws(() => p.apply([2], p.token, root), /one project folder/);
    for (const n of fs.readdirSync(p.dir)) if (n.startsWith(prefix)) fs.rmSync(path.join(p.dir, n));
  }
  // A new folder at the same path is another folder too.
  fs.renameSync(p.root, p.root + "-old");
  fs.cpSync(copy, p.root, { recursive: true });
  assert.throws(() => p.apply([2]), /one project folder/);
});

test("deleting a bought project and recreating its path cannot reuse its grant, even with identical files and saved state", (t) => {
  for (const keepGit of [false, true]) {
    const p = shop(t);
    p.git("remote", "add", "origin", "https://example.invalid/original.git");
    const original = p.snapshot();
    p.ok([2, 3], [1, 2, 3]);
    assert.throws(() => p.apply([2]), /already applied/);
    undo(p.root, { dir: p.dir });
    assert.deepEqual(p.snapshot(), original, "ordinary undo restores the bought project");
    p.ok([2, 3], [1, 2, 3]);
    undo(p.root, { dir: p.dir });

    const saved = path.join(p.parent, "saved-project");
    fs.cpSync(p.root, saved, { recursive: true });
    assert.equal(path.dirname(p.root), p.parent, "deletion stays inside this disposable fixture");
    fs.rmSync(p.root, { recursive: true });
    fs.cpSync(saved, p.root, { recursive: true });
    if (!keepGit) {
      fs.rmSync(p.at(".git"), { recursive: true });
      p.git("init", "-q");
      p.git("remote", "add", "origin", "https://example.invalid/replacement.git");
    }
    assert.deepEqual(p.snapshot(), original, "replacement contains identical project files");
    assert.ok(fs.existsSync(p.file), "the original signed plan remains in private state");
    assert.throws(() => p.apply([2, 3]), /one project folder/, keepGit ? "copied Git history" : "new Git repository");
    assert.deepEqual(p.snapshot(), original, "refusal changes no replacement files");
    assert.notEqual(p.preview().digest, p.plan.digest, "replacement needs its own signed plan");
  }
});

test("a signed folder-only offer saved before checkout binding still works on the original project", (t) => {
  const p = shop(t);
  const record = JSON.parse(fs.readFileSync(p.file, "utf8"));
  const stat = fs.statSync(p.root, { bigint: true });
  record.rootId = stat.dev + ":" + stat.ino;
  const saved = JSON.stringify(record);
  const digest = createHash("sha256").update(saved).digest("hex");
  assert.notEqual(digest, p.plan.digest);
  fs.writeFileSync(p.file.replace(p.plan.digest, digest), saved);
  assert.equal(p.apply([2], grant(digest)).rolledBack, false);
  assert.deepEqual(keysLeft(p), [KEY2]);
});

test("replacing only Git metadata cannot reuse a purchase in the same physical project folder", (t) => {
  const p = project(t, { "src/pay.js": PAY });
  const other = project(t, { "src/pay.js": PAY });
  p.git("remote", "add", "origin", "https://example.invalid/original.git");
  other.git("remote", "add", "origin", "https://example.invalid/replacement.git");
  const opts = { fixers: [keyFixer], dir: p.dir };
  const plan = buildPlan(p.root, { ...opts, offer: true });
  const token = grant(plan.digest);
  const apply = () => applyPlan(p.root, { ...opts, include: [1], authorize: grantAuthorizer(token, config) });
  const original = p.snapshot();
  const folderId = fs.statSync(p.root, { bigint: true }).ino;
  assert.equal(apply().rolledBack, false, "the signed plan works in the original repository");
  undo(p.root, { dir: p.dir });
  assert.deepEqual(p.snapshot(), original);

  assert.equal(path.dirname(p.at(".git")), p.root, "deletion stays inside this disposable fixture");
  fs.rmSync(p.at(".git"), { recursive: true });
  fs.cpSync(other.at(".git"), p.at(".git"), { recursive: true });
  assert.equal(fs.statSync(p.root, { bigint: true }).ino, folderId, "the physical project folder is retained");
  assert.deepEqual(p.snapshot(), original, "all eligible project files remain identical");
  assert.match(p.git("remote", "get-url", "origin").toString(), /replacement[.]git/);
  assert.throws(apply, /one project folder|another repo|different repo|repository.*changed/i);
  assert.deepEqual(p.snapshot(), original, "refusal changes no replacement files");
  assert.notEqual(buildPlan(p.root, { ...opts, offer: true }).digest, plan.digest, "the new repository needs its own signed plan");
});

test("the digests to ask about start with the current plan, and an older purchase cannot hide a newer one", (t) => {
  const p = shop(t);
  assert.deepEqual(purchaseClaims(p.root, { ...p.opts, include: [2] }).claims, [p.plan.digest]);
  p.ok([], [1]);
  assert.equal(purchaseClaims(p.root, { ...p.opts, include: [2] }).claims[1], p.plan.digest);
  fs.writeFileSync(p.at("src/new.js"), `const n = "${KEY}";\n`);
  const second = p.preview();
  const n = second.items.find((i) => i.file === "src/new.js").n;
  fs.appendFileSync(p.at("src/new.js"), "// later\n");
  const { claims } = purchaseClaims(p.root, { ...p.opts, include: [n] });
  assert.equal(claims[1], second.digest);
  assert.equal(claims.at(-1), p.plan.digest);
  assert.throws(() => purchaseClaims(p.root, { ...p.opts, include: [99] }), /no change numbered/);
});

// ---- verify --------------------------------------------------------------------------------------
test("verify says what is no longer detected, what remains and what is new", (t) => {
  const p = project(t, basic());
  const plan = buildPlan(p.root, { fixers, dir: p.dir });
  const verify = () => verifyFixes(p.root, { planId: plan.id, dir: p.dir });
  assert.deepEqual([verify().nothingDetected, verify().remaining.length], [false, 2]);
  fs.writeFileSync(p.at("src/pay.js"), PAY.replace(`"${KEY}"`, "process.env.K"));
  const before = p.snapshot();
  let v = verify();
  assert.deepEqual(p.snapshot(), before);
  assert.deepEqual([v.nothingDetected, v.keysNotFound.map((f) => f.file), v.remaining.map((f) => f.file), v.new], [false, ["src/pay.js"], [".env"], []]);
  fs.writeFileSync(p.at(".gitignore"), ".env\n");
  assert.equal(verify().nothingDetected, true);
  fs.writeFileSync(p.at("src/b.js"), `const k = "${KEY2}";\n`);
  v = verify();
  assert.equal(v.nothingDetected, false);
  assert.deepEqual(v.new.map((f) => f.file), ["src/b.js"]);
  assert.ok(!JSON.stringify(v).includes(KEY2));
  assert.equal(verifyFixes(p.root, { findings: [{ ruleId: "secrets.stripe-secret", file: "src/b.js", line: 1 }] }).remaining.length, 1);
});

test("verify is not fooled by a deleted, emptied, unreadable or disguised file, an unknown rule or a partial scan", (t) => {
  const p = project(t, basic());
  const plan = buildPlan(p.root, { fixers, dir: p.dir });
  const check = (why, change, file = "src/pay.js") => {
    const saved = fs.readFileSync(p.at(file));
    change(p.at(file));
    const v = verifyFixes(p.root, { planId: plan.id, dir: p.dir });
    fs.writeFileSync(p.at(file), saved);
    assert.equal(v.nothingDetected, false, why);
    assert.ok(![...v.keysNotFound, ...v.noLongerDetected].some((f) => f.file === file), `${why}: not counted as fixed`);
    assert.ok(v.unproven.some((f) => f.file === file && f.reason), `${why}: listed as unproven`);
  };
  check("deleted", (f) => fs.unlinkSync(f));
  check("emptied", (f) => fs.writeFileSync(f, "\n"));
  check("made binary", (f) => fs.writeFileSync(f, Buffer.concat([Buffer.from([0]), Buffer.from(PAY)])));
  check("made to look like a test", (f) => fs.writeFileSync(f, 'import { test } from "node:test";\n' + PAY));
  check("called an example", (f) => fs.writeFileSync(f, PAY.replace("// pay", "// looks like this, for example:")));
  check("env deleted", (f) => fs.unlinkSync(f), ".env");
  check("env called fake", (f) => fs.writeFileSync(f, "# fake values\n" + fs.readFileSync(f, "utf8")), ".env");
  fs.writeFileSync(p.at("large.txt"), Buffer.alloc(1_500_001, 97));
  check("partial", (f) => fs.writeFileSync(f, "export default 1;\n"));
  fs.unlinkSync(p.at("large.txt"));
  const v = verifyFixes(p.root, { findings: [{ ruleId: "made.up", file: "readme.txt" }] });
  assert.equal(v.nothingDetected, false);
  assert.equal(v.unproven.length, 1);
  for (const bad of [{}, { findings: [] }, { findings: [{ file: "x" }] }, { findings: "x" }, { planId: "../../etc" }, { planId: "0".repeat(32) }]) assert.throws(() => verifyFixes(p.root, { dir: p.dir, ...bad }));
  const other = project(t, basic());
  assert.throws(() => verifyFixes(other.root, { planId: plan.id, dir: p.dir }), /different project/);
});

test("verify sees a project that was relabelled so that server checks stop running", (t) => {
  const server = `import OpenAI from "openai";\nimport express from "express";\nconst app = express();\nconst openai = new OpenAI();\napp.post("/api/chat", async (req, res) => {\n  const r = await openai.chat.completions.create({ model: "gpt-4o", messages: req.body.messages });\n  res.json(r);\n});\n`;
  const p = project(t, { "server.js": server, "package.json": '{"name":"a","dependencies":{"express":"4","openai":"4"}}\n', "README.md": "# App\n" });
  const found = scanDir(p.root).findings.filter((f) => f.ruleId.startsWith("ai-"));
  assert.ok(found.length, "the fixture must trigger a server check");
  fs.writeFileSync(p.at("README.md"), "# App\nThis repo is part of a course. For educational purposes. Workshop materials.\n");
  assert.equal(scanDir(p.root).findings.length, 0);
  const v = verifyFixes(p.root, { findings: found });
  assert.equal(v.nothingDetected, false);
  assert.equal(v.unproven.length, found.length);
});

// ---- helpers the report and the fixers rely on ---------------------------------------------------
test("fixable count covers only findings with an edit, and never breaks a scan", (t) => {
  const p = project(t, basic());
  const scan = scanDir(p.root);
  assert.equal(fixableCount(p.root, scan, fixers), 2);
  assert.equal(fixableCount(p.root, scan, []), 0);
  assert.equal(fixableCount(p.root, { ...scan, status: "partial" }, fixers), 0);
  assert.equal(fixableCount(path.join(p.root, "nope"), scan, fixers), 0);
  assert.equal(fixableCount(p.root, scan, only([], { tier: "manual", manual: ["x"] })), 0);
});

test("many findings in one large file cannot stall a plan or the line in a normal report", (t) => {
  const key = (i) => ["sk_live_", "51H8xW" + String(i).padStart(6, "0") + "Q7rLkeyR4n9w2Tz6Mb8vC3dEF"].join("");
  const text = Array.from({ length: 300 }, (_, i) => `const k${i} = "${key(i)}";\n// ${"word ".repeat(930)}\n`).join("");
  const p = project(t, { "src/big.js": text }, { git: false });
  const scan = scanDir(p.root);
  assert.ok(scan.findings.length > 200);
  let start = Date.now();
  assert.ok(fixableCount(p.root, scan, fixers) > 0);
  assert.ok(Date.now() - start < 15_000, "count: " + (Date.now() - start));
  start = Date.now();
  const plan = buildPlan(p.root, { fixers, save: false });
  assert.ok(Date.now() - start < 40_000, "plan: " + (Date.now() - start));
  assert.equal(plan.items.length + plan.unfixed.length, scan.findings.length, "a finding over the limit stays listed");
  assert.ok(plan.items.length > 0 && plan.unfixed.length > 0);
});

test("the list of files a fixer sees uses the scanner's own exclusions", () => {
  const source = fs.readFileSync(path.join(ROOT, "lib", "scan.js"), "utf8");
  const list = (name) => [...new RegExp(`const ${name} = new Set\\(\\[([\\s\\S]*?)\\]\\)`).exec(source)[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]).sort();
  assert.deepEqual([...EXCLUDE_DIRS].sort(), list("EXCLUDE_DIRS"));
  assert.deepEqual([...BINARY_EXT].sort(), list("BINARY_EXT"));
  assert.deepEqual([...SKIP_NAMES].sort(), list("SKIP_NAMES"));
});

test("a plan recorded when Caelo still moved keys into env files is refused, never replayed", (t) => {
  const key = ["sk", "-proj-", "Qz7Lm2Vx9Rk4Tb6Wn8Yc3Hd5Jf1Gs0PaUeIoKvMrXtBw", "Zq"].join("");
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "caelo-oldplan-")));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const code = `const k = "${key}";\n`;
  fs.writeFileSync(path.join(dir, "server.js"), code);
  const project = openProject(dir);
  const at = code.indexOf(`"${key}"`);
  // The old change: the key leaves the code and is written into .env.
  const items = [{ n: 1, id: "secrets", tier: "review", title: "Move the key to .env", why: "w", manual: [], secrets: [key], findings: [{ ruleId: "secrets.openai", file: "server.js", line: 1, value: "v" }],
    edits: [{ file: "server.js", start: at, end: at + key.length + 2, text: "process.env.OPENAI_API_KEY" }, { file: ".env", create: true, start: 0, end: 0, text: `OPENAI_API_KEY=${key}\n` }] }];
  const record = recordOf({ project, items, mask: (s) => s }, "salt", "root");
  assert.ok(!record.includes(key), "the record holds no raw key");
  const [change] = placeChanges(project, JSON.parse(record));
  assert.ok(change.blocked, JSON.stringify(change));
  assert.match(change.blocked + " " + change.help, /older version of Caelo/);
  assert.match(change.help, /caelo --fix/);
  assert.ok(!change.edits, "nothing is written");
  assert.deepEqual(change.secrets, []);
});
