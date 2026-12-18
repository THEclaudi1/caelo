// The real fixers with the real engine, on the README demo app. The part tests use fake fixers.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { demoApp } from "./demo-app.js";
import { scanDir, score } from "../lib/scan.js";
import { formatPlan } from "../lib/fix/cli.js";
import { applyPlan, buildPlan, undo } from "../lib/fix/engine.js";
import { findKeys, keyMarks } from "../lib/fix/keys.js";
import { openProject } from "../lib/fix/project.js";
import { verifyFixes } from "../lib/fix/verify.js";
import { fixers as config } from "../lib/fix/fixers-config.js";
import { fixers as code } from "../lib/fix/fixers-code.js";

const fixers = [...config, ...code];
const ORDER = ["LOCALAPPDATA", "XDG_STATE_HOME"];

function setup(t, files) {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "caelo-fix-all-")));
  const root = path.join(dir, "app"), state = path.join(dir, "state");
  fs.mkdirSync(state, { mode: 0o700 });
  const before = ORDER.map((k) => process.env[k]);
  for (const k of ORDER) process.env[k] = state;
  t.after(() => {
    ORDER.forEach((k, i) => { if (before[i] === undefined) delete process.env[k]; else process.env[k] = before[i]; });
    fs.rmSync(dir, { recursive: true, force: true });
  });
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), text);
  }
  execFileSync("git", ["init", "-q", root]);
  return root;
}

test("demo app: the ignore rule is safe, applies by itself, raises the score, and undo restores the bytes", (t) => {
  const root = setup(t, demoApp);
  const plan = buildPlan(root, { fixers });
  assert.deepEqual(plan.items.map((i) => [i.tier, i.ruleId.split(".")[0]]), [["safe", plan.items[0].ruleId.split(".")[0]], ["manual", "secrets"]]);
  assert.equal(plan.items[0].findings.length, 2, "the key in .env and the missing ignore rule are one change");
  const result = applyPlan(root, { fixers, authorize: () => true });
  assert.equal(result.rolledBack, false);
  assert.deepEqual([result.before, result.after], [38, 75]);
  const left = scanDir(root).findings;
  assert.deepEqual(left.map((f) => f.ruleId), ["secrets.supabase-service-role"], "a key in browser code is never patched over");
  assert.equal(score(left), 75);
  undo(root);
  for (const [name, text] of Object.entries(demoApp)) assert.equal(fs.readFileSync(path.join(root, name), "utf8"), text);
});

test("whole plan fixes nested cost files and ignores .env while keeping provider work visible", (t) => {
  const cost = "export const cost = usage.input_tokens ?? 0 * inputPrice;\n";
  const files = { ...demoApp, "src/cost.ts": cost, "lib/billing/cost.ts": cost };
  const root = setup(t, files);
  const plan = buildPlan(root, { fixers, offer: true });
  const result = applyPlan(root, { fixers, all: plan.id, authorize: (_, covers) => covers(plan.digest) });
  assert.equal(result.rolledBack, false, result.reason);
  assert.equal(result.applied.length, 3);
  assert.ok(result.remaining.some((f) => f.ruleId === "secrets.supabase-service-role"));
  assert.ok(result.manual.some((line) => /revoke/i.test(line)));
  for (const file of ["src/cost.ts", "lib/billing/cost.ts"])
    assert.match(fs.readFileSync(path.join(root, file), "utf8"), /\(usage.input_tokens \?\? 0\) \* inputPrice/);
  undo(root);
  for (const [file, text] of Object.entries(files)) assert.equal(fs.readFileSync(path.join(root, file), "utf8"), text);
});

test("14: the preview of a small app is short, starts with the exposed key and says each thing once", (t) => {
  const plan = buildPlan(setup(t, demoApp), { fixers });
  const text = formatPlan(plan, ".");
  const lines = text.split("\n");
  assert.ok(lines.length < 30, lines.length + " lines");
  const long = lines.map((l) => l.trim()).filter((l) => l.length > 20);
  assert.equal(new Set(long).size, long.length, "no line twice");
  for (const step of plan.items.flatMap((i) => i.manual)) assert.equal(text.split(step).length, 2, step);
  assert.ok(text.indexOf("EXPOSED KEYS") < text.indexOf("SAFE"));
  assert.doesNotMatch(text, /--apply|--include|cannot change how/);
  assert.match(text, /SAFE: .*deploy that uploads this folder/);
  assert.match(text, /--json/);
  assert.match(formatPlan(plan, ".", { enabled: true }), /Applied by --apply/);
});

test("a key removed by the real fixer is bought once, survives ordinary work, leaves no raw value behind and names old builds", (t) => {
  const key = ["sk_live_", "51H8xWpackedQ7rLkeyR4n9w2Tz6Mb8vC3dEF"].join("");
  const root = setup(t, { "package.json": '{"name":"shop","private":true}\n', ".gitignore": ".env\ndist\n", ".env.example": `OTHER_TOKEN=unrelated-secret-1\nSTRIPE_SECRET_KEY=${key}\n` });
  const plan = buildPlan(root, { fixers, offer: true });
  const n = plan.items.find((i) => i.ruleId === "secrets.stripe-secret" && i.tier === "review")?.n;
  assert.ok(n, JSON.stringify(plan.items.map((i) => [i.title, i.manual])));
  const state = path.join(path.dirname(root), "state");
  const saved = () => fs.readdirSync(state, { recursive: true }).map((f) => path.join(state, f)).filter((f) => fs.statSync(f).isFile()).map((f) => fs.readFileSync(f, "latin1")).join("\n");
  const clean = () => { for (const s of [key, "unrelated-secret-1"]) assert.ok(!saved().includes(s) && !saved().includes(Buffer.from(s).toString("base64").slice(4, -4))); };
  clean();
  const at = (f) => path.join(root, f);
  fs.appendFileSync(at(".env.example"), "NEW_FLAG=\n");
  fs.mkdirSync(at("dist"));
  fs.writeFileSync(at("dist/pay.js"), "x(" + JSON.stringify(key) + ")");
  const moved = root + "-renamed";
  fs.renameSync(root, moved);
  const files = [".env.example", ".gitignore"];
  const read = () => files.map((f) => fs.readFileSync(path.join(moved, f), "utf8"));
  const before = read();
  const r = applyPlan(moved, { fixers, include: [n], authorize: (p, covers) => covers(plan.digest) });
  assert.equal(r.rolledBack, false, r.reason);
  assert.equal(read()[0], "OTHER_TOKEN=unrelated-secret-1\nSTRIPE_SECRET_KEY=\nNEW_FLAG=\n");
  assert.ok(r.manual.some((s) => s.includes("dist/pay.js")), "an old build still has the key");
  assert.ok(!JSON.stringify(r).includes(key));
  undo(moved);
  assert.deepEqual(read(), before);
  clean();
});

test("the same rule needs review when a tool in the project uploads by .gitignore, or git tracks the file", (t) => {
  const hosted = setup(t, { ...demoApp, "vercel.json": "{}\n" });
  assert.ok(buildPlan(hosted, { fixers }).items.every((i) => i.tier !== "safe"));
  const tracked = setup(t, demoApp);
  execFileSync("git", ["-C", tracked, "add", "-f", ".env"]);
  assert.ok(buildPlan(tracked, { fixers }).items.every((i) => i.tier !== "safe"));
});

test("the key search stops at its limit and says so, also when a file is made of matching halves", (t) => {
  const key = ["sk_live_", "51H8xWpackedQ7rLkeyR4n9w2Tz6Mb8vC3dEF"].join("");
  const half = (n, size) => String(n).padStart(size, "0");
  const root = setup(t, { "halves.txt": Array.from({ length: 8000 }, (_, i) => `"sk_live_${half(i, 12)}" "${half(i, key.length - 20)}"`).join("\n") });
  const marks = keyMarks(`k = "${key}"`, { ruleId: "secrets.stripe-secret", line: 1 }, "salt");
  assert.equal(marks.length, 1);
  const at = performance.now();
  fs.writeFileSync(path.join(root, "plain.txt"), key);
  const { found, skipped } = findKeys(openProject(root), marks, "salt");
  assert.ok(performance.now() - at < 25_000);
  assert.ok(skipped.includes("halves.txt"), "a search that was cut short names the unproven file");
  assert.deepEqual(found.get(marks[0].hash), ["plain.txt"], "a pair limit does not stop the plain-key search in later files");
});

test("a bounded key-copy search leaves verification unproven and reports the limit after apply", (t) => {
  const key = ["sk_live_", "51H8xWpackedQ7rLkeyR4n9w2Tz6Mb8vC3dEF"].join("");
  const halves = Array.from({ length: 8000 }, (_, i) => `"sk_live_${String(i).padStart(12, "0")}" "${String(i).padStart(key.length - 20, "0")}"`).join("\n");
  const root = setup(t, { "package.json": '{"name":"shop","private":true}\n', ".gitignore": ".env\n", ".env.example": `STRIPE_SECRET_KEY=${key}\n`, "halves.txt": halves });
  const plan = buildPlan(root, { fixers, offer: true });
  const n = plan.items.find((i) => i.ruleId === "secrets.stripe-secret" && i.tier === "review")?.n;
  assert.ok(n);
  const result = applyPlan(root, { fixers, include: [n], authorize: () => true });
  assert.equal(result.rolledBack, false, result.reason);
  assert.ok(result.manual.some((step) => step.includes("halves.txt") && step.includes("unproven")));
  const verified = verifyFixes(root, { planId: plan.id });
  assert.equal(verified.nothingDetected, false);
  assert.deepEqual(verified.keysNotFound, []);
  assert.ok(verified.unproven.some((finding) => finding.reason.includes("halves.txt")));
});
