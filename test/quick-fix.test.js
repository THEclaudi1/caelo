import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { applyFix, eligibleFix, previewFix } from "../lib/quick-fix.js";
import { scanDir } from "../lib/scan.js";
import { formatReport, toJson } from "../lib/report.js";

const pair = generateKeyPairSync("ed25519");
const config = { enabled: true, kid: "fixture-key", spki: pair.publicKey.export({ type: "spki", format: "der" }).toString("base64url") };
function grant(claimDigest, fields = {}, privateKey = pair.privateKey) {
  const data = { v: 1, kid: config.kid, iss: "caelo.sh", aud: "caelo-quick-fix", claimDigest, orderId: "order_fixture123", iat: Math.floor(Date.now() / 1000), ...fields };
  const body = Buffer.from(JSON.stringify(data)).toString("base64url");
  return body + "." + sign(null, Buffer.from(body), privateKey).toString("base64url");
}
function project(t, rel = ".env") {
  const parent = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "caelo-plan-")));
  t.after(() => fs.rmSync(parent, { force: true, recursive: true }));
  const root = path.join(parent, "work");
  fs.mkdirSync(root);
  const git = (args) => execFileSync("git", ["-C", root, ...args], { stdio: "pipe", windowsHide: true });
  git(["init", "-q"]);
  fs.writeFileSync(path.join(root, "notes.txt"), "ordinary notes\n");
  git(["add", "notes.txt"]);
  const env = path.join(root, ...rel.split("/"));
  fs.mkdirSync(path.dirname(env), { recursive: true });
  fs.writeFileSync(env, "DATABASE_PASSWORD=unitTestLocalValue3498\n");
  return { root, rel, env, git, dir: path.join(parent, "plans"), ignore: path.join(root, ".gitignore") };
}

test("eligible local preview, exact escaped scoped append, native Git check, complete rescan and same-plan replay", t => {
  const p = project(t, "folder [one]/.env");
  const sibling = path.join(p.root, "folder [one]", "sibling.txt");
  fs.writeFileSync(sibling, "ordinary sibling");
  const before = Buffer.from("# preserve existing text\r\nbuild");
  fs.writeFileSync(p.ignore, before);
  const opts = { config, dir: p.dir };
  const original = fs.readFileSync(p.env);
  const scan = scanDir(p.root);
  assert.ok(eligibleFix(scan, config));
  assert.equal(fs.existsSync(p.dir), false);
  const text = formatReport(scan, { footer: true, quickFix: true });
  assert.match(text, /\$39 Quick Fix/);
  assert.doesNotMatch(JSON.stringify(toJson(scan)), /Quick Fix|checkout/);
  const a = previewFix(p.root, opts);
  const b = previewFix(p.root, opts);
  assert.equal(a.claim, b.claim, "an unchanged plan reopens the original checkout and accepts the original grant");
  assert.match(a.checkout, /^https:\/\/caelo\.sh\/fix#[a-f0-9]{64}$/);
  assert.equal(a.rule, "/folder\\ \\[one\\]/.env");
  assert.deepEqual(fs.readFileSync(p.ignore), before);
  const local = fs.readFileSync(path.join(p.dir, a.claim + ".json"), "utf8");
  assert.ok(!local.includes("unitTestLocalValue"));
  const applied = applyFix(p.root, grant(a.claim), opts);
  assert.equal(applied.already, false);
  assert.equal(applied.remaining, 0);
  assert.equal(fs.readFileSync(p.ignore, "utf8"), before.toString() + "\r\n" + a.rule + "\r\n");
  assert.deepEqual(fs.readFileSync(p.env), original);
  p.git(["check-ignore", "--quiet", "--", "./" + p.rel]);
  assert.throws(() => p.git(["check-ignore", "--quiet", "--", "./folder [one]/sibling.txt"]));
  assert.equal(applyFix(p.root, grant(a.claim), opts).already, true);
});

test("an issued grant cannot authorize another project, changed plan, wrong scope or signature", t => {
  const p = project(t), other = project(t), opts = { config, dir: p.dir };
  const plan = previewFix(p.root, opts);
  for (const token of [
    grant(plan.claim, { iss: "wrong" }), grant(plan.claim, { aud: "wrong" }), grant(plan.claim, { kid: "wrong" }),
    grant(plan.claim, { iat: 0 }), grant(plan.claim, {}, generateKeyPairSync("ed25519").privateKey),
    grant("0".repeat(64)), "not-a-grant",
  ]) assert.throws(() => applyFix(p.root, token, opts));
  assert.throws(() => applyFix(other.root, grant(plan.claim), opts));
  assert.equal(fs.existsSync(other.ignore), false);
  assert.equal(fs.existsSync(p.ignore), false);
  fs.writeFileSync(p.ignore, "# other editor\n");
  assert.throws(() => applyFix(p.root, grant(plan.claim), opts), /stale/);
  assert.equal(fs.readFileSync(p.ignore, "utf8"), "# other editor\n");
  const next = previewFix(p.root, opts);
  fs.appendFileSync(p.env, "PUBLIC_NAME=changed\n");
  assert.throws(() => applyFix(p.root, grant(next.claim), opts), /changed/);
  assert.equal(fs.readFileSync(p.ignore, "utf8"), "# other editor\n");
});

test("only a confirmed high untracked .env in a completed real-repository scan qualifies", t => {
  const p = project(t), opts = { config, dir: p.dir };
  const clean = scanDir(p.root);
  assert.equal(eligibleFix({ ...clean, status: "partial" }, config), null);
  const paused = { ...config, enabled: false };
  assert.equal(eligibleFix(clean, paused).enrollment, false);
  assert.equal(previewFix(p.root, { ...opts, config: paused }).checkout, null);
  assert.equal(fs.existsSync(p.dir), false);
  fs.writeFileSync(path.join(p.root, "large.txt"), Buffer.alloc(1_500_001, 97));
  assert.throws(() => previewFix(p.root, opts), /No supported/);
  fs.unlinkSync(path.join(p.root, "large.txt"));
  p.git(["add", ".env"]);
  assert.equal(eligibleFix(scanDir(p.root), config), null);
  p.git(["rm", "--cached", ".env"]);
  fs.writeFileSync(p.ignore, "/.env\n");
  assert.equal(eligibleFix(scanDir(p.root), config), null);
  fs.unlinkSync(p.ignore);
  fs.writeFileSync(p.env, "APP_NAME=ordinary-name\n");
  assert.equal(eligibleFix(scanDir(p.root), config), null);
  fs.rmSync(path.join(p.root, ".git"), { recursive: true });
  assert.throws(() => previewFix(p.root, opts));
});

test("selecting a specific finding changes only its exact rule and reports remaining issues", t => {
  const p = project(t);
  fs.mkdirSync(path.join(p.root, "next"));
  fs.copyFileSync(p.env, path.join(p.root, "next", ".env"));
  const opts = { config, dir: p.dir, file: "next/.env" };
  const plan = previewFix(p.root, opts);
  assert.equal(plan.file, "next/.env");
  assert.throws(() => previewFix(p.root, { ...opts, file: "../next/.env" }));
  const result = applyFix(p.root, grant(plan.claim), opts);
  assert.ok(result.remaining >= 1);
  assert.equal(fs.readFileSync(p.ignore, "utf8"), "/next/.env\n");
});

test("bounded and linked ignore files are never edited; parallel owners prevent applying", t => {
  const p = project(t), opts = { config, dir: p.dir };
  const plan = previewFix(p.root, opts);
  const external = path.join(path.dirname(p.root), "outside.txt");
  fs.writeFileSync(external, "outside\n");
  fs.linkSync(external, p.ignore);
  assert.throws(() => applyFix(p.root, grant(plan.claim), opts));
  assert.equal(fs.readFileSync(external, "utf8"), "outside\n");
  fs.unlinkSync(p.ignore);
  const lock = path.join(p.dir, createHash("sha256").update(fs.realpathSync.native(p.root)).digest("hex") + ".lock");
  fs.writeFileSync(lock, String(process.pid), { mode: 0o600 });
  assert.throws(() => applyFix(p.root, grant(plan.claim), opts), /Another Quick Fix/);
  assert.equal(fs.existsSync(p.ignore), false);
  fs.unlinkSync(lock);
  try {
    fs.symlinkSync(external, p.ignore, "file");
    assert.throws(() => applyFix(p.root, grant(plan.claim), opts));
    assert.equal(fs.readFileSync(external, "utf8"), "outside\n");
    fs.unlinkSync(p.ignore);
  } catch (error) {
    if (error.code !== "EPERM") throw error;
    t.diagnostic("File symlinks require an enabled Windows symlink privilege.");
  }
  fs.writeFileSync(p.ignore, Buffer.alloc(256 * 1024 + 1, 97));
  assert.throws(() => previewFix(p.root, opts));
});

test("a retry completes only its own recorded short append and leaves the prior bytes intact", t => {
  const p = project(t), opts = { config, dir: p.dir };
  fs.writeFileSync(p.ignore, "# original\n");
  const plan = previewFix(p.root, opts);
  const info = fs.statSync(p.ignore, { bigint: true });
  const journal = path.join(p.dir, plan.claim + ".writing");
  fs.writeFileSync(journal, String(info.dev) + ":" + String(info.ino), { mode: 0o600 });
  fs.appendFileSync(p.ignore, "/.e");
  assert.equal(applyFix(p.root, grant(plan.claim), opts).remaining, 0);
  assert.equal(fs.readFileSync(p.ignore, "utf8"), "# original\n/.env\n");
  assert.equal(fs.existsSync(journal), false);
});

test("a paid plan refuses changed source and ignore files before writing", t => {
  const p = project(t), opts = { config, dir: p.dir };
  fs.writeFileSync(p.ignore, "# original\n");
  const plan = previewFix(p.root, opts);
  const token = grant(plan.claim);
  const originalEnv = fs.readFileSync(p.env);
  fs.appendFileSync(p.env, "ANOTHER_VALUE=changed-after-preview\n");
  assert.throws(() => applyFix(p.root, token, opts), /\.env changed/);
  assert.equal(fs.readFileSync(p.ignore, "utf8"), "# original\n");

  fs.writeFileSync(p.env, originalEnv);
  fs.appendFileSync(p.ignore, "# user's subsequent edit\n");
  assert.throws(() => applyFix(p.root, token, opts), /planned change is stale/);
  assert.equal(fs.readFileSync(p.ignore, "utf8"), "# original\n# user's subsequent edit\n");
  assert.deepEqual(fs.readFileSync(p.env), originalEnv);
});

test("a retry recovers its own partial creation of an initially absent ignore file", t => {
  const p = project(t), opts = { config, dir: p.dir };
  const originalEnv = fs.readFileSync(p.env);
  const plan = previewFix(p.root, opts);
  fs.writeFileSync(p.ignore, "/.e");
  const info = fs.statSync(p.ignore, { bigint: true });
  const journal = path.join(p.dir, plan.claim + ".writing");
  fs.writeFileSync(journal, String(info.dev) + ":" + String(info.ino), { mode: 0o600 });

  assert.equal(applyFix(p.root, grant(plan.claim), opts).remaining, 0);
  assert.equal(fs.readFileSync(p.ignore, "utf8"), "/.env\n");
  assert.equal(fs.existsSync(journal), false);
  assert.deepEqual(fs.readFileSync(p.env), originalEnv);
});

test("a retry preserves a partial-looking user edit without its own write journal", t => {
  const p = project(t), opts = { config, dir: p.dir };
  const plan = previewFix(p.root, opts);
  fs.writeFileSync(p.ignore, "/.e");

  assert.throws(() => applyFix(p.root, grant(plan.claim), opts), /planned change is stale/);
  assert.equal(fs.readFileSync(p.ignore, "utf8"), "/.e");
});
