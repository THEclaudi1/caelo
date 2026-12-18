import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { buildPlan, applyPlan } from "../lib/fix/engine.js";
import { loadFixers } from "../lib/fix/load.js";
import { openState } from "../lib/fix/state.js";
import { prepareDraft, runDraft } from "../lib/guard/draft.js";
import { demoApp } from "./demo-app.js";

const keys = generateKeyPairSync("ed25519");
const config = { enabled: true, kid: "test-issuer", spki: keys.publicKey.export({ format: "der", type: "spki" }).toString("base64url") };
function token(digest) {
  const body = Buffer.from(JSON.stringify({ v: 1, iss: "caelo.sh", aud: "caelo-quick-fix", kid: config.kid,
    claimDigest: digest, orderId: "order_test123", iat: Math.floor(Date.now() / 1000) })).toString("base64url");
  return body + "." + sign(null, Buffer.from(body), keys.privateKey).toString("base64url");
}
async function fixture(t, apply = true) {
  const temp = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "caelo-draft-")));
  const root = path.join(temp, "app"), dir = path.join(temp, "private");
  fs.mkdirSync(root);
  t.after(() => fs.rmSync(temp, { recursive: true, force: true }));
  for (const [file, text] of Object.entries(demoApp)) { fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true }); fs.writeFileSync(path.join(root, file), text); }
  const git = args => execFileSync("git", ["-C", root, ...args], { encoding: "utf8", windowsHide: true });
  git(["init", "-q"]); git(["remote", "add", "origin", "https://github.com/example/project.git"]);
  const fixers = await loadFixers();
  const plan = buildPlan(root, { dir, fixers, offer: true });
  assert.ok(plan.id && plan.digest);
  if (apply) assert.equal(applyPlan(root, { dir, fixers, all: plan.id, authorize: (_, covers) => covers(plan.digest) }).rolledBack, false);
  return { root, dir, git, options: { root, dir, preview: plan.id, digest: plan.digest, grant: token(plan.digest), config, repository: "example/project" } };
}

test("signed exact reviewed paid plan creates private local proposal without changing project bytes", async t => {
  const { root, options } = await fixture(t);
  const before = fs.readFileSync(path.join(root, ".gitignore"));
  const result = prepareDraft(options);
  assert.equal(result.changedFiles, 1); assert.equal(result.compare, null);
  assert.match(result.proposal, /No PR was created/);
  assert.deepEqual(fs.readFileSync(path.join(root, ".gitignore")), before);
  assert.ok(!result.proposal.includes(options.grant));
  assert.ok(!result.proposal.includes(root));
  assert.ok(!result.proposal.includes(".env"));
});
test("missing, wrong or forged grants cannot create proposals", async t => {
  const { options } = await fixture(t);
  for (const grant of ["", "fake.token", token("0".repeat(64)), options.grant.slice(0, -3) + "abc"]) {
    assert.throws(() => prepareDraft({ ...options, grant }));
  }
});
test("a different reviewed preview, altered preview or altered paid offer is refused", async t => {
  const { options } = await fixture(t);
  assert.throws(() => prepareDraft({ ...options, preview: "0".repeat(32) }));
  const previewFile = path.join(options.dir, `fix-plan-${options.preview}.json`);
  const original = fs.readFileSync(previewFile);
  const saved = JSON.parse(original); saved.findings.pop(); fs.writeFileSync(previewFile, JSON.stringify(saved));
  assert.throws(() => prepareDraft(options)); fs.writeFileSync(previewFile, original);
  const state = openState(options.root, options.dir);
  const offer = path.join(options.dir, `${state.offers}${options.digest}.json`);
  fs.appendFileSync(offer, " "); assert.throws(() => prepareDraft(options));
});
test("no completed apply, unfinished work or edited applied bytes is refused", async t => {
  const before = await fixture(t, false); assert.throws(() => prepareDraft(before.options));
  const { options } = await fixture(t);
  const state = openState(options.root, options.dir);
  fs.writeFileSync(state.pending, "{}"); assert.throws(() => prepareDraft(options)); fs.unlinkSync(state.pending);
  fs.appendFileSync(path.join(options.root, ".gitignore"), "user-change\n");
  assert.throws(() => prepareDraft(options));
});
test("repository mismatch and unsafe branch names are refused", async t => {
  const { options } = await fixture(t);
  assert.throws(() => prepareDraft({ ...options, repository: "someone/else" }));
  for (const branch of ["../main", "--upload-pack=evil", "x.lock", "a//b", "a b", "x\nsecret"]) {
    assert.throws(() => prepareDraft({ ...options, pushedBranch: branch }));
  }
  assert.throws(() => prepareDraft({ ...options, pushedBranch: "repairs" }));
});
test("comparison handoff requires matching named local and origin tracking refs without running hooks", async t => {
  const { options, git, root } = await fixture(t);
  git(["add", ".gitignore"]);
  git(["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "fixture"]);
  const commit = git(["rev-parse", "HEAD"]).trim();
  git(["update-ref", "refs/heads/repairs", commit]); git(["update-ref", "refs/remotes/origin/repairs", commit]);
  const marker = path.join(root, "hook-ran");
  fs.writeFileSync(path.join(root, ".git", "hooks", "post-checkout"), `#!/bin/sh\ntouch '${marker}'\n`, { mode: 0o755 });
  const result = prepareDraft({ ...options, pushedBranch: "repairs", base: "main" });
  assert.equal(result.compare, "https://github.com/example/project/compare/main...repairs?expand=1");
  assert.match(result.proposal, /Remote freshness.*not checked/); assert.equal(fs.existsSync(marker), false);
});
test("CLI rejects missing or unsupported publication flags before reading stdin", async () => {
  assert.equal(await runDraft([]), 64);
  assert.equal(await runDraft([".", "--push"]), 64);
  assert.equal(await runDraft(["--help"]), 0);
});
test("CLI reads grant only from stdin and sanitizes verification failures", () => {
  const moduleUrl = new URL("../lib/guard/draft.js", import.meta.url).href;
  const result = spawnSync(process.execPath, ["--input-type=module", "-e",
    `import {runDraft} from ${JSON.stringify(moduleUrl)}; process.exitCode=await runDraft(['.', '--preview', '${"a".repeat(32)}', '--digest', '${"b".repeat(64)}'], {GITHUB_REPOSITORY:'example/project'});`],
    { input: "fake-private-grant-value\n", encoding: "utf8", windowsHide: true });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /Draft proposal incomplete/);
  assert.ok(!result.stdout.includes("fake-private-grant-value") && !result.stderr.includes("fake-private-grant-value"));
});
