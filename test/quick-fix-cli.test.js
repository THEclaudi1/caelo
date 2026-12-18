import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { execFileSync, spawnSync } from "node:child_process";

test("actual CLI previews locally, accepts only a signed stdin grant and checks the applied change", (t) => {
  const build = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "caelo-cli-plan-")));
  t.after(() => fs.rmSync(build, { recursive: true, force: true }));
  const src = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
  const app = path.join(build, "app"), repo = path.join(build, "repo");
  fs.mkdirSync(app); fs.mkdirSync(repo);
  for (const name of ["bin", "lib", "package.json"]) fs.cpSync(path.join(src, name), path.join(app, name), { recursive: true });
  const pair = generateKeyPairSync("ed25519");
  const key = pair.publicKey.export({ type: "spki", format: "der" }).toString("base64url");
  const config = { enabled: true, kid: "test-runtime", spki: key };
  fs.writeFileSync(path.join(app, "lib", "quick-fix-release.js"), "export const QUICK_FIX_RELEASE = " + JSON.stringify(config));
  const state = path.join(build, "user-state");
  const cli = (args, input) => spawnSync(process.execPath, [path.join(app, "bin", "caelo.js"), ...args], {
    cwd: repo, input, encoding: "utf8", env: { ...process.env, LOCALAPPDATA: state, XDG_STATE_HOME: state },
  });
  const git = (...args) => execFileSync("git", ["-C", repo, ...args], { stdio: "pipe" });
  git("init", "-q");
  fs.writeFileSync(path.join(repo, "readme"), "ordinary content");
  git("add", "readme");
  assert.doesNotMatch(cli(["."]).stdout, /Quick Fix|Health Check/);
  const envFile = path.join(repo, ".env");
  fs.writeFileSync(envFile, "DATABASE_PASSWORD=unitTestLocalValue3498\n");
  assert.match(cli(["."]).stdout, /\$39 Quick Fix/);
  const json = cli([".", "--json"]);
  assert.ok(JSON.parse(json.stdout).findings.some(f => f.ruleId === "env.not-ignored"));
  assert.doesNotMatch(json.stdout, /Quick Fix|Health Check/);
  assert.equal(fs.existsSync(state), false);
  const preview = cli(["--preview-fix", ".", "--file", ".env"]);
  assert.equal(preview.status, 0, preview.stderr);
  const claim = preview.stdout.match(/https:\/\/caelo\.sh\/fix#([a-f0-9]{64})/)[1];
  assert.ok(preview.stdout.includes("+ /.env"));
  assert.equal(fs.existsSync(path.join(repo, ".gitignore")), false);
  assert.equal(cli(["--apply-fix", "."], "bad\n").status, 2);
  const body = Buffer.from(JSON.stringify({ v: 1, iss: "caelo.sh", aud: "caelo-quick-fix", kid: config.kid,
    claimDigest: claim, orderId: "order_fixture123", iat: Math.floor(Date.now() / 1000) })).toString("base64url");
  const grant = body + "." + sign(null, Buffer.from(body), pair.privateKey).toString("base64url");
  assert.equal(cli(["--apply-fix", ".", grant]).status, 64);
  const result = cli(["--apply-fix", "."], grant + "\n");
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Git and a complete Caelo rescan verified/);
  assert.ok(!result.stdout.includes(grant));
  assert.equal(fs.readFileSync(path.join(repo, ".gitignore"), "utf8"), "/.env\n");
  assert.equal(JSON.parse(cli([".", "--json"]).stdout).findings.length, 0);
});
