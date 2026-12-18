// caelo --fix on the command line, and the plan_fixes and verify_fixes MCP tools. The command runs from a copy
// of the program with a small fake fixers file, so the shipped code needs no test switch.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseFixArgs } from "../lib/fix/cli.js";
import { TOOL_NAMES, checkFixes, planFixes, roast } from "../lib/mcp.js";
import { formatReport } from "../lib/report.js";

process.env.GIT_CEILING_DIRECTORIES = os.tmpdir();
const CI_MARKERS = ["CI", "CONTINUOUS_INTEGRATION", "GITHUB_ACTIONS", "GITLAB_CI", "TF_BUILD", "BUILD_NUMBER", "TEAMCITY_VERSION", "PRE_COMMIT"];
function cliEnvironment(state, overrides = {}) {
  const env = { ...process.env, LOCALAPPDATA: state, XDG_STATE_HOME: state, XDG_CONFIG_HOME: state };
  // The parent may be a CI runner while this subprocess represents a person's terminal.
  for (const name of CI_MARKERS) delete env[name];
  return { ...env, ...overrides };
}
const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const KEY = ["sk_live_", "51H8xWpackedQ7rLkeyR4n9w2Tz6Mb8vC3dEF"].join("");
const PASSWORD = "unitLocalValue3498zQ";
const SOURCE = `const stripe = require("stripe")("${KEY}");\nmodule.exports = stripe;\n`;
const pair = generateKeyPairSync("ed25519");
const release = { enabled: true, kid: "test-runtime", spki: pair.publicKey.export({ type: "spki", format: "der" }).toString("base64url") };
const grant = (claimDigest) => {
  const body = Buffer.from(JSON.stringify({ v: 1, iss: "caelo.sh", aud: "caelo-quick-fix", kid: release.kid, claimDigest, orderId: "order_fixture123", iat: Math.floor(Date.now() / 1000) })).toString("base64url");
  return body + "." + sign(null, Buffer.from(body), pair.privateKey).toString("base64url");
};

const FIXERS = `export const fixers = [{
  id: "fake-ignore", rules: ["env.not-ignored"],
  propose: (ctx, f) => ctx.exists(".gitignore") ? null : ({ tier: "safe", title: "Ignore the env file", why: "Git can see it.", secrets: [], manual: [],
    edits: [{ file: ".gitignore", create: true, text: "/" + f.file + "\\n" }] }),
}, {
  id: "fake-key", rules: ["secrets.stripe-secret"],
  propose(ctx, f) {
    const text = ctx.read(f.file), m = /"(sk_live_[A-Za-z0-9]+)"/.exec(text ?? "");
    return m && { tier: "review", title: "Read the key from the environment", why: "The key is in source.", secrets: [m[1]], manual: ["Revoke the old key."],
      edits: [{ file: f.file, start: m.index, end: m.index + m[0].length, text: "process.env.STRIPE_SECRET_KEY" }] };
  },
}];
`;

function setup(t, { enabled = false } = {}) {
  const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "caelo-fix-cli-")));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const app = path.join(base, "app"), repo = path.join(base, "repo"), state = path.join(base, "state");
  for (const dir of [app, repo, path.join(repo, "src")]) fs.mkdirSync(dir);
  for (const name of ["bin", "lib", "package.json"]) fs.cpSync(path.join(ROOT, name), path.join(app, name), { recursive: true });
  fs.writeFileSync(path.join(app, "lib", "fix", "fixers-config.js"), FIXERS);
  fs.writeFileSync(path.join(app, "lib", "fix", "fixers-code.js"), "export const fixers = [];\n");
  if (enabled) {
    const file = path.join(app, "lib", "fix", "release.js");
    const before = fs.readFileSync(file, "utf8");
    const after = before.replace(/export const FIX_RELEASE = .*/, `export const FIX_RELEASE = ${JSON.stringify(release)};`);
    assert.notEqual(after, before);
    fs.writeFileSync(file, after);
  }
  execFileSync("git", ["-C", repo, "init", "-q"], { stdio: "pipe" });
  fs.writeFileSync(path.join(repo, ".env"), `DATABASE_PASSWORD=${PASSWORD}\n`);
  fs.writeFileSync(path.join(repo, "src", "pay.js"), SOURCE);
  const outputs = [];
  const cli = (args, { input = "", env = {} } = {}) => {
    const r = spawnSync(process.execPath, [path.join(app, "bin", "caelo.js"), ...args], { cwd: repo, input, encoding: "utf8", windowsHide: true, env: cliEnvironment(state, env) });
    outputs.push(r.stdout, r.stderr);
    return r;
  };
  const read = (rel) => fs.readFileSync(path.join(repo, rel), "utf8");
  const noSecrets = () => { for (const out of outputs) for (const s of [KEY, PASSWORD]) assert.ok(!out.includes(s), "a secret was printed"); };
  return { base, app, repo, state, cli, read, noSecrets };
}

test("arguments are strict: a typo never turns into an apply", () => {
  assert.deepEqual(parseFixArgs(["--fix", "."]), { path: ".", apply: false, undo: false, keepEdits: false, include: null, json: false });
  assert.deepEqual(parseFixArgs([".", "--fix", "--apply", "--include", "2,5", "--json"]), { path: ".", apply: true, undo: false, keepEdits: false, include: [2, 5], json: true });
  assert.equal(parseFixArgs(["--fix"]).path, ".");
  const id = "a".repeat(32);
  for (const bad of [["--fix", "--all", id], ["--fix", "--apply", "--all"], ["--fix", "--apply", "--all", "1"],
    ["--fix", "--apply", "--all", id, "--include", "2"], ["--fix", "a", "b"], ["--fix", ".", "--aply"], ["--fix", ".", "--apply", "--undo"], ["--fix", ".", "--include", "1"], ["--fix", ".", "--apply", "--include"],
    ["--fix", ".", "--apply", "--include", "1,"], ["--fix", ".", "--apply", "--include", "all"], ["--fix", ".", "--apply", "--apply"], ["--fix", ".", "--undo", "--include", "1"], ["--fix", ".", "--keep-edits"], ["--fix", ".", "--apply", "--keep-edits"]])
    assert.equal(parseFixArgs(bad), null, bad.join(" "));
});

test("bare --fix previews the current folder in a pipe, even if stdin says apply", (t) => {
  const p = setup(t, { enabled: true });
  const plan = JSON.parse(p.cli(["--fix", "--json"]).stdout);
  const preview = p.cli(["--fix"], { input: "apply\n" + grant(plan.digest) + "\n" });
  assert.equal(preview.status, 1);
  assert.ok(preview.stdout.includes("--apply --all " + plan.id));
  assert.equal(p.read("src/pay.js"), SOURCE);
  assert.equal(fs.existsSync(path.join(p.repo, ".gitignore")), false);
  p.noSecrets();
});

test("bulk apply needs the exact preview and a valid grant, rescans and undoes both files", (t) => {
  const p = setup(t, { enabled: true });
  const preview = () => JSON.parse(p.cli(["--fix", "--json"]).stdout);
  const plan = preview();
  const apply = (id, digest) => p.cli(["--fix", ".", "--apply", "--all", id, "--json"], { input: grant(digest) + "\n" });
  assert.equal(apply(plan.id, "0".repeat(64)).status, 2);
  fs.writeFileSync(path.join(p.repo, "src", "second.js"), SOURCE);
  const updated = preview();
  const stale = apply(plan.id, updated.digest);
  assert.equal(stale.status, 2);
  assert.match(stale.stderr, /preview.*changed/i);
  assert.equal(apply(updated.id, plan.digest).status, 2);
  assert.equal(fs.existsSync(path.join(p.repo, ".gitignore")), false);
  assert.equal(p.read("src/pay.js"), SOURCE);
  assert.equal(p.read("src/second.js"), SOURCE);
  const fresh = preview();
  const success = apply(fresh.id, fresh.digest);
  assert.equal(success.status, 0, success.stderr);
  const result = JSON.parse(success.stdout);
  assert.equal(result.applied.length, 3);
  assert.equal(result.remaining.length, 0);
  assert.ok(result.manual.includes("Revoke the old key."));
  assert.equal(p.cli(["--fix", ".", "--undo"]).status, 0);
  assert.equal(p.read("src/pay.js"), SOURCE);
  assert.equal(p.read("src/second.js"), SOURCE);
  assert.equal(fs.existsSync(path.join(p.repo, ".gitignore")), false);
  p.noSecrets();
});

test("short fix commands preview in pipes, apply with a grant and undo from the current folder", (t) => {
  const p = setup(t, { enabled: true });
  const plan = JSON.parse(p.cli(["fix", "--json"]).stdout);
  assert.deepEqual(plan, JSON.parse(p.cli(["--fix", ".", "--json"]).stdout));
  const preview = p.cli(["fix", "."], { input: "apply\n" + grant(plan.digest) + "\n" });
  assert.equal(preview.status, 1);
  assert.equal(p.read("src/pay.js"), SOURCE);
  assert.equal(fs.existsSync(path.join(p.repo, ".gitignore")), false);
  for (const command of [["fix", "--aply"], ["undo", "--keep-edit"], ["fix", "missing"]])
    assert.equal(p.cli(command).status, 64, command.join(" "));
  for (const command of [["fix", "--help"], ["undo", "--help"]]) {
    const help = p.cli(command);
    assert.equal(help.status, 0, help.stderr);
    assert.match(help.stdout, /caelo fix \[path\]/);
    assert.match(help.stdout, /caelo undo \[path\]/);
  }
  const result = p.cli(["fix", "--apply", "--all", plan.id], { input: grant(plan.digest) + "\n" });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Applied 2 changes/);
  assert.equal(p.cli(["undo"]).status, 0);
  assert.equal(p.read("src/pay.js"), SOURCE);
  assert.equal(fs.existsSync(path.join(p.repo, ".gitignore")), false);
  p.noSecrets();
});

test("fix and undo folders still scan through explicit paths and existing script calls", (t) => {
  const p = setup(t);
  for (const name of ["fix", "undo"]) {
    fs.mkdirSync(path.join(p.repo, name));
    fs.writeFileSync(path.join(p.repo, name, "app.js"), "const value = 1;\n");
    for (const spelling of [name, "./" + name]) {
      const result = p.cli([spelling, "--json"]);
      assert.equal(result.status, 0, result.stderr);
      const report = JSON.parse(result.stdout);
      assert.equal(report.examined, 1);
      assert.equal(report.items, undefined);
      assert.equal(p.cli([spelling]).status, 0);
    }
  }
  assert.equal(fs.existsSync(p.state), false);
});

for (const command of [["--fix"], ["fix"], ["fix", "."]])
test(`interactive ${command.join(" ")} approval and the hidden grant prompt read separate lines`, { timeout: 15000 }, async (t) => {
  const p = setup(t, { enabled: true });
  const { digest } = JSON.parse(p.cli(["--fix", "--json"]).stdout);
  const token = grant(digest);
  const tty = path.join(p.base, "tty.cjs");
  fs.writeFileSync(tty, "process.stdin.isTTY = process.stdout.isTTY = process.stderr.isTTY = true; process.stdin.setRawMode = () => process.stdin;\n");
  const child = spawn(process.execPath, ["--require", tty, path.join(p.app, "bin", "caelo.js"), ...command], {
    cwd: p.repo, windowsHide: true, env: cliEnvironment(p.state),
  });
  t.after(() => { if (child.exitCode === null) child.kill(); });
  let out = "", err = "", step = 0;
  child.stdout.on("data", (data) => { out += data; });
  child.stderr.on("data", (data) => {
    err += data;
    if (step === 0 && err.includes("Type apply")) { step++; child.stdin.write("apply\n"); }
    if (step === 1 && err.includes("Paste the grant")) { step++; child.stdin.end(token + "\n"); }
  });
  const code = await new Promise((resolve, reject) => child.once("close", resolve).once("error", reject));
  assert.equal(code, 0, err);
  assert.equal(step, 2);
  assert.match(err, /Already purchased\? Run caelo login with the account you used to pay/);
  assert.match(err, /https:\/\/caelo\.sh\/fix[\s\S]*Press Enter to cancel/);
  assert.match(out, /Applied 2 changes/);
  assert.match(out, /To put the files back: caelo undo/);
  assert.doesNotMatch(out, /Every detail:|--include|--apply --all/);
  for (const secret of [KEY, PASSWORD, token]) assert.ok(!(out + err).includes(secret));
});

test("repair handoff explains purchase recovery and cancellation without changing files", (t) => {
  const p = setup(t, { enabled: true });
  const plan = JSON.parse(p.cli(["fix", "--json"]).stdout);
  const tty = path.join(p.base, "tty.cjs");
  fs.writeFileSync(tty, "process.stdin.isTTY = process.stdout.isTTY = process.stderr.isTTY = true; process.stdin.setRawMode = () => process.stdin;\n");
  const env = { NODE_OPTIONS: `--require="${tty.replaceAll("\\", "/")}"`, CI: "" };
  for (const input of ["\n", "\u0003", ""]) {
    const apply = p.cli(["fix", "--apply", "--all", plan.id], { input, env });
    assert.equal(apply.status, 2, apply.stderr);
    assert.match(apply.stderr, /Already purchased\? Run caelo login/);
    assert.match(apply.stderr, /Repair cancelled\. No changes were applied/);
    assert.doesNotMatch(apply.stderr, /Invalid Quick Fix grant/);
  }
  const declined = p.cli(["fix"], { input: "\n", env });
  assert.equal(declined.status, 1);
  assert.match(declined.stderr, /Repair cancelled\. No changes were applied/);
  assert.doesNotMatch(declined.stderr, /Paste the grant/);
  assert.equal(p.read("src/pay.js"), SOURCE);
  assert.equal(fs.existsSync(path.join(p.repo, ".gitignore")), false);
  p.noSecrets();
});

test("CI and JSON never ask for approval or grants, while explicit scripted grants still work", (t) => {
  const p = setup(t, { enabled: true });
  const plan = JSON.parse(p.cli(["fix", "--json"]).stdout);
  const token = grant(plan.digest);
  const tty = path.join(p.base, "tty.cjs");
  fs.writeFileSync(tty, "process.stdin.isTTY = process.stdout.isTTY = process.stderr.isTTY = true; process.stdin.setRawMode = () => process.stdin;\n");
  const env = { NODE_OPTIONS: `--require="${tty.replaceAll("\\", "/")}"`, CI: "" };
  const store = path.join(p.state, "caelo", "account");
  fs.mkdirSync(store, { recursive: true, mode: 0o700 });
  const accountToken = "caelo_cli_" + "A".repeat(43);
  fs.writeFileSync(path.join(store, "session.json"), JSON.stringify({ token: accountToken, username: "alice", expiresAt: Math.floor(Date.now() / 1000) + 86400 }), { mode: 0o600 });
  // A signed-in script must use its supplied grant without trying to recover one over the network.
  fs.writeFileSync(path.join(p.app, "lib", "account-api.js"), 'export async function callApi() { throw new Error("unexpected account request"); }\n');
  for (const [args, mode] of [...CI_MARKERS.map((name) => [["fix"], { [name]: "true" }]), [["fix", "--json"], {}]]) {
    const r = p.cli(args, { input: `apply\n${token}\n`, env: { ...env, ...mode } });
    assert.equal(r.status, 1, r.stderr);
    assert.doesNotMatch(r.stderr, /Type apply|Paste the grant|Already purchased/);
    if (args.includes("--json")) assert.doesNotThrow(() => JSON.parse(r.stdout), r.stderr);
    assert.equal(p.read("src/pay.js"), SOURCE);
    assert.equal(fs.existsSync(path.join(p.repo, ".gitignore")), false);
  }
  for (const [flags, mode] of [[["--json"], {}], ...CI_MARKERS.map((name) => [[], { [name]: "true" }])]) {
    const refused = p.cli(["fix", "--apply", "--all", plan.id, ...flags], { input: token + "\n", env: { ...env, ...mode } });
    assert.equal(refused.status, 2);
    assert.match(refused.stderr, /pipe a grant/i);
    assert.ok(!refused.stderr.includes(token));
    assert.equal(p.read("src/pay.js"), SOURCE);
  }
  const applied = p.cli(["fix", "--apply", "--all", plan.id, "--json"], { input: token + "\n", env: { CI: "true" } });
  assert.equal(applied.status, 0, applied.stderr);
  assert.equal(JSON.parse(applied.stdout).applied.length, 2);
  assert.doesNotMatch(applied.stderr, /Type apply|Paste the grant|Already purchased|unexpected account request/);
  assert.ok(!(applied.stdout + applied.stderr).includes(token));
  assert.ok(!(applied.stdout + applied.stderr).includes(accountToken));
  p.noSecrets();
});

test("the shipped build offers the plan and applies only a grant signed by caelo.sh, whatever the environment says", (t) => {
  const p = setup(t);
  const scan = p.cli(["."]);
  assert.equal(scan.stdout.match(/--fix/g)?.length, 1, "one line points to the free preview");
  assert.match(scan.stdout, /draft repairs for 2 of these findings/);
  assert.equal(fs.existsSync(p.state), false, "a normal scan writes no state");
  assert.doesNotMatch(p.cli([".", "--json"]).stdout, /--fix/);

  const preview = p.cli(["--fix", "."]);
  assert.equal(preview.status, 1, "a critical finding is open, as for a scan");
  assert.match(preview.stdout, /EXPOSED KEYS[\s\S]*2\. Read the key[\s\S]*src\/pay\.js:1\n[\s\S]*SAFE[\s\S]*1\. Ignore the env file[\s\S]*\.gitignore:1\n   \| \+\/\.env/);
  assert.match(preview.stdout, /\| -.*\[redacted\]/);
  assert.equal(preview.stdout.match(/Revoke the old key/g).length, 1, "each step once");
  assert.doesNotMatch(preview.stdout, /not available yet/);
  assert.doesNotMatch(preview.stdout, /\$\d/, "the price is on the page, not in the terminal");
  const { digest } = JSON.parse(p.cli(["--fix", ".", "--json"]).stdout);
  assert.ok(preview.stdout.includes(`https://caelo.sh/fix#${digest}`), "the offer names this plan");
  assert.match(preview.stdout, /name it with --include 2/);

  // The grant below is signed by a test key, not by caelo.sh: no environment or input makes the shipped build take it.
  for (const env of [{}, { CAELO_FIX: "1", CAELO_FIX_ENABLED: "true", NODE_ENV: "test", CI: "1" }]) {
    const r = p.cli(["--fix", ".", "--apply", "--include", "2"], { input: grant(digest) + "\n", env });
    assert.equal(r.status, 2);
    assert.doesNotMatch(r.stderr, /not available yet/);
  }
  assert.equal(p.read("src/pay.js"), SOURCE);
  assert.equal(fs.existsSync(path.join(p.repo, ".gitignore")), false);
  assert.equal(p.cli(["--fix", ".", "--undo"]).status, 2);
  assert.equal(p.cli(["--fix", ".", "--aply"]).status, 64);
  assert.equal(p.cli(["--fix", "missing-folder"]).status, 64);
  p.noSecrets();
});

test("with applying on: the right grant applies, the result is explained, undo restores", (t) => {
  const p = setup(t, { enabled: true });
  const plan = JSON.parse(p.cli(["--fix", ".", "--json"]).stdout);
  assert.equal(plan.schemaVersion, 1);
  assert.deepEqual(plan.items.map((i) => [i.n, i.tier]), [[1, "safe"], [2, "review"]]);
  assert.ok(p.cli(["--fix", "."]).stdout.includes(`https://caelo.sh/fix#${plan.digest}`));

  for (const input of ["", "bad\n", grant("0".repeat(64)) + "\n"]) assert.equal(p.cli(["--fix", ".", "--apply"], { input }).status, 2);
  assert.equal(p.cli(["--fix", ".", "--apply", "--include", "9"], { input: grant(plan.digest) + "\n" }).status, 2);
  assert.equal(p.read("src/pay.js"), SOURCE);

  const token = grant(plan.digest);
  const applied = p.cli(["--fix", ".", "--apply", "--include", "2"], { input: token + "\n" });
  assert.equal(applied.status, 0, applied.stderr);
  assert.match(applied.stdout, /Applied 2 changes\. A complete rescan no longer detects[\s\S]*not proof[\s\S]*score before: \d+\/100\nscore after: 100\/100\nfindings remaining: 0/);
  assert.match(applied.stdout, /Revoke the old key/);
  assert.ok(!applied.stdout.includes(token));
  assert.match(p.read("src/pay.js"), /process\.env\.STRIPE_SECRET_KEY/);
  assert.equal(p.read(".gitignore"), "/.env\n");

  const undone = p.cli(["--fix", ".", "--undo"]);
  assert.equal(undone.status, 0, undone.stderr);
  assert.match(undone.stdout, /src\/pay\.js/);
  assert.equal(p.read("src/pay.js"), SOURCE);
  assert.equal(fs.existsSync(path.join(p.repo, ".gitignore")), false);

  const safeOnly = p.cli(["--fix", ".", "--apply", "--json"], { input: token + "\n" });
  assert.equal(safeOnly.status, 1, "the critical key is still open");
  const result = JSON.parse(safeOnly.stdout);
  assert.deepEqual(result.applied.map((i) => i.n), [1]);
  assert.equal(p.read("src/pay.js"), SOURCE, "a review change is never applied unnamed");
  fs.appendFileSync(path.join(p.repo, ".gitignore"), "mine\n");
  const refused = p.cli(["--fix", ".", "--undo"]);
  assert.equal(refused.status, 2);
  assert.match(refused.stderr, /\.gitignore[\s\S]*--undo --keep-edits/);
  const kept = p.cli(["--fix", ".", "--undo", "--keep-edits"]);
  assert.equal(kept.status, 0, kept.stderr);
  assert.match(kept.stdout, /left as they are:\n- \.gitignore/);
  assert.equal(p.read(".gitignore"), "/.env\nmine\n");
  p.noSecrets();
});

test("opt-in receipts describe apply and undo without exporting private project data", (t) => {
  const p = setup(t, { enabled: true });
  const plan = JSON.parse(p.cli(["--fix", ".", "--json"]).stdout);
  const token = grant(plan.digest);
  const receipt = path.join(p.base, "repair.json");
  const applied = p.cli(["--fix", ".", "--apply", "--include", "2", "--receipt", receipt], { input: token + "\n" });
  assert.equal(applied.status, 0, applied.stderr);
  const raw = fs.readFileSync(receipt, "utf8"), data = JSON.parse(raw);
  assert.equal(data.format, "caelo-repair/v1");
  assert.equal(data.summary.outcome, "applied");
  assert.equal(data.summary.changedFiles, 2);
  assert.equal(data.summary.remaining, 0);
  assert.ok(data.summary.manual > 0);
  assert.equal(data.verification.after.status, "completed");
  assert.equal(data.scores.after, 100);
  for (const value of [KEY, PASSWORD, token, p.repo, "pay.js", "STRIPE_SECRET_KEY"]) assert.ok(!raw.includes(value), value);
  const refused = p.cli(["--fix", ".", "--undo", "--receipt", receipt]);
  assert.equal(refused.status, 2);
  assert.match(p.read("src/pay.js"), /process.env/);
  assert.equal(fs.readFileSync(receipt, "utf8"), raw);
  const undoFile = path.join(p.base, "undo.json");
  const undone = p.cli(["--fix", ".", "--undo", "--receipt", undoFile]);
  assert.equal(undone.status, 0, undone.stderr);
  assert.equal(p.read("src/pay.js"), SOURCE);
  const saved = JSON.parse(fs.readFileSync(undoFile));
  assert.deepEqual({ ...saved.summary, at: null }, { at: null, outcome: "undone", changedFiles: 2, remaining: null, manual: null });
  assert.equal(saved.verification, null);
});

test("receipt destinations are checked before authorization and failed repairs leave no empty receipt", (t) => {
  const p = setup(t, { enabled: true });
  const inside = path.join(p.repo, "receipt.json");
  assert.equal(p.cli(["--fix", ".", "--apply", "--receipt", inside]).status, 2);
  assert.equal(fs.existsSync(inside), false);
  const absent = path.join(p.base, "absent.json");
  assert.equal(p.cli(["--fix", ".", "--apply", "--receipt", absent]).status, 2);
  assert.equal(fs.existsSync(absent), false);
  assert.equal(p.read("src/pay.js"), SOURCE);
  for (const args of [["--fix", ".", "--receipt", absent], ["--fix", ".", "--apply", "--receipt"], ["--fix", ".", "--apply", "--receipt", absent, "--receipt", absent]]) {
    assert.equal(p.cli(args).status, 64);
  }
});

test("a hostile folder or file name cannot write to the terminal", { skip: process.platform === "win32" && "Windows does not allow these names" }, (t) => {
  const p = setup(t);
  fs.writeFileSync(path.join(p.repo, "src", "x\u001b[2J\nNo findings.js"), SOURCE);
  const out = p.cli(["--fix", "."]).stdout;
  assert.ok(!out.includes("\u001b"));
  assert.doesNotMatch(out, /^No findings/m);
});

test("the report line appears only for a completed scan with a fix", () => {
  const finding = { ruleId: "env.not-ignored", severity: "medium", title: "t", file: ".env", line: 1, why: "w", fix: "f" };
  const scan = { target: "x", examined: 1, skipped: 0, status: "completed", coverage: { gaps: {} }, findings: [finding], notes: [] };
  assert.match(formatReport(scan, { footer: true, fixable: 1 }), /--fix/);
  assert.match(formatReport(scan, { footer: true, fixable: 1, client: "mcp" }), /plan_fixes/);
  assert.doesNotMatch(formatReport(scan, { footer: true }), /--fix|plan_fixes/);
});

test("the MCP tools plan and verify, write nothing to the project and keep the folder limits", async (t) => {
  const p = setup(t);
  const { fixers } = await import(`data:text/javascript,${encodeURIComponent(FIXERS)}`);
  const opts = { fixers, dir: path.join(p.base, "mcp-state") };
  const list = () => fs.readdirSync(p.repo, { recursive: true }).filter((f) => !String(f).startsWith(".git")).sort().join();
  const files = list();
  const answer = (r) => { assert.ok(!r.isError, r.content[0].text); assert.match(r.content[0].text, /instructions/i); return JSON.parse(r.content[1].text); };

  const planned = planFixes(p.repo, opts);
  const plan = answer(planned);
  assert.equal(plan.items.length, 2);
  for (const s of [KEY, PASSWORD]) assert.ok(!JSON.stringify(planned).includes(s));
  const check = (args) => answer(checkFixes(p.repo, args, opts));
  const open = check({ plan_id: plan.id });
  assert.equal(open.nothingDetected, false);
  assert.equal(open.remaining.length, 2);
  assert.equal(list(), files);
  assert.equal(p.read("src/pay.js"), SOURCE);

  fs.rmSync(path.join(p.repo, "src", "pay.js"));
  fs.writeFileSync(path.join(p.repo, ".gitignore"), "/.env\n");
  const deleted = check({ plan_id: plan.id });
  assert.equal(deleted.nothingDetected, false, "a deleted file is not a repair");
  assert.equal(deleted.unproven[0].file, "src/pay.js");

  fs.writeFileSync(path.join(p.repo, "src", "pay.js"), SOURCE.replace(`"${KEY}"`, "process.env.STRIPE_SECRET_KEY"));
  assert.equal(check({ plan_id: plan.id }).nothingDetected, true);
  assert.equal(check({ findings: plan.items.flatMap((i) => i.findings) }).nothingDetected, true);

  for (const args of [{}, { findings: [] }, { findings: [{ file: "a" }] }, { plan_id: "../../x" }, { plan_id: "0".repeat(32) }]) assert.equal(checkFixes(p.repo, args, opts).isError, true, JSON.stringify(args));
  for (const tool of [(x) => roast(x), (x) => planFixes(x, opts), (x) => checkFixes(x, { findings: [{ ruleId: "a", file: "b" }] }, opts)])
    for (const target of [undefined, "", path.join(p.base, "none"), path.parse(p.base).root, os.homedir()]) assert.equal(tool(target).isError, true, String(target));
});

test("a signed-in terminal fetches its grant, sends digests only, and falls back to pasting", async (t) => {
  const p = setup(t, { enabled: true });
  const requests = [];
  let answer = () => [404, { error: "not_found", message: "none" }];
  const server = http.createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    requests.push({ url: req.url, body: JSON.parse(body), auth: req.headers.authorization });
    const [status, data] = answer(JSON.parse(body).claimDigest);
    res.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify(data));
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  t.after(() => server.close());
  fs.writeFileSync(path.join(p.app, "lib", "account-release.js"), `export const ACCOUNT_ORIGIN = "http://127.0.0.1:${server.address().port}";\n`);
  const tty = path.join(p.base, "tty.cjs");
  fs.writeFileSync(tty, "process.stdin.isTTY = process.stdout.isTTY = process.stderr.isTTY = true; process.stdin.setRawMode = () => process.stdin;\n");
  const secretsSeen = [];
  const run = (args, { terminal = true, input = "", bare = false } = {}) => new Promise((done) => {
    const child = spawn(process.execPath, [...(terminal ? ["--require", tty] : []), path.join(p.app, "bin", "caelo.js"), ...(bare ? ["fix"] : ["--fix", "."]), ...args],
      { cwd: p.repo, windowsHide: true, env: cliEnvironment(p.state) });
    let out = "", err = "";
    child.stdout.on("data", (c) => { out += c; });
    child.stderr.on("data", (c) => { err += c; });
    child.on("close", (code) => { secretsSeen.push(out, err); done({ code, out, err }); });
    child.stdin.on("error", () => {});
    child.stdin.end(input);
  });
  const { digest } = JSON.parse((await run(["--json"])).out);
  assert.equal(requests.length, 0, "a preview asks nothing");
  const token = "caelo_cli_" + "A".repeat(43);

  // Not signed in, then signed in but not a terminal: no request.
  assert.equal((await run(["--apply"], { input: "bad\n" })).code, 2);
  const store = path.join(p.state, "caelo", "account");
  fs.mkdirSync(store, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(store, "session.json"), JSON.stringify({ token, username: "alice", expiresAt: Math.floor(Date.now() / 1000) + 86400 }), { mode: 0o600 });
  assert.equal((await run(["--apply"], { terminal: false, input: "bad\n" })).code, 2);
  assert.equal((await run(["--apply", "--include", "9"])).code, 2, "a wrong number is refused before any request");
  assert.equal(requests.length, 0);

  for (const input of ["", "\n", "yes\n"]) {
    const declined = await run([], { bare: true, input });
    assert.match(declined.err, /Apply all 2 supported changes/);
    assert.equal(declined.code, 1);
    assert.equal(p.read("src/pay.js"), SOURCE);
    assert.equal(requests.length, 0);
  }

  // A forged grant and a grant for something else change nothing.
  const other = generateKeyPairSync("ed25519").privateKey;
  for (const bad of [(d) => { const body = grant(d).split(".")[0]; return body + "." + sign(null, Buffer.from(body), other).toString("base64url"); }, () => grant("f".repeat(64))]) {
    answer = (d) => [200, { grant: bad(d) }];
    assert.equal((await run(["--apply"])).code, 2);
  }
  assert.equal(fs.existsSync(path.join(p.repo, ".gitignore")), false);

  // Paid: the safe change first, the review change later, one purchase. The server only knows the first digest.
  answer = (d) => (d === digest ? [200, { grant: grant(d) }] : [404, { error: "not_found", message: "none" }]);
  const bulk = await run([], { bare: true, input: "apply\n" });
  assert.equal(bulk.code, 0, bulk.err);
  assert.match(bulk.out, /Applied 2 changes/);
  assert.equal(p.read(".gitignore"), "/.env\n");
  assert.match(p.read("src/pay.js"), /process\.env\.STRIPE_SECRET_KEY/);
  assert.equal((await run(["--undo"])).code, 0);
  const first = await run(["--apply"]);
  assert.equal(first.code, 1, first.err);
  assert.match(first.err, /Found your purchase on caelo\.sh \(signed in as alice\)/);
  assert.equal(p.read(".gitignore"), "/.env\n");
  const between = await run([]);
  assert.match(between.out, /2\. Read the key from the environment .*\[in the plan you bought\]/);
  assert.match(between.out, /You already bought these changes/);
  assert.doesNotMatch(between.out, /caelo\.sh\/fix#/, "nothing to buy twice");
  const second = await run(["--apply", "--include", "2"]);
  assert.equal(second.code, 0, second.err);
  assert.match(p.read("src/pay.js"), /process\.env\.STRIPE_SECRET_KEY/);

  // No purchase found, or the server fails: the pasted grant still works.
  for (const [status, message] of [[404, /No purchase of this plan was found for alice/], [500, /try later/]]) {
    assert.equal((await run(["--undo"])).code, 0);
    answer = () => [status, { error: "x", message: "try later" }];
    const pasted = await run(["--apply", "--include", "2"], { input: grant(digest) + "\n" });
    assert.equal(pasted.code, 0, pasted.err);
    assert.match(pasted.err, message);
    assert.match(pasted.err, /Paste the grant/);
    assert.match(pasted.err, /Already purchased\? Run caelo login/);
  }
  for (const r of requests) {
    assert.equal(r.url, "/api/fixes/cli/grant");
    assert.deepEqual(Object.keys(r.body), ["claimDigest"]);
    assert.match(r.body.claimDigest, /^[a-f0-9]{64}$/);
    assert.equal(r.auth, "Bearer " + token);
  }
  for (const out of secretsSeen) for (const s of [KEY, PASSWORD, token]) assert.ok(!out.includes(s));
});

test("the desktop extension lists the tools the server has", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "desktop-extension", "manifest.json"), "utf8"));
  assert.deepEqual(manifest.tools.map((tool) => tool.name), TOOL_NAMES);
});
