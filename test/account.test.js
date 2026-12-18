import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { guardNote } from "../lib/after-scan.js";
import { applyFix } from "../lib/quick-fix.js";

const SRC = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const TOKEN = "caelo_cli_" + "A".repeat(43);
// Synthetic. A value that says "fake" or "test" is skipped by the scanner as a placeholder.
const SECRET = "sk_live_" + "51Hq8ZtWm4Rk7Vb2Nc9Xp3Ld";
const soon = () => Math.floor(Date.now() / 1000) + 86400;
const FREE = { username: "alice", tier: "free", guard: { state: "none", paidUntil: 0, renews: false, available: true }, quickFixes: { orders: [], more: false } };
const GUARD = { ...FREE, tier: "guard", guard: { state: "active", paidUntil: 1893456000, renews: true, available: true } };

// Copies the CLI and points the copy at a local server. The shipped CLI has no setting that can do this.
async function setup(t, files = { "src/pay.js": `const k = "${SECRET}";\n` }) {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "caelo-account-")));
  const app = path.join(dir, "app"), project = path.join(dir, "project"), config = path.join(dir, "config");
  fs.mkdirSync(config);
  for (const name of ["bin", "lib", "package.json"]) fs.cpSync(path.join(SRC, name), path.join(app, name), { recursive: true });
  fs.symlinkSync(path.join(SRC, "node_modules"), path.join(app, "node_modules"), "junction");
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(project, name)), { recursive: true });
    fs.writeFileSync(path.join(project, name), text);
  }
  const requests = [], routes = {};
  const server = http.createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    const route = req.url.replace("/api/fixes/cli/", "");
    requests.push({ route, method: req.method, headers: req.headers, body: JSON.parse(body) });
    const [status, data, headers = {}] = routes[route]?.(JSON.parse(body), req) ?? [404, { error: "not_found", message: "Page not found." }];
    res.writeHead(status, { "Content-Type": "application/json", ...headers }).end(typeof data === "string" ? data : JSON.stringify(data));
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  t.after(() => { server.close(); fs.rmSync(dir, { recursive: true, force: true }); });
  fs.writeFileSync(path.join(app, "lib", "account-release.js"), `export const ACCOUNT_ORIGIN = "http://127.0.0.1:${server.address().port}";\n`);
  // Pretends to be a terminal, and records every attempt to open a connection or look up a name.
  const tty = path.join(dir, "tty.cjs"), netlog = path.join(dir, "net.log");
  fs.writeFileSync(tty, "process.stdin.isTTY = process.stdout.isTTY = process.stderr.isTTY = true;\n");
  const blocked = path.join(dir, "net.cjs");
  fs.writeFileSync(blocked, `const note = (what) => { require("node:fs").appendFileSync(${JSON.stringify(netlog)}, what + "\\n"); throw new Error("network blocked"); };
require("node:net").Socket.prototype.connect = () => note("connect"); require("node:dns").lookup = () => note("dns"); require("node:dgram").createSocket = () => note("udp");
globalThis.fetch = () => note("fetch");\n`);
  const run = (args, { terminal = args[0] === "login", offline = false, input = "", env = {}, cwd = project } = {}) => new Promise((done) => {
    const flags = [...(terminal ? ["--require", tty] : []), ...(offline ? ["--require", blocked] : [])];
    const clean = { ...process.env };
    for (const name of ["CI", "CONTINUOUS_INTEGRATION", "GITHUB_ACTIONS", "GITLAB_CI", "TF_BUILD", "BUILD_NUMBER", "TEAMCITY_VERSION", "PRE_COMMIT", "CAELO_NO_PROMPTS"]) delete clean[name];
    const child = spawn(process.execPath, [...flags, path.join(app, "bin", "caelo.js"), ...args], { cwd, env: { ...clean, LOCALAPPDATA: config, XDG_CONFIG_HOME: config, XDG_STATE_HOME: path.join(dir, "state"), ...env } });
    let out = "", err = "";
    child.stdout.on("data", (c) => { out += c; });
    child.stderr.on("data", (c) => { err += c; });
    child.on("close", (code) => done({ code, out, err, all: out + err }));
    child.stdin.on("error", () => {});
    child.stdin.end(input);
  });
  const store = path.join(config, "caelo", "account"), sessionFile = path.join(store, "session.json");
  const device = { deviceCode: "D".repeat(43), userCode: "BCDF-GHJK", verifyUrl: "https://caelo.sh/account", expiresIn: 600, interval: 1 };
  Object.assign(routes, { device: () => [200, device], token: () => [200, { token: TOKEN, username: "alice", expiresAt: soon() }], account: () => [200, FREE], logout: () => [200, { ok: true }] });
  const seed = (changes = {}) => { fs.mkdirSync(store, { recursive: true, mode: 0o700 }); fs.writeFileSync(sessionFile, JSON.stringify({ token: TOKEN, username: "alice", expiresAt: soon(), ...changes }), { mode: 0o600 }); };
  return { dir, app, project, config, store, sessionFile, requests, routes, server, netlog, run, seed, device };
}

test("login waits for approval, stores the token privately, then account and logout use it", async (t) => {
  const s = await setup(t);
  let polls = 0;
  s.routes.token = () => (++polls < 3 ? [400, { error: "authorization_pending", message: "Waiting" }] : [200, { token: TOKEN, username: "alice", expiresAt: soon() }]);
  const login = await s.run(["login"]);
  assert.equal(login.code, 0, login.all);
  assert.match(login.out, /\/account in your browser[\s\S]*BCDF-GHJK[\s\S]*Signed in as alice\nPlan: Free/);
  assert.ok(!login.all.includes(TOKEN) && !login.all.includes(s.device.deviceCode));
  assert.equal(polls, 3);
  assert.deepEqual(Object.keys(s.requests[0].body), ["platform", "version"], "nothing about the project or computer is sent");
  assert.deepEqual(fs.readdirSync(s.store), ["session.json"]);
  assert.ok(!fs.readdirSync(s.project).some((name) => name !== "src"), "nothing is written to the project");
  if (process.platform !== "win32") {
    assert.equal(fs.statSync(s.sessionFile).mode & 0o777, 0o600);
    assert.equal(fs.statSync(s.store).mode & 0o777, 0o700);
  } else {
    const shell = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    const command = "$ErrorActionPreference='Stop'; [IO.File]::GetAccessControl($env:F).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | % { $_.IdentityReference.Value }; 'me ' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value";
    const acl = execFileSync(shell, ["-NoProfile", "-Command", command], { env: { ...process.env, F: s.sessionFile }, encoding: "utf8" }).trim().split(/\r?\n/);
    const me = acl.pop().slice(3);
    assert.ok(acl.length && acl.every((sid) => sid === me), acl.join());
  }
  s.routes.account = () => [200, { ...GUARD, guard: { ...GUARD.guard, baseRepos: 1, addonRepos: 2, maxRepos: 3,
    addonAvailable: true, billingModel: "units", addonAmountMinor: 9900 },
    quickFixes: { orders: [{ orderId: "order_abc123", createdAt: 1795910400, status: "refunded" }], more: false } }];
  const account = await s.run(["account"]);
  assert.equal(account.code, 0);
  assert.match(account.out, /Plan: Caelo Guard \(US\$249\/month\)\nPaid until 2030-01-01, then renews monthly/);
  assert.match(account.out, /One GitHub repository included\. Each additional repository is US\$99\/month[\s\S]*order_abc123 {2}refunded/);
  assert.equal(s.requests.at(-1).headers.authorization, "Bearer " + TOKEN);
  assert.match(account.out, /Total capacity: 3/);
  s.routes.account = () => [200, { ...GUARD, guard: { ...GUARD.guard, baseRepos: 5, addonRepos: 0, maxRepos: 5 } }];
  const retained = await s.run(["account"]);
  assert.match(retained.out, /Five GitHub repositories retained.*Total capacity: 5/);
  assert.doesNotMatch(retained.out, /One GitHub|US\$99/);
  s.routes.account = () => [200, GUARD];
  assert.match((await s.run(["account"])).out, /Check your repository allowance/);
  const out = await s.run(["logout"]);
  assert.match(out.out, /Signed out\./);
  assert.equal(s.requests.at(-1).route, "logout");
  assert.ok(!fs.existsSync(s.sessionFile));
  assert.match((await s.run(["account"])).out, /Not signed in\. Free local features/);
});

test("login reports a declined or expired code and never runs in CI", async (t) => {
  const s = await setup(t);
  s.routes.token = () => [400, { error: "access_denied", message: "" }];
  const declined = await s.run(["login"]);
  assert.equal(declined.code, 2);
  assert.match(declined.err, /declined/);
  s.routes.token = () => [400, { error: "expired_token", message: "" }];
  assert.match((await s.run(["login"])).err, /expired/);
  const before = s.requests.length;
  assert.match((await s.run(["login"], { env: { CI: "true" } })).err, /does not run in CI/);
  assert.equal(s.requests.length, before);
  assert.ok(!fs.existsSync(s.sessionFile));
});

test("the sign-in is never stored inside the project", async (t) => {
  const s = await setup(t);
  const inside = path.join(s.project, "cfg");
  const res = await s.run(["login"], { env: { LOCALAPPDATA: inside, XDG_CONFIG_HOME: inside } });
  assert.equal(res.code, 2);
  assert.match(res.err, /must be outside/);
  assert.equal(s.requests.length, 0);
  assert.ok(!fs.existsSync(inside));
});

test("scans make no network request in any mode, signed in or not", async (t) => {
  const s = await setup(t, { "src/pay.js": `const k = "${SECRET}";\n`, "db/1.sql": "create table invoices (id int);\n", "supabase/config.toml": "" });
  for (const signedIn of [false, true]) {
    if (signedIn) s.seed({ offerGuard: true });
    for (const [args, options] of [[["."], {}], [[".", "--json"], {}], [[".", "--json"], { terminal: true }], [["."], { terminal: true, input: "\n" }], [["."], { terminal: true, env: { CI: "1" } }]]) {
      const res = await s.run(args, { offline: true, ...options });
      assert.equal(res.code, 1, res.all);
      assert.match(res.out, /secrets\.stripe-secret/);
    }
  }
  const init = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } } });
  const call = JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "roast_project", arguments: { path: s.project } } });
  const mcp = await s.run(["--mcp"], { offline: true, terminal: true, input: `${init}\n${call}\n` });
  assert.match(mcp.out, /secrets\.stripe-secret/);
  assert.doesNotMatch(mcp.out, /Sign in|249/);
  assert.ok(!fs.existsSync(s.netlog), "no connection was attempted");
  assert.equal(s.requests.length, 0);
  // The recorder itself works: an account command trips it.
  await s.run(["account"], { offline: true });
  assert.ok(fs.existsSync(s.netlog));
});

test("offers appear only in an interactive terminal, after the results, and never change the exit code", async (t) => {
  const s = await setup(t);
  const plain = await s.run(["."]);
  const asked = await s.run(["."], { terminal: true, input: "\n" });
  assert.equal(asked.code, 1);
  assert.ok(asked.out.startsWith(plain.out), "the full report comes first and is unchanged");
  assert.match(asked.out.slice(plain.out.length), /Optional: sign in[\s\S]*Sign in now\?/);
  for (const options of [{}, { terminal: true, env: { CI: "true" } }, { terminal: true, env: { GITHUB_ACTIONS: "true" } }]) assert.equal((await s.run(["."], options)).out, plain.out);
  const json = await s.run([".", "--json"], { terminal: true });
  assert.doesNotThrow(() => JSON.parse(json.out));
  const yes = await s.run(["."], { terminal: true, input: "y\n" });
  assert.equal(yes.code, 1, "signing in keeps the scan's exit code");
  assert.match(yes.out, /Signed in as alice/);
  s.routes.device = () => [503, { error: "unavailable", message: "Busy." }];
  fs.rmSync(s.sessionFile);
  assert.equal((await s.run(["."], { terminal: true, input: "y\n" })).code, 1, "a failed sign-in keeps it too");
  const never = await s.run(["."], { terminal: true, input: "never\n" });
  assert.match(never.out, /will not ask again/);
  const quiet = await s.run(["."], { terminal: true });
  assert.doesNotMatch(quiet.out, /sign in|irthlabs|US\$/i);
  assert.match((await s.run(["prompts", "on"])).out, /are on/);
  assert.match((await s.run(["."], { terminal: true, input: "\n" })).out, /Sign in now/);
  assert.doesNotMatch((await s.run(["."], { terminal: true, env: { CAELO_NO_PROMPTS: "1" } })).out, /Sign in now/);
});

test("at most one Caelo upgrade note per run, tied to the finding, and none without a reason", async (t) => {
  const s = await setup(t, { ".env": `STRIPE_SECRET_KEY=${SECRET}\n`, "src/pay.js": `const k = "${SECRET}";\n` });
  const offers = (text) => (text.match(/US\$249|\$39 Quick Fix/g) ?? []).length;
  s.seed({ offerGuard: true });
  const guard = await s.run(["."], { terminal: true });
  assert.equal(offers(guard.out), 1, guard.out);
  assert.match(guard.out, /Caelo Guard \(US\$249\/month\)[^\n]*\nHide notes like this: caelo prompts off/);
  execFileSync("git", ["init", "-q", s.project]);
  const both = await s.run(["."], { terminal: true });
  assert.match(both.out, /\$39 Quick Fix/);
  assert.equal(offers(both.out), 1, "the Quick Fix line replaces the Guard note");
  fs.rmSync(s.sessionFile);
  assert.equal(offers((await s.run(["."], { terminal: true, input: "y\n" })).out), 1, "signing in from a scan does not add a second one");
  s.seed({ offerGuard: false });
  fs.rmSync(path.join(s.project, ".env"));
  assert.equal(offers((await s.run(["."], { terminal: true })).out), 0, "subscribers, and everyone while Guard is not on sale, see none");
  const scan = (severity, ruleId) => ({ status: "completed", findings: [{ severity, ruleId }] });
  assert.match(guardNote(scan("high", "supabase.rls-not-enabled")), /checks SQL changes in one GitHub repository/);
  assert.match(guardNote(scan("high", "x.y")), /Each additional repository is US\$99\/month/);
  assert.equal(guardNote(scan("medium", "supabase.public-read-policy")), null);
  assert.equal(guardNote({ ...scan("high", "x.y"), status: "partial" }), null);
});

test("tampered local files unlock nothing", async (t) => {
  const s = await setup(t);
  s.seed({ tier: "guard", plan: "guard", guard: { state: "active", paidUntil: 9999999999 } });
  assert.match((await s.run(["account"])).out, /Plan: Free/);
  const guard = await s.run(["guard"]);
  assert.equal(guard.code, 2);
  assert.match(guard.out, /needs an active Caelo Guard subscription/);
  for (const answer of [{ ...FREE, tier: "guard" }, { tier: "guard" }, { ...GUARD, tier: "enterprise" }, {}]) {
    s.routes.account = () => [200, answer];
    const account = await s.run(["account"]);
    assert.equal(account.code, 2);
    assert.match(account.out, /Plan: could not be checked/, JSON.stringify(answer));
  }
  const before = s.requests.length;
  for (const bad of [{ token: "caelo_cli_short" }, { token: 5 }, { username: "a\u001b[2Jb" }, { expiresAt: 1 }, { expiresAt: "never" }]) {
    s.seed(bad);
    const state = await s.run(["account"]);
    assert.match(state.out, /Not signed in/);
    assert.doesNotMatch(state.out, /Plan: Free/);
  }
  fs.writeFileSync(s.sessionFile, "{broken");
  assert.match((await s.run(["account"])).out, /Not signed in/);
  assert.equal(s.requests.length, before);
});

test("server down, revoked token and odd answers do not imply a subscription downgrade", async (t) => {
  const s = await setup(t);
  s.seed();
  s.routes.account = () => [200, { ...FREE, guard: { state: "unconfirmed", available: true },
    quickFixes: { orders: [{ orderId: "order_example", createdAt: 1797500000, status: "paid" }] } }];
  const pending = await s.run(["account"]);
  assert.equal(pending.code, 2);
  assert.match(pending.out, /Plan: unconfirmed\nThe payment provider could not confirm/);
  assert.match(pending.out, /order_example  paid/);
  for (const state of ["unavailable", "unknown-value"]) {
    s.routes.account = () => [200, { ...FREE, guard: { state } }];
    const result = await s.run(["account"]);
    assert.equal(result.code, 2);
    assert.doesNotMatch(result.out, /Plan: Free/);
  }
  s.routes.account = () => [200, "<html>not json"];
  assert.match((await s.run(["account"])).out, /could not be checked, so paid services are off/);
  s.routes.account = () => [302, {}, { Location: "http://127.0.0.1:1/steal" }];
  assert.equal((await s.run(["account"])).code, 2, "redirects are not followed");
  s.routes.account = () => [200, { ...GUARD, guard: { ...GUARD.guard, paidUntil: 1 } }];
  assert.match((await s.run(["guard"])).out, /unexpected answer/);
  s.routes.account = () => [401, { error: "not_authenticated", message: "" }];
  assert.match((await s.run(["account"])).out, /sign-in has ended.*subscription has not changed/i);
  assert.ok(!fs.existsSync(s.sessionFile));
  s.seed();
  await new Promise((done) => { s.server.close(done); s.server.closeAllConnections?.(); });
  for (const command of ["account", "guard"]) {
    const down = await s.run([command]);
    assert.equal(down.code, 2);
    assert.match(down.out, /Could not reach caelo\.sh[\s\S]*Local scans keep working/);
  }
  assert.equal((await s.run(["."])).code, 1, "the scan does not care");
  assert.match((await s.run(["logout"])).out, /Signed out on this computer, but caelo\.sh did not confirm/);
  assert.ok(!fs.existsSync(s.sessionFile));
  fs.rmSync(s.store, { recursive: true });
  assert.match((await s.run(["login"])).err, /Could not start sign-in\. Could not reach caelo\.sh/);
});

test("a folder named like a command is still scanned by scripts", async (t) => {
  const s = await setup(t, { "account/a.js": `const k = "${SECRET}";\n` });
  assert.match((await s.run(["account"])).out, /Caelo roast/);
  assert.match((await s.run(["account"], { terminal: true })).out, /Not signed in/);
  assert.match((await s.run(["./account"], { terminal: true, input: "\n" })).out, /Caelo roast/);
  assert.equal((await s.run(["account", "login"])).code, 64);
});

test("a signed-in terminal fetches its Quick Fix, and a forged or misused grant is refused", async (t) => {
  const s = await setup(t, { ".env": `STRIPE_SECRET_KEY=${SECRET}\n` });
  execFileSync("git", ["init", "-q", s.project]);
  const real = generateKeyPairSync("ed25519"), other = generateKeyPairSync("ed25519");
  const spki = real.publicKey.export({ type: "spki", format: "der" }).toString("base64url");
  const config = { enabled: true, kid: "test-runtime", spki };
  fs.writeFileSync(path.join(s.app, "lib", "quick-fix-release.js"), "export const QUICK_FIX_RELEASE = " + JSON.stringify(config));
  const grant = (claimDigest, key = real.privateKey, extra = {}) => {
    const payload = Buffer.from(JSON.stringify({ v: 1, iss: "caelo.sh", aud: "caelo-quick-fix", kid: config.kid, claimDigest, orderId: "order_abc123", iat: 1795910400 > Date.now() / 1000 ? 1 : 1795910400, ...extra })).toString("base64url");
    return payload + "." + sign(null, Buffer.from(payload), key).toString("base64url");
  };
  s.seed();
  const apply = () => s.run(["--apply-fix", "."], { terminal: true });
  const before = s.requests.length;
  const unattended = await s.run(["--apply-fix", "."], { terminal: true, env: { CI: "1" } });
  assert.equal(unattended.code, 2);
  assert.match(unattended.err, /pipe a grant/i);
  assert.equal(s.requests.length, before);
  const ignore = path.join(s.project, ".gitignore");
  s.routes.grant = ({ claimDigest }) => [200, { grant: grant(claimDigest, other.privateKey) }];
  assert.equal((await apply()).code, 2, "a grant from another signer");
  s.routes.grant = ({ claimDigest }) => [200, { grant: grant(claimDigest, real.privateKey, { aud: "caelo-guard" }) }];
  assert.equal((await apply()).code, 2, "a Guard grant is not a Quick Fix grant");
  s.routes.grant = () => [200, { grant: grant("f".repeat(64)) }];
  assert.equal((await apply()).code, 2, "a grant for another purchase");
  assert.ok(!fs.existsSync(ignore));
  s.routes.grant = ({ claimDigest }) => [200, { grant: grant(claimDigest) }];
  const ok = await apply();
  assert.equal(ok.code, 0, ok.all);
  assert.match(ok.out, /verified the ignore rule for \.env/);
  assert.equal(fs.readFileSync(ignore, "utf8"), "/.env\n");
  assert.deepEqual(Object.keys(s.requests.at(-1).body), ["claimDigest"]);
  assert.throws(() => applyFix(s.project, "made.up", { config }), /Invalid Quick Fix grant/);
});

test("redirected login never issues codes; interactive approval explains the trust boundary", async t => {
  const s = await setup(t);
  const piped = await s.run(["login"], { terminal: false });
  assert.equal(piped.code, 2);
  assert.match(piped.err, /interactive terminal/);
  assert.equal(s.requests.length, 0);
  s.routes.account = () => [503, { error: "unavailable" }];
  const failed = await s.run(["login"]);
  assert.match(failed.out, /never share/i);
  assert.equal(failed.code, 2);
  assert.doesNotMatch(failed.all, /caelo_cli_/);
  assert.match(failed.out, /caelo account/);
});

test("an invalid token response preserves a working sign-in and never prints the response", async t => {
  const s = await setup(t);
  assert.equal((await s.run(["login"])).code, 0);
  s.requests.length = 0;
  const prior = fs.readFileSync(s.sessionFile, "utf8");
  s.routes.token = () => [200, { token: "invalid-token", username: "invalid-name", expiresAt: soon() }];
  const result = await s.run(["login"]);
  assert.equal(result.code, 2);
  assert.doesNotMatch(result.all, /invalid-token|invalid-name/);
  assert.equal(fs.readFileSync(s.sessionFile,"utf8"), prior);
  assert.deepEqual(s.requests.map(r=>r.route), ["device","token"]);
});

test("Guard hands off to the browser without minting a bearer link in a terminal or CI", async t => {
  const s = await setup(t);
  s.seed();
  s.routes.account = () => [200, GUARD];
  s.routes.guard = () => [200, { url:"https://caelo.sh/guard/setup#grant=private", paidUntil: soon() }];
  for (const mode of [{terminal:true},{env:{CI:"1"}},{}]) {
    const a = await s.run(["guard"], mode);
    assert.equal(a.code, 0, a.all);
    assert.match(a.out, /account.*Open Caelo Guard/);
    assert.doesNotMatch(a.all, /#grant=|caelo_cli_/);
  }
  assert.deepEqual(s.requests.map(r=>r.route), ["account","account","account"]);
});

test("a mismatched account cannot display another user's orders or Guard access", async t => {
  const s = await setup(t);
  s.seed();
  s.routes.account = () => [200, { ...GUARD, username: "other", quickFixes: { orders: [{ orderId: "order_other" }] } }];
  for (const command of ["account", "guard"]) {
    const state = await s.run([command]);
    assert.equal(state.code, 2);
    assert.doesNotMatch(state.all, /order_other|Plan: Caelo Guard|Open Caelo Guard/);
  }
});
