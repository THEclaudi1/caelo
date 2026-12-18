import test from "node:test";
import assert from "node:assert/strict";
import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { syncBuiltinESMExports } from "node:module";
import { privateDir } from "../lib/private-dir.js";

test("Windows ACL verification fails closed on timeout, launch failure and permission refusal", { skip: process.platform !== "win32" }, (t) => {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "caelo-private-")));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  let result;
  const mocked = t.mock.method(childProcess, "spawnSync", (_shell, _args, options) => {
    assert.equal(options.timeout, 10_000, "the verifier timeout stays bounded");
    return result;
  });
  syncBuiltinESMExports();
  t.after(() => { mocked.mock.restore(); syncBuiltinESMExports(); });
  const check = () => privateDir(dir, null, "Test state", (message) => { throw new Error(message); });
  result = { status: null, signal: "SIGTERM", error: { code: "ETIMEDOUT" } };
  assert.throws(check, /Windows permissions could not be verified within 10 seconds/);
  result = { status: null, error: { code: "ENOENT" } };
  assert.throws(check, /Windows permissions could not be verified/);
  result = { status: 1 };
  assert.throws(check, /must be private to your Windows user/);
  result = { status: 0 };
  assert.doesNotThrow(check);
});
