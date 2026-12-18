// Round 6: a time limit passed by position counts, and a setting that limits nothing does not.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";

const RULE = "ai-reliability.no-timeout";
function hits(t, name, text) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "caelo-timeout-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
  fs.writeFileSync(path.join(dir, name), text);
  return scanDir(dir, { candidates: [RULE] }).findings.filter((f) => f.ruleId === RULE);
}
const py = (...calls) => `from fastapi import FastAPI
import urllib.request
app = FastAPI()
U = "https://api.openai.com/v1/chat/completions"
@app.post("/chat")
def chat(body: dict):
${calls.map((c) => `    r = ${c}`).join("\n")}
    return r
`;
const sdk = (options) => `import OpenAI from "openai";
const client = new OpenAI({ ${options} });
export async function POST(req) {
  const { prompt } = await req.json();
  const r = await client.chat.completions.create({ model: "gpt-5", messages: [{ role: "user", content: prompt }] });
  return Response.json(r);
}
`;

test("Python: the third argument of urlopen is its time limit", (t) => {
  assert.equal(hits(t, "main.py", py("urllib.request.urlopen(U, body, 30)")).length, 0);
  assert.equal(hits(t, "main.py", py("urllib.request.urlopen(U, body)")).length, 1);
  assert.equal(hits(t, "main.py", py("urllib.request.urlopen(U, body, None)")).length, 1);
});

test("a limited call does not hide another call without a limit", (t) => {
  const found = hits(t, "main.py", py("urllib.request.urlopen(U, body, 30)", "urllib.request.urlopen(U, body)"));
  assert.deepEqual(found.map((f) => f.line), [8]);
});

test("a timeout that is off, or as long as the SDK default, is not protection", (t) => {
  for (const o of ["timeout: 600000", "timeout: 10 * 60 * 1000", "timeout: 900_000", "timeout: Infinity"]) {
    assert.equal(hits(t, "app/api/chat/route.js", sdk(o)).length, 1, o);
  }
  assert.equal(hits(t, "main.py", py("urllib.request.urlopen(U, body, timeout=None)")).length, 1);
  assert.equal(hits(t, "main.py", py("urllib.request.urlopen(U, body, timeout=600)")).length, 1);
});

test("a real limit, or one the scanner cannot read, stays quiet", (t) => {
  for (const o of ["timeout: 30000", "timeout: 120_000", "timeout: LIMIT", "timeout: 60 * 1000", "timeout: 600000 / 20"]) {
    assert.equal(hits(t, "app/api/chat/route.js", sdk(o)).length, 0, o);
  }
  assert.equal(hits(t, "main.py", py("urllib.request.urlopen(U, body, timeout=30)")).length, 0);
  const passed = py("send(body)") + "\ndef send(body, timeout=None):\n    return urllib.request.urlopen(U, body, timeout=timeout)\n";
  assert.equal(hits(t, "main.py", passed).length, 0);
});
