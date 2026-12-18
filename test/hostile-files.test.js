// One odd or hostile file must not crash a scan or hold it up. Each text is a long run that once did.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";

const SIZE = 160_000;
const run = (s) => s.repeat(Math.ceil(SIZE / s.length));
const JS = `import Anthropic from "@anthropic-ai/sdk";
import express from "express";
const c = new Anthropic();
const app = express();
app.post("/chat", async (req, res) => { res.json(await c.messages.create({ model: "m", max_tokens: 10, messages: req.body.messages })); });
`;
const PY = `from fastapi import FastAPI
import anthropic
app = FastAPI()
c = anthropic.Anthropic()
@app.post("/chat")
def chat(body: dict):
    return c.messages.create(model="m", max_tokens=10, messages=body["m"])
`;

function scan(t, name, text) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "caelo-hostile-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
  fs.writeFileSync(path.join(dir, name), text);
  const start = performance.now();
  const { findings } = scanDir(dir, { candidates: true });
  return { findings, ms: performance.now() - start };
}

test("templates nested thousands deep do not exhaust the stack", (t) => {
  scan(t, "server/a.js", "`${".repeat(15_000));
  // Findings before the nested part are still reported. (One very long line would mark the file as generated.)
  const { findings } = scan(t, "server/a.js", JS + "`${\n".repeat(15_000));
  assert.ok(findings.some((f) => f.ruleId === "ai-reliability.no-timeout"));
});

// Quadratic patterns took 25 seconds or more on these. The limit leaves room for a slow, busy machine.
for (const [label, text] of Object.entries({ "blank lines": "\n", "spaced blank lines": " \n", "Windows blank lines": "\r\n", "carriage returns": "\r", "Unicode line separators": "\u2028", "one long word": "a", "a repeated word": "auth", "unclosed imports": "import{", "unclosed functions": "def a(\n" })) {
  test(`long runs stay fast: ${label}`, (t) => {
    for (const [name, head] of [["server/a.ts", JS], ["a.py", PY], ["a.html", "<script>\n" + JS]]) {
      const { ms } = scan(t, name, head + run(text));
      assert.ok(ms < 5_000, `${name} took ${Math.round(ms)} ms`);
    }
  });
}

test("long runs stay fast in docs and env files", (t) => {
  for (const unit of ["\r", " ", "\t", "\u2028", " #", "\"", "\" "]) for (const [name, head] of [["README.md", "# A\n"], [".env", "A=1"]]) {
    const { ms } = scan(t, name, head + run(unit) + "x\n");
    assert.ok(ms < 5_000, `${name} ${JSON.stringify(unit)} took ${Math.round(ms)} ms`);
  }
});

test("odd line breaks do not move the line a finding is reported on", (t) => {
  // Only \n ends a line in a report, as it did before odd breaks were made plain.
  const key = ["sk", "-proj-", "Qz7Lm2Vx9Rk4Tb6Wn8Yc3Hd5Jf1Gs0PaUeIoKvMrXtBw", "Zq"].join("");
  const text = `// one two three\n// four\rfive\nconst k = "${key}";\n`;
  const { findings } = scan(t, "server/a.js", text);
  const hit = findings.find((f) => f.file === "server/a.js" && f.line && /secret|key/i.test(f.ruleId));
  assert.ok(hit, JSON.stringify(findings.map((f) => f.ruleId)));
  assert.equal(hit.line, 3);
});
