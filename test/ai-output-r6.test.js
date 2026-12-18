// Round 6: model output that reached HTML or a shell by a path the rules did not follow.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";

delete process.env.CAELO_CANDIDATE_RULES;
function hits(rule, files) {
  const dir = mkdtempSync(path.join(tmpdir(), "caelo-out6-"));
  try {
    for (const [rel, body] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), body);
    }
    return scanDir(dir, { candidates: [rule] }).findings.filter((f) => f.ruleId === rule).length;
  } finally { rmSync(dir, { recursive: true, force: true }); }
}
const HTML = "ai-output.html";
const SHELL = "ai-output.shell";

test("html: a page script shows the AI endpoint's reply as HTML", () => {
  const page = (url, line) => ({
    "public/index.html": '<div id="log"></div><script src="./widget.js"></script>\n',
    "public/widget.js": `const log = document.getElementById("log");\nasync function ask(q) {\n  const r = await fetch("${url}", { method: "POST", body: q });\n  const out = await r.json();\n  const row = document.createElement("p");\n  ${line}\n  log.append(row);\n}\n`,
  });
  assert.equal(hits(HTML, page("/api/ask", "row.innerHTML = out.answer;")), 1);
  assert.equal(hits(HTML, page("/api/ask", "row.innerHTML = `<b>Bot</b> ${out.answer}`;")), 1);
  assert.equal(hits(HTML, page("/api/ask", "row.textContent = out.answer;")), 0);
  assert.equal(hits(HTML, page("/api/ask", "row.innerHTML = DOMPurify.sanitize(out.answer);")), 0);
  assert.equal(hits(HTML, page("/api/ask", "row.innerHTML = `${out.answer.length} letters`;")), 0);
  assert.equal(hits(HTML, page("/api/weather", "row.innerHTML = out.answer;")), 0);
});

test("html: a markdown component renders an answer with raw HTML on", () => {
  const view = (plugins, child, name = "Reply") => ({
    "src/main.tsx": `import { ${name} } from "./${name}";\nimport { createRoot } from "react-dom/client";\ncreateRoot(document.body).render(<${name} />);\n`,
    [`src/${name}.tsx`]: `import ReactMarkdown from "react-markdown";\nimport rehypeRaw from "rehype-raw";\nexport function ${name}({ ${child} }: { ${child}: string }) {\n  return <ReactMarkdown${plugins}>{${child}}</ReactMarkdown>;\n}\n`,
  });
  assert.equal(hits(HTML, view(" rehypePlugins={[rehypeRaw]}", "answer")), 1);
  assert.equal(hits(HTML, view(" rehypePlugins={[rehypeRaw]}", "postBody")), 0);
  assert.equal(hits(HTML, view(" rehypePlugins={[rehypeRaw]}", "answer", "FaqItem")), 0);
});

test("html: a server puts the completion into the page it sends", () => {
  const server = (line) => ({
    "server.js": `import express from "express";\nimport OpenAI from "openai";\nimport { marked } from "marked";\nconst app = express();\nconst ai = new OpenAI();\napp.get("/brief", async (req, res) => {\n  const done = await ai.chat.completions.create({ model: "gpt-4o-mini", messages: [] });\n  const body = done.choices[0].message.content;\n  ${line}\n});\napp.listen(3000);\n`,
  });
  assert.equal(hits(HTML, server("res.send(`<main>${marked.parse(body)}</main>`);")), 1);
  assert.equal(hits(HTML, server("res.send(`<main>${escapeHtml(body)}</main>`);")), 0);
  assert.equal(hits(HTML, server("res.write(`data: ${body}\\n\\n`);")), 0);
});

test("shell: a promisified exec under another name", () => {
  const tool = (line) => ({
    "server.js": `import { exec, execFile } from "node:child_process";\nimport { promisify } from "node:util";\nimport OpenAI from "openai";\nconst sh = promisify(exec);\nconst file = promisify(execFile);\nconst ai = new OpenAI();\nexport async function main() {\n  const r = await ai.chat.completions.create({ model: "gpt-4o-mini", messages: [] });\n  const call = r.choices[0].message.tool_calls?.[0];\n  const { cmd } = JSON.parse(call.function.arguments);\n  ${line}\n}\nmain();\n`,
  });
  assert.equal(hits(SHELL, tool("await sh(cmd);")), 1);
  assert.equal(hits(SHELL, tool('await file("git", ["log", cmd]);')), 0);
  assert.equal(hits(SHELL, tool('await sh("git status");')), 0);
});

test("shell: a model value placed inside an f-string", () => {
  const py = (line) => ({
    "main.py": `import os, shlex\nfrom openai import OpenAI\nclient = OpenAI()\n\ndef main(src):\n    r = client.chat.completions.create(model="gpt-4o-mini", messages=[])\n    title = r.choices[0].message.content.strip()\n    ${line}\n\nif __name__ == "__main__":\n    main("a.wav")\n`,
  });
  assert.equal(hits(SHELL, py('os.system(f"sox {src} out/{title}.mp3")')), 1);
  assert.equal(hits(SHELL, py('os.system(f"sox {src} out/{shlex.quote(title)}.mp3")')), 0);
  assert.equal(hits(SHELL, py('os.system(f"sox {src} out/title.mp3")')), 0);
});

test("shell: a keyword-only marker in a tool's parameters does not stop the file being read", () => {
  const py = (line) => ({
    "main.py": `import subprocess\nfrom langchain.tools import tool\n\n@tool\ndef run_it(cwd: str, *, cmd: str) -> str:\n    """Run."""\n    ${line}\n\nif __name__ == "__main__":\n    print(run_it)\n`,
  });
  assert.equal(hits(SHELL, py("return subprocess.run(cmd, shell=True)")), 1);
  assert.equal(hits(SHELL, py('return subprocess.run(["ls", cmd])')), 0);
});
