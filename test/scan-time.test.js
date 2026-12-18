// Scan time on hostile input. Found on corpus-fresh-3 (9 Dec 2026): a TSX file ending in a 174 KB
// inline source map comment hung the scanner. Comments are blanked to spaces before matching, so the
// comment became a long run of spaces, and the local import pattern backtracked over it (2,000
// spaces took 2 s, 8,000 took over 2 minutes). Every rule must finish quickly on long whitespace runs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";
import { candidateSelection } from "../lib/candidate-rules.js";

process.env.GIT_CEILING_DIRECTORIES = tmpdir();

test("a long blanked comment after a const line does not stall the scan", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "caelo-time-"));
  try {
    const map = "eyJ2ZXJzaW9uIjozLCJuYW1lcyI6WyJhdXRvQmluZCJd".repeat(400); // about 17,600 chars
    writeFileSync(path.join(dir, "ink.tsx"),
      "import { a } from './a'\n" +
      "const CONSOLE_STDERR_METHODS = ['warn', 'error', 'trace'] as const\n" +
      "//# sourceMappingURL=data:application/json;charset=utf-8;base64," + map + "\n");
    const started = Date.now();
    const r = scanDir(dir, { candidates: [...candidateSelection("all")] });
    const ms = Date.now() - started;
    assert.equal(r.status, "completed");
    assert.ok(ms < 5000, `scan took ${ms} ms`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
