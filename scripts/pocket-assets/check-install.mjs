// Standalone package smoke test. Only synthetic inputs are used.
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import assert from "node:assert/strict";

const root = dirname(fileURLToPath(import.meta.url));
function inventory(folder, prefix = "") {
  const files = [];
  for (const item of readdirSync(folder, {withFileTypes:true})) {
    if (item.isDirectory()) {
      files.push(...inventory(join(folder,item.name), prefix + item.name + "/"));
    } else {
      assert.ok(item.isFile());
      files.push(prefix + item.name);
    }
  }
  return files;
}
function run(args, input, expected) {
  const proc = spawnSync(process.execPath, [join(root,"bin/caelo.js"),"pocket",...args], {
    input, encoding:"utf8", windowsHide:true, timeout:15000
  });
  assert.equal(proc.status,expected);
  return JSON.parse(proc.stdout);
}
try {
  const manifest = join(root,"SHA256SUMS");
  assert.ok(lstatSync(manifest).isFile());
  const sums = readFileSync(manifest,"utf8").trimEnd().split(/\r?\n/);
  const files = inventory(root).filter(name=>name!=="SHA256SUMS").sort();
  assert.ok(files.includes("bin/caelo.js") && files.includes("lib/pocket-review.js"));
  assert.equal(sums.length,files.length);
  for (const [i,file] of files.entries()) {
    const hash=createHash("sha256").update(readFileSync(join(root,file))).digest("hex");
    assert.equal(sums[i],hash+"  "+file);
  }
  const rev="a".repeat(40);
  const args=["bundle","--revision",rev,"--json"];
  const sample=run(["bundle-template","--revision",rev],"",0);
  sample.evidence.recordedAt=new Date().toISOString();
  const first=run(args,JSON.stringify(sample),2);
  assert.equal(first.status,"partial");
  assert.equal(first.checks.length,39);
  sample.evidence.github.protectedBranch="fail";
  const second=run(args,JSON.stringify(sample),1);
  assert.equal(second.status,"fail");
  assert.ok(second.checks.some(c=>c.id==="protectedBranch" && c.status==="fail"));
  console.log("Installation verified. File checksums and two synthetic decisions matched. No project was tested.");
} catch {
  console.error("Verification failed. Use a fresh, unchanged extraction and Node.js 18 or newer.");
  process.exitCode=1;
}
