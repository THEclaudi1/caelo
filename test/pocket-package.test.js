import test from "node:test";
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {createHash} from "node:crypto";
import {mkdtempSync, readdirSync, readFileSync, mkdirSync, writeFileSync, rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const builder = join(root, "scripts/build-pocket-preview.mjs");
function run(args, cwd = root) {
  return spawnSync(process.execPath, args, {cwd, encoding:"utf8", input:"", timeout:15000, windowsHide:true});
}
function walk(directory, prefix = "") {
  return readdirSync(directory, {withFileTypes:true}).flatMap(entry => {
    const path = prefix + entry.name;
    return entry.isDirectory() ? walk(join(directory, entry.name), path + "/") : [path];
  }).sort();
}

test("standalone Pocket folder has only allowed files and reproducible verified checksums", t => {
  const temp = mkdtempSync(join(tmpdir(), "caelo-pocket-package-"));
  t.after(() => rmSync(temp, {recursive:true, force:true}));
  const first = join(temp, "first");
  const second = join(temp, "second");
  for (const output of [first, second]) {
    const built = run([builder, output], temp);
    assert.equal(built.status, 0, built.stderr);
  }
  const expected = ["LICENSE", "README.md", "SHA256SUMS", "check-install.mjs", "package.json", "bin/caelo.js",
    "docs/pocket-github.mjs", "plugins/caelo/skills/pocket/SKILL.md",
    ".claude-plugin/marketplace.json", "plugins/caelo/.claude-plugin/plugin.json",
    "plugins/caelo/README.md", "plugins/caelo/LICENSE", "plugins/caelo/.claude-plugin/icon.png"];
  const entry=JSON.parse(readFileSync(join(first,".claude-plugin/marketplace.json"))).plugins[0];
  assert.equal(entry.category,"security");
  const plugin=JSON.parse(readFileSync(join(first,entry.source,".claude-plugin/plugin.json")));
  assert.equal(plugin.displayName,"Caelo");
  assert.equal(entry.version,plugin.version);
  assert.equal(plugin.name,entry.name);
  assert.match(readFileSync(join(first,entry.source,"skills/pocket/SKILL.md"),"utf8"),/^name: pocket\r?\n[\s\S]*disable-model-invocation: true/m);
  for (const [directory, pattern] of [["lib", /^pocket-.*\.js$/], ["docs", /^pocket-.*\.md$/]]) {
    for (const entry of readdirSync(join(root, directory), {withFileTypes:true})) {
      if (entry.isFile() && pattern.test(entry.name)) expected.push(`${directory}/${entry.name}`);
    }
  }
  assert.deepEqual(walk(first), expected.sort());
  assert.deepEqual(walk(second), expected);
  for (const path of expected) assert.deepEqual(readFileSync(join(first, path)), readFileSync(join(second, path)), path);
  const manifest = readFileSync(join(first, "SHA256SUMS"), "utf8");
  assert.equal(manifest, expected.filter(path => path !== "SHA256SUMS").map(path =>
    `${createHash("sha256").update(readFileSync(join(first, path))).digest("hex")}  ${path}\n`).join(""));
  const verify = run([join(first,"check-install.mjs")],temp);
  assert.equal(verify.status,0,verify.stderr);
  assert.match(verify.stdout,/Installation verified/);
  writeFileSync(join(first,"docs/pocket-review.md"),"changed");
  assert.equal(run([join(first,"check-install.mjs")],temp).status,1);
  const pkg = JSON.parse(readFileSync(join(first, "package.json"), "utf8"));
  assert.equal(pkg.private, true);
  assert.equal(pkg.engines.node, ">=18");
  for (const key of ["dependencies", "devDependencies", "optionalDependencies", "scripts"]) assert.equal(pkg[key], undefined);
  const help = run([join(first, "bin/caelo.js"), "pocket", "--help"], temp);
  assert.equal(help.status, 0, help.stderr);
  assert.match(help.stdout, /offline evidence review/);
  assert.match(help.stdout, /bundle/);
  const template = run([join(first, "bin/caelo.js"), "pocket", "template", "--revision", "a".repeat(40)], temp);
  assert.equal(template.status, 0, template.stderr);
  assert.doesNotThrow(() => JSON.parse(template.stdout));
  const rejected = run([join(first, "bin/caelo.js"), "scan"], temp);
  assert.equal(rejected.status, 64);
});

test("builder refuses existing folders and files and requires one output path", t => {
  const temp = mkdtempSync(join(tmpdir(), "caelo-pocket-package-"));
  t.after(() => rmSync(temp, {recursive:true, force:true}));
  const folder = join(temp, "existing");
  mkdirSync(folder);
  const file = join(temp, "existing.txt");
  writeFileSync(file, "preserve");
  for (const path of [folder, file]) {
    const result = run([builder, path]);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /EEXIST/);
  }
  assert.deepEqual(readdirSync(folder), []);
  assert.equal(readFileSync(file, "utf8"), "preserve");
  for (const args of [[], ["--help"], [join(temp, "new"), "extra"]]) {
    assert.equal(run([builder, ...args]).status, 64);
  }
});
