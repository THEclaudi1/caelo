import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { evidenceFile } from "../lib/fix/evidence.js";

function fixture(t) {
  const folder = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "caelo-evidence-")));
  const project = path.join(folder, "project");
  fs.mkdirSync(project);
  t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
  return { folder, project };
}

test("evidence output is new, exclusive and outside the project even through a directory alias", (t) => {
  const { folder, project } = fixture(t);
  const alias = path.join(folder, "alias");
  fs.symlinkSync(project, alias, process.platform === "win32" ? "junction" : "dir");
  const bad = path.join(alias, "evidence.json");
  assert.throws(() => evidenceFile(bad, project), /outside the project/);
  assert.equal(fs.existsSync(path.join(project, "evidence.json")), false);
  const existing = path.join(folder, "existing.json");
  fs.writeFileSync(existing, "keep");
  assert.throws(() => evidenceFile(existing, project), /must be new/);
  assert.equal(fs.readFileSync(existing, "utf8"), "keep");
  assert.throws(() => evidenceFile(path.join(folder, "missing", "report.json"), project), /existing writable folder/);
  assert.equal(fs.existsSync(path.join(folder, "missing")), false);
});

test("failed operations remove reserved output and completed output survives abort", (t) => {
  const { folder, project } = fixture(t);
  const file = path.join(folder, "receipt.json");
  const reserved = evidenceFile(file, project);
  assert.throws(() => evidenceFile(file, project), /must be new/);
  reserved.abort();
  assert.equal(fs.existsSync(file), false);
  const success = evidenceFile(file, project);
  success.write({ completed: true });
  success.abort();
  assert.deepEqual(JSON.parse(fs.readFileSync(file)), { completed: true });
  if (process.platform !== "win32") assert.equal(fs.statSync(file).mode & 0o777, 0o600);
});

test("a failed serialization leaves no truncated success record", (t) => {
  const { folder, project } = fixture(t);
  const file = path.join(folder, "receipt.json");
  const reserved = evidenceFile(file, project);
  const circular = {}; circular.loop = circular;
  assert.throws(() => reserved.write(circular), /evidence could not be saved/);
  reserved.abort();
  assert.equal(fs.existsSync(file), false);
});


test("all evidence files are protected before use without changing the parent permissions", t=>{
  const {folder,project}=fixture(t);
  const before=fs.statSync(folder).mode;
  const file=path.join(folder,"guard-or-repair.json");
  const reserved=evidenceFile(file,project);
  assert.equal(fs.readFileSync(file,"utf8"),"");
  if(process.platform==="win32"){
    const script='$acl=[System.IO.File]::GetAccessControl($env:CAELO_TEST_EXPORT); $me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; if(-not $acl.AreAccessRulesProtected){exit 1}; foreach($r in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($r.AccessControlType -eq "Allow" -and $r.IdentityReference.Value -ne $me){exit 2}}';
    const shell=path.join(process.env.SystemRoot,"System32","WindowsPowerShell","v1.0","powershell.exe");
    assert.equal(spawnSync(shell,["-NoProfile","-NonInteractive","-Command",script],{env:{...process.env,CAELO_TEST_EXPORT:file}}).status,0);
  }else assert.equal(fs.statSync(file).mode&0o777,0o600);
  reserved.write({guard:"aggregate evidence"});
  assert.equal(fs.statSync(folder).mode,before);
});
test("a link added before writing leaves no report in either file", t=>{
  const {folder,project}=fixture(t);
  const file=path.join(folder,"report.json"),alias=path.join(folder,"link.json");
  const reserved=evidenceFile(file,project);
  fs.linkSync(file,alias);
  assert.throws(()=>reserved.write({private:"must stay out"}),/evidence could not be saved/);
  assert.equal(fs.existsSync(file),false);
  assert.equal(fs.readFileSync(alias,"utf8"),"");
});
test("a replaced export is preserved and receives no report", t=>{
  const {folder,project}=fixture(t);
  const file=path.join(folder,"report.json"),original=path.join(folder,"original.json");
  const reserved=evidenceFile(file,project);
  fs.renameSync(file,original);
  fs.writeFileSync(file,"keep this replacement");
  assert.throws(()=>reserved.write({private:"must stay out"}),/evidence could not be saved/);
  assert.equal(fs.readFileSync(file,"utf8"),"keep this replacement");
  assert.equal(fs.readFileSync(original,"utf8"),"");
});
test("an unavailable Windows permission check removes the new empty file",{skip:process.platform!=="win32"},t=>{
  const {folder,project}=fixture(t);
  const file=path.join(folder,"unprotected.json");
  const script=`import childProcess from 'node:child_process';
    import {syncBuiltinESMExports} from 'node:module';
    import assert from 'node:assert/strict';
    childProcess.spawnSync=()=>({status:1}); syncBuiltinESMExports();
    const {evidenceFile}=await import('./lib/fix/evidence.js');
    assert.throws(()=>evidenceFile(process.env.CAELO_TEST_OUT,process.env.CAELO_TEST_ROOT),/Cannot create a private evidence export/);`;
  const run=spawnSync(process.execPath,["--input-type=module","-e",script],
    {encoding:"utf8",env:{...process.env,CAELO_TEST_ROOT:project,CAELO_TEST_OUT:file}});
  assert.equal(run.status,0,run.stderr);
  assert.equal(fs.existsSync(file),false);
});
