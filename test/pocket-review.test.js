import test from "node:test";
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {mkdtempSync, mkdirSync, writeFileSync, rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {evidenceTemplate,reviewEvidence} from "../lib/pocket-review.js";

const sha = "a".repeat(40);
const args = ["review","--revision",sha,"--json"];
const executable = fileURLToPath(new URL("../bin/caelo.js",import.meta.url));
const cli = (argv, input = "", cwd) => spawnSync(process.execPath,[executable,"pocket",...argv],{
  encoding:"utf8", input, timeout:15000, windowsHide:true, cwd
});
function packet() {
  const input = evidenceTemplate(sha);
  input.recordedAt = new Date().toISOString();
  for (const group of [input.github,input.governance]) for (const key in group) group[key]="pass";
  for (const group of [input.application,input.agent]) for (const row of Object.values(group)) row.passed=1;
  input.reports = ["Semgrep","Trivy","Gitleaks"].map(name => ({
    version:"2.1.0", runs:[{tool:{driver:{name}},versionControlProvenance:[{revisionId:sha}],invocations:[{executionSuccessful:true}],results:[]}]
  }));
  return input;
}
test("synthetic complete evidence, explicit failed and skipped tests",()=>{
  const input=packet();
  const result=reviewEvidence(input,sha);
  assert.equal(result.status,"pass");
  assert.equal(result.checks.length,26);
  input.agent.toolApproval.skipped=1;
  assert.equal(reviewEvidence(input,sha).status,"partial");
  input.application.tenantIsolation.failed=1;
  assert.equal(reviewEvidence(input,sha).status,"fail");
  input.application.tenantIsolation.failed=0;
  input.github.codeOwners="fail";
  assert.equal(reviewEvidence(input,sha).status,"fail");
});
test("every required control and report group independently prevents false pass",()=>{
  for (const group of ["github","governance","application","agent"]) {
    for (const key of Object.keys(packet()[group])) {
      const input=packet();
      delete input[group][key];
      assert.equal(reviewEvidence(input,sha).status,"partial",key);
    }
  }
  for(let i=0;i<3;i++){
    const input=packet();
    input.reports.splice(i,1);
    assert.equal(reviewEvidence(input,sha).status,"partial");
  }
  for (const counts of [{passed:0,failed:0,skipped:0},{passed:-1,failed:0,skipped:0},{passed:1},{passed:true,failed:0,skipped:0}]) {
    const input=packet();input.agent.secretRedaction=counts;
    assert.equal(reviewEvidence(input,sha).status,"partial");
  }
});
test("revision, age, timestamp and supplied report provenance protect comparisons",()=>{
  const now=Date.now();
  for (const time of [null,"",new Date(now+1).toISOString(),new Date(now-86400001).toISOString()]) {
    const input=packet();input.recordedAt=time;
    assert.equal(reviewEvidence(input,sha,now).status,"partial");
  }
  const input=packet();
  assert.equal(reviewEvidence(input,"b".repeat(40)).status,"partial");
  input.reports[0].runs[0].versionControlProvenance=[{revisionId:"b".repeat(40)}];
  assert.equal(reviewEvidence(input,sha).status,"partial");
  input.reports[0].runs[0].results=[{kind:"fail"}];
  const mismatch=reviewEvidence(input,sha);
  assert.equal(mismatch.status,"partial");
  assert.equal(mismatch.reports[0].results,0);
});
test("offline commands expose no report-controlled messages or arguments",()=>{
  const input=packet();
  const marker="PRIVATE_DEMO_VALUE";
  input.reports[0].runs[0].results=[{message:{text:marker}}];
  input.extra=marker;
  const failed=cli(args,JSON.stringify(input));
  assert.equal(failed.status,1,failed.stderr);
  assert.equal(JSON.parse(failed.stdout).status,"fail");
  assert.ok(!(failed.stdout+failed.stderr).includes(marker));
  const single=cli(["sarif","--json"],JSON.stringify(input.reports[0]));
  assert.equal(single.status,1);
  assert.equal(JSON.parse(single.stdout).scope,"single SARIF report");
  const malformed=cli(args,"{"+marker);
  assert.equal(malformed.status,2);
  assert.ok(!(malformed.stdout+malformed.stderr).includes(marker));
  const invalid=cli(["https://example.invalid/"+marker]);
  assert.equal(invalid.status,64);
  assert.ok(!(invalid.stdout+invalid.stderr).includes(marker));
});
test("template is intentionally incomplete, valid packet exits zero, input is bounded",()=>{
  const template=cli(["template","--revision",sha]);
  assert.deepEqual(JSON.parse(template.stdout),evidenceTemplate(sha));
  assert.equal(cli(args,template.stdout).status,2);
  assert.equal(cli(args,JSON.stringify(packet())).status,0);
  assert.equal(cli(args,Buffer.from([255,255])).status,2);
  assert.equal(cli(args," ".repeat(8*1024*1024+1)).status,2);
  assert.equal(cli(["review","--revision","bad"]).status,64);
  assert.equal(cli([...args,"--apply"]).status,64);
});
test("the existing pocket project directory form remains a normal scan",t=>{
  const cwd=mkdtempSync(join(tmpdir(),"caelo-review-"));
  t.after(()=>rmSync(cwd,{recursive:true,force:true}));
  mkdirSync(join(cwd,"pocket"));
  writeFileSync(join(cwd,"pocket","example.js"),"const value = 1;\n");
  const result=cli(["--json"],"",cwd);
  assert.equal(result.status,0,result.stderr);
  assert.equal(JSON.parse(result.stdout).examined,1);
});
