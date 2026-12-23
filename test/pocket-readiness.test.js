import test from "node:test";
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {bundleTemplate,reviewBundle} from "../lib/pocket-review.js";
import {summarizeNative} from "../lib/pocket-import.js";

const revision = "b".repeat(40);
const fresh = () => {
  const b = bundleTemplate(revision);
  b.evidence.recordedAt = new Date().toISOString();
  return b;
};
const cli = text => spawnSync(process.execPath, [
  fileURLToPath(new URL("../bin/caelo.js",import.meta.url)),
  "pocket","bundle","--revision",revision,"--json"
], {encoding:"utf8",input:text,timeout:15000,windowsHide:true});

test("explicit failed tests take priority over missing companion counts",()=>{
  for (const row of [{failed:1,skipped:0},{failed:2,passed:"invalid",skipped:0}]) {
    const b = fresh();
    b.evidence.application.ownerRead = row;
    assert.equal(reviewBundle(b,revision).status,"fail");
  }
});
test("invalid collections cannot erase earlier failures",()=>{
  for (const malformed of [{},Array(17).fill(null)]) {
    const b=fresh();
    b.evidence.github.secretScanning="fail";
    b.nativeReports=malformed;
    b.evidence.reports=malformed;
    const result=cli(JSON.stringify(b));
    assert.equal(result.status,1,result.stderr);
    const output=JSON.parse(result.stdout);
    for (const id of ["reports","nativeReports"]) {
      assert.equal(output.checks.find(c=>c.id===id).status,"partial");
    }
    assert.equal(output.checks.find(c=>c.id==="secretScanning").status,"fail");
  }
});
test("decide each SARIF run independently and exclude missing revision evidence",()=>{
  const b=fresh();
  const base={tool:{driver:{name:"CodeQL"}},results:[{}],invocations:[{executionSuccessful:true}]};
  const report={version:"2.1.0",runs:[base]};
  b.evidence.reports=[report];
  assert.equal(reviewBundle(b,revision).reports[0].status,"partial");
  const matched={...base,versionControlProvenance:[{revisionId:revision}]};
  for (const unrelated of [[],null,[{revisionId:"a".repeat(40)}]]) {
    report.runs=[matched,{...base,versionControlProvenance:unrelated}];
    const result=reviewBundle(b,revision);
    assert.equal(result.status,"fail");
    assert.equal(result.reports[0].results,1);
    assert.equal(result.reports[0].excludedRuns,1);
    report.runs[0]={...matched,results:[]};
    assert.equal(reviewBundle(b,revision).reports[0].status,"partial");
  }
});
test("duplicate fields cannot silently replace an earlier failure",()=>{
  const text=JSON.stringify(fresh()).replace('"twoFactor":"unknown"','"twoFactor":"fail","two\\u0046actor":"pass"');
  const result=cli(text);
  assert.equal(result.status,2);
  assert.ok(JSON.parse(result.stdout).error);
});
test("Caelo archive import reports counts only and never promotes an old summary to pass",()=>{
  const record={repo:"DO_NOT_RETURN",examined:8,status:"partial",hits:[{anything:"PRIVATE"}],gaps:{},ms:123};
  const summary=summarizeNative("caelo",record);
  assert.deepEqual(summary,{status:"fail",tools:["caelo"],results:1,runs:1,coverage:"partial"});
  assert.equal(summarizeNative("caelo",{...record,hits:[],status:"completed"}).status,"partial");
  assert.equal(summarizeNative("caelo",{...record,hits:null}).runs,0);
});
