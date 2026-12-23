import test from "node:test";
import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {fileURLToPath} from "node:url";
import {bundleTemplate, reviewBundle} from "../lib/pocket-review.js";

const sha = "a".repeat(40);
const now = Date.now();
const privateValue = "DO_NOT_ECHO_123";
const exe = fileURLToPath(new URL("../bin/caelo.js",import.meta.url));
function run(args,packet) {
  return spawnSync(process.execPath, [exe, "pocket", ...args], {
    encoding:"utf8", input:JSON.stringify(packet) || "", windowsHide:true, timeout:15000
  });
}
function good() {
  const b=bundleTemplate(sha);
  const e=b.evidence;
  e.recordedAt=new Date(now).toISOString();
  for (const group of [e.github,e.governance]) for(const key in group) group[key]="pass";
  for (const group of [e.application,e.agent]) for(const item of Object.values(group)) item.passed=1;
  for (const item of Object.values(b.controls.controls)) {
    Object.assign(item,{evidence:true,reviewed:true,outcome:"pass",date:e.recordedAt.slice(0,10)});
  }
  e.reports=["CodeQL","Gitleaks","Trivy"].map(name=>({version:"2.1.0",runs:[{
    tool:{driver:{name}}, invocations:[{executionSuccessful:true}], results:[],
    versionControlProvenance:[{revisionId:sha}]
  }]}));
  return b;
}
test("combined review requires every readiness control in addition to the base packet",()=>{
  const b=good();
  const result=reviewBundle(b,sha,now);
  assert.equal(result.status,"pass");
  assert.equal(result.checks.length,39);
  assert.equal(new Set(result.checks.map(c=>c.id)).size,39);
  const missing = {...b};
  delete missing.controls;
  assert.equal(reviewBundle(missing,sha,now).status,"partial");
  delete b.controls.controls.ai_approval;
  assert.equal(reviewBundle(b,sha,now).status,"partial");
  b.evidence.github.secretScanning="fail";
  assert.equal(reviewBundle(b,sha,now).status,"fail");
  b.evidence.recordedAt=null;
  assert.equal(reviewBundle(b,sha,now).checks.length,2);
});
test("raw GitHub exports supersede manually entered policy, mismatched commits cannot pass",()=>{
  const b=good();
  b.githubExports={branch:{commit:{sha},protected:false}};
  assert.equal(reviewBundle(b,sha,now).status,"fail");
  b.githubExports.branch.commit.sha="b".repeat(40);
  const result=reviewBundle(b,sha,now);
  assert.equal(result.status,"partial");
  assert.equal(result.checks.find(c=>c.id==="protectedBranch").status,"partial");
});
test("native evidence cannot turn an empty export or unrelated revision into a pass",()=>{
  const b=good();
  b.nativeReports=[{tool:"gitleaks",revision:sha,report:[]}];
  assert.equal(reviewBundle(b,sha,now).status,"partial");
  b.nativeReports[0].report.push({File:privateValue,RuleID:privateValue});
  const result=reviewBundle(b,sha,now);
  assert.equal(result.status,"fail");
  assert.equal(result.reports.at(-1).results,1);
  assert.ok(!JSON.stringify(result).includes(privateValue));
  b.nativeReports[0].revision="b".repeat(40);
  assert.equal(reviewBundle(b,sha,now).status,"partial");
  assert.equal(reviewBundle(b,sha,now).reports.at(-1).results,0);
  b.nativeReports=Array(17).fill({});
  assert.equal(reviewBundle(b,sha,now).status,"partial");
});
test("offline HTML is static, sanitized and flags errors",()=>{
  const b=good();
  b.nativeReports=[{tool:"semgrep",revision:sha,report:{results:[{check_id:privateValue,path:"<script>bad()</script>"}]}}];
  const args=["bundle","--revision",sha,"--html"];
  const html=run(args,b);
  assert.equal(html.status,1,html.stderr);
  assert.match(html.stdout,/Review required/);
  assert.match(html.stdout,/default-src 'none'/);
  assert.match(html.stdout,/semgrep/);
  assert.doesNotMatch(html.stdout,/<script|DO_NOT_ECHO|bad\(\)|https?:/i);
  const bad=run(args,{});
  assert.equal(bad.status,2);
  assert.match(bad.stdout,/invalid or oversized/);
});
test("all new CLI modes, status and bad usage",()=>{
  const b=good();
  const tmpl=run(["bundle-template","--revision",sha]);
  assert.deepEqual(JSON.parse(tmpl.stdout),bundleTemplate(sha));
  assert.equal(run(["bundle","--revision",sha,"--json"],b).status,0);
  assert.deepEqual(JSON.parse(run(["controls-template"]).stdout),bundleTemplate(sha).controls);
  assert.equal(run(["controls","--json"],b.controls).status,0);
  assert.equal(run(["import","trivy","--json"],{}).status,2);
  assert.equal(run(["import","gitleaks"],[{File:"file",RuleID:"id"}]).status,1);
  for(const args of [["__proto__"],["import",privateValue],["controls","--html"],["bundle","--revision","x"]]){
    const res=run(args,{});
    assert.equal(res.status,64);
    assert.ok(!(res.stdout+res.stderr).includes(privateValue));
  }
});
