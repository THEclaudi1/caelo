import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { generateKeyPairSync } from "node:crypto";
import { spawnSync } from "node:child_process";
import { signPassport, verifyPassport, benchmark, monthReport, snapshot, validateEvidence } from "../lib/passport.js";
import { record, recover, inspectMemory, decide } from "../lib/passport-store.js";

const at = "2026-12-12T00:00:00.000Z";
const scan = { examined: 6, skipped: 2, status: "completed", findings: [{severity:"high", file:"private.py", ruleId:"env.committed", value:"do-not-share"}] };
const entry = () => snapshot(scan, {at,release:"v1"});
const signed = (entries = [entry()]) => signPassport({project:"Shop",entries}, generateKeyPairSync("ed25519").privateKey);
function fixture(t) {
  const tmp = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "caelo-passport-")));
  t.after(() => fs.rmSync(tmp,{recursive:true,force:true}));
  const root = path.join(tmp,"project");
  fs.mkdirSync(root);
  fs.writeFileSync(path.join(root,"private.py"),"print(42)");
  return {tmp,root,dir:path.join(tmp,"state")};
}
test("Passport signs only redacted aggregates and supports independent fingerprint pinning", () => {
  const envelope = signed();
  const pin = verifyPassport(envelope);
  assert.match(pin,/^[a-f0-9]{64}$/);
  assert.equal(verifyPassport(JSON.parse(JSON.stringify(envelope)), pin),pin);
  assert.equal(envelope.payload.entries[0].score,88);
  assert.doesNotMatch(JSON.stringify(envelope),/private.py|do-not-share|env.committed/);
  assert.throws(()=>verifyPassport(signed(),pin));
  assert.throws(()=>verifyPassport({...envelope,extra:true}));
  envelope.payload.project="Edited";
  assert.throws(()=>verifyPassport(envelope));
});
test("empty and partial scans never get scores or contribute to benchmark", () => {
  const partial = snapshot({...scan, status:"partial"});
  const empty = snapshot({...scan,examined:0,findings:[]});
  assert.equal(partial.score,null);
  assert.equal(empty.status,"empty");
  assert.equal(empty.score,null);
  const five = Array.from({length:5},()=>signed());
  assert.throws(()=>benchmark([...five.slice(1),five[1],signed([partial]),signed([empty])]));
  const result = benchmark([...five,signed([partial]),signed([empty]),five[0]]);
  assert.equal(result.projects,5);
  assert.equal(result.medianScore,88);
  assert.doesNotMatch(JSON.stringify(result),/Shop|publicKey/);
});
test("evidence imports are bounded and use a strict summary allowlist", () => {
  const guard={at,comparison:"complete",introduced:2,critical:1,assigned:1};
  assert.deepEqual(validateEvidence("guard",{format:"caelo-guard/v1",summary:guard,private:"ignored"}),guard);
  for(const invalid of [{introduced:-1},{critical:3},{path:"private.py"},{at:"yesterday"},{assigned:1.4}])
    assert.throws(()=>validateEvidence("guard",{format:"caelo-guard/v1",summary:{...guard,...invalid}}));
  assert.throws(()=>validateEvidence("repair",{format:"caelo-guard/v1",summary:guard}));
  const w={from:"2026-12-01T00:00:00.000Z",to:at,billedUsd:10,gapUsd:-1,successfulTasks:10,qualityPct:80,retries:1,cacheHits:null};
  const econ=after=>validateEvidence("economics",{format:"caelo-economics/v1",summary:{at,currency:"USD",before:w,after}});
  assert.throws(()=>econ(w));
  assert.throws(()=>econ({...w,from:at,to:"2026-12-13T00:00:00.000Z",qualityPct:123}));
});
test("memory keeps its signing identity, records explicit decisions privately and never suppresses a finding", (t) => {
  const {dir,root,tmp}=fixture(t);
  const options={dir,project:"Red Kite",release:"First",fullHistory:true,scan:()=>scan};
  const a=record(root,options);
  const until=new Date(Date.now()+86400000).toISOString().slice(0,10);
  decide(root,{dir,rule:"env.committed",decision:"review",until});
  const b=record(root,{...options,release:"Second"});
  assert.equal(verifyPassport(b),verifyPassport(a));
  assert.equal(b.payload.entries.length,2);
  assert.equal(b.payload.entries[1].counts.high,1);
  assert.doesNotMatch(JSON.stringify(b),/env.committed|private.py|review|do-not-share/);
  assert.equal(inspectMemory(root,{dir}).decisions.length,1);
  assert.throws(()=>decide(root,{dir,rule:"made.up",decision:"accept",until}));
  assert.throws(()=>record(root,{...options,project:"Other"}));
  const c=record(root,{dir,latest:true,scan:()=>scan});
  assert.equal(c.payload.entries.length,1);
  assert.equal(inspectMemory(root,{dir}).entries.length,3);
  assert.deepEqual(fs.readdirSync(root),["private.py"]);
  const copy=path.join(tmp,"copy"); fs.mkdirSync(copy);
  assert.throws(()=>inspectMemory(copy,{dir}));
  assert.throws(()=>record(root,{...options,dir:path.join(root,"state")}));
});
test("CLI exports new files only and rejects altered imports without exposing their content", (t) => {
  const {tmp,root}=fixture(t);
  const run=(...args)=>spawnSync(process.execPath,["bin/caelo.js","passport",...args],{encoding:"utf8",env:{...process.env,LOCALAPPDATA:tmp,XDG_STATE_HOME:tmp}});
  const file=path.join(tmp,"release.json");
  const issue=()=>run(root,"--project","Kite","--out",file);
  const result=issue();
  assert.equal(result.status,0,result.stderr);
  assert.equal(run("verify",file).status,0);
  assert.notEqual(issue().status,0);
  const copy=path.join(tmp,"recovered.json");
  assert.equal(run("export",root,"--out",copy).status,0);
  assert.equal(fs.readFileSync(copy,"utf8"),fs.readFileSync(file,"utf8"));
  const month=JSON.parse(fs.readFileSync(file,"utf8")).payload.entries[0].at.slice(0,7);
  assert.equal(JSON.parse(run("month",file,"--month",month).stdout).observations,1);
  assert.equal(JSON.parse(run("history",root).stdout).entries.length,1);
  assert.notEqual(run(root,"--out",path.join(root,"passport.json")).status,0);
  fs.writeFileSync(file,"private contents");
  const failure=run("verify",file);
  assert.notEqual(failure.status,0);
  assert.doesNotMatch(failure.stderr,/private contents/);
});
import { passportSummary } from "../lib/mcp.js";
test("MCP summary cannot issue a signature, reveal paths or access stored history",t=>{
  const {root,tmp}=fixture(t);
  const reply=passportSummary(root);
  assert.equal(reply.isError,undefined);
  const result=JSON.parse(reply.content[1].text);
  assert.equal(result.signed,false);
  assert.equal(result.snapshot.examined,1);
  assert.doesNotMatch(JSON.stringify(result),/private.py|do-not-share|passport-|decisions|privateKey/);
  assert.deepEqual(fs.readdirSync(tmp),["project"]);
  assert.equal(passportSummary(os.homedir()).isError,true);
});
test("Connect prints a runnable local stdio command and never auto-installs",()=>{
  const run=client=>spawnSync(process.execPath,["bin/caelo.js","connect",client],{encoding:"utf8"});
  for(const name of ["claude","vscode","generic"]){
    const config=JSON.parse(run(name).stdout);
    const server=(config.mcpServers ?? config.servers).caelo;
    assert.equal(server.command,process.execPath);
    assert.equal(server.args[1],"--mcp");
    assert.equal(fs.realpathSync(server.args[0]),fs.realpathSync("bin/caelo.js"));
  }
  assert.match(run("codex").stdout,/^\[mcp_servers\.caelo\]/);
  for (const name of ["cursor","cline","continue","gemini","kiro","windsurf","devin","jetbrains","junie","amazon-q","zed","opencode","copilot"]) {
    const result=run(name);
    assert.equal(result.status,0,result.stderr);
    const settings=JSON.parse(result.stdout);
    const entry=(name==="zed" ? settings.context_servers : name==="opencode" ? settings.mcp.servers : settings.mcpServers).caelo;
    const argv=name==="opencode" ? entry.command : [entry.command,...entry.args];
    assert.deepEqual(argv,[process.execPath,fs.realpathSync("bin/caelo.js"),"--mcp"]);
    assert.doesNotMatch(result.stdout,/autoApprove|alwaysAllow|#grant|caelo_cli_/);
  }
  assert.match(run("--help").stdout,/cursor.*zed/s);
  assert.equal(run("unknown").status,64);
});
test("same rule appearing after a complete absence recurs, with no private notes in exports",t=>{
  const {root,dir}=fixture(t);
  const run = (status,findings) => record(root,{dir,project:"Shop",scan:()=>({...scan,status,findings})});
  run("completed",scan.findings);
  run("partial",[]);
  run("completed",scan.findings);
  assert.equal(inspectMemory(root,{dir}).rules[0].returns,0);
  run("completed",[]);
  const last=run("completed",scan.findings);
  assert.equal(inspectMemory(root,{dir}).rules[0].returns,1);
  assert.doesNotMatch(JSON.stringify(last),/env.committed|private.py/);
});

test("monthly change is withheld for partial, single or mixed-version observations",()=>{
  const a=entry(), b={...a,at:"2026-12-14T00:00:00.000Z",examined:9};
  const report=rows=>monthReport(signed(rows),"2026-12");
  assert.equal(report([a,b]).change.examined,3);
  assert.equal(report([a]).change,null);
  assert.equal(report([a,{...b,version:"9.8.7"}]).change,null);
  assert.equal(report([a,{...b,status:"partial",score:null}]).change,null);
  assert.throws(()=>monthReport(signed(),"2026-11"));
});
test("renaming on one disk keeps the same issuer and decisions, copying does not", t=>{
  const {tmp,root,dir}=fixture(t);
  const opts={dir,project:"Demo",scan:()=>scan};
  const pin=verifyPassport(record(root,opts));
  decide(root,{dir,rule:"env.committed",decision:"fix",until:"2099-01-01"});
  const renamed=path.join(tmp,"renamed");
  fs.renameSync(root,renamed);
  assert.equal(inspectMemory(renamed,{dir}).decisions.length,1);
  const result=record(renamed,{...opts,fullHistory:true});
  assert.equal(verifyPassport(result),pin);
  assert.equal(result.payload.entries.length,2);
  fs.cpSync(renamed,root,{recursive:true});
  assert.notEqual(verifyPassport(record(root,opts)),pin);
});
test("Passport refuses demo, unsupported, oversized or inconsistent economics evidence", t=>{
  const {tmp,root}=fixture(t);
  const window={from:"2026-12-01T00:00:00.000Z",to:at,billedUsd:10,gapUsd:-1,successfulTasks:10,qualityPct:80,retries:1,cacheHits:null};
  const summary={at,currency:"USD",before:window,after:{...window,from:at,to:"2026-12-13T00:00:00.000Z"}};
  const report={format:"caelo-economics/v1",summary,comparable:true,quality:"passed",before:{...window},after:{...summary.after}};
  assert.equal(validateEvidence("economics",report),summary);
  for(const change of [{demonstration:true},{comparable:false},{quality:"failed"},{before:{...window,billedUsd:1000}}])
    assert.throws(()=>validateEvidence("economics",{...report,...change}));
  for (const bad of [{gapUsd:-1e30},{billedUsd:1e30}])
    assert.throws(()=>signed([{...entry(),economics:{...summary,before:{...window,...bad}}}]));
  const input=path.join(tmp,"demo.json"), out=path.join(tmp,"out.json");
  fs.writeFileSync(input,JSON.stringify({...report,demonstration:true}));
  const run=spawnSync(process.execPath,["bin/caelo.js","passport",root,"--project","Kite","--economics",input,"--out",out],
    {encoding:"utf8",env:{...process.env,LOCALAPPDATA:tmp,XDG_STATE_HOME:tmp}});
  assert.equal(run.status,2);
  assert.equal(fs.existsSync(out),false);
});


test("exports require full-history consent and retain every local observation", t=>{
  const {root,dir}=fixture(t);
  const opts={dir,project:"Public demo",scan:()=>scan};
  record(root,{...opts,release:"private-internal-release"});
  const latest=record(root,{...opts,release:"public-release"});
  assert.deepEqual(latest.payload.entries.map(e=>e.release),["public-release"]);
  assert.equal(inspectMemory(root,{dir}).entries.length,2);
  assert.equal(recover(root,{dir}).payload.entries.length,1);
  assert.equal(recover(root,{dir,fullHistory:true}).payload.entries.length,2);
  assert.equal(record(root,{...opts,fullHistory:true}).payload.entries.length,3);
});
test("credential-like labels are refused before scanning or creating signing state", t=>{
  const {root,dir}=fixture(t);
  const labels=["ghp_"+"a".repeat(36),"github_pat_"+"a".repeat(30),"sk-"+"a".repeat(25),"AKIA"+"A".repeat(16)];
  let scanned=false;
  const attempt=()=>{scanned=true;return scan;};
  for(const project of labels){
    assert.throws(()=>record(root,{dir,project,scan:attempt}));
    assert.throws(()=>record(root,{dir,project:"Demo",release:project,scan:attempt}));
  }
  assert.equal(scanned,false);
  assert(!fs.existsSync(dir) || !fs.readdirSync(dir).some(n=>n.endsWith(".der")));
});
test("CLI keeps full history private unless explicitly requested and excludes state destinations", t=>{
  const {root,tmp}=fixture(t);
  const run=(...args)=>spawnSync(process.execPath,["bin/caelo.js","passport",...args],{encoding:"utf8",env:{...process.env,LOCALAPPDATA:tmp,XDG_STATE_HOME:tmp,XDG_CONFIG_HOME:tmp}});
  assert.equal(run(root,"--project","Demo","--release","internal").status,0);
  const latest=run(root,"--release","public");
  assert.equal(latest.status,0,latest.stderr);
  assert.equal(JSON.parse(latest.stdout).payload.entries.length,1);
  const all=run(root,"--full-history");
  assert.equal(all.status,0,all.stderr);
  assert.equal(JSON.parse(all.stdout).payload.entries.length,3);
  const mixed=run(root,"--latest","--full-history");
  assert.equal(mixed.status,64);
  assert.equal(run(root,"--full-history","--full-history").status,64);
  const output=path.join(tmp,"caelo","should-not-be-a-share.json");
  assert.equal(run(root,"--out",output).status,2);
  assert.equal(fs.existsSync(output),false);
  const file=path.join(tmp,"share.json");
  const ok=run("export",root,"--out",file);
  assert.equal(ok.status,0,ok.stderr);
  assert.equal(JSON.parse(fs.readFileSync(file,"utf8")).payload.entries.length,1);
  if(process.platform!=="win32")assert.equal(fs.statSync(file).mode&0o777,0o600);
  else {
    const script='$acl=[System.IO.File]::GetAccessControl($env:CAELO_TEST_EXPORT); $me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; if(-not $acl.AreAccessRulesProtected){exit 1}; foreach($r in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($r.AccessControlType -eq "Allow" -and $r.IdentityReference.Value -notin @($me,"S-1-5-18","S-1-5-32-544")){exit 2}}';
    const ps=path.join(process.env.SystemRoot,"System32","WindowsPowerShell","v1.0","powershell.exe");
    assert.equal(spawnSync(ps,["-NoProfile","-NonInteractive","-Command",script],{env:{...process.env,CAELO_TEST_EXPORT:file}}).status,0);
  }
});

test("Windows ACL failure removes the empty export before any history is created",{skip:process.platform!=="win32"},t=>{
  const {root,tmp}=fixture(t);
  const file=path.join(tmp,"unprotected.json");
  const script=`import childProcess from 'node:child_process';
    import {syncBuiltinESMExports} from 'node:module';
    childProcess.spawnSync=()=>({status:1}); syncBuiltinESMExports();
    const {runPassport}=await import('./lib/passport-cli.js');
    process.exitCode=runPassport([process.env.CAELO_TEST_ROOT,'--project','Demo','--out',process.env.CAELO_TEST_OUT]);`;
  const run=spawnSync(process.execPath,["--input-type=module","-e",script],
    {encoding:"utf8",env:{...process.env,LOCALAPPDATA:tmp,CAELO_TEST_ROOT:root,CAELO_TEST_OUT:file}});
  assert.equal(run.status,2);
  assert.match(run.stderr,/Cannot create a private evidence export/);
  assert.equal(fs.existsSync(file),false);
  assert.equal(fs.existsSync(path.join(tmp,"caelo","passports")),false);
});

test("each signed history has strictly increasing timestamps and same-instant records retain both observations", t=>{
  assert.throws(()=>signed([entry(),entry()]));
  const {root,dir}=fixture(t);
  const opts={dir,project:"Demo",scan:()=>scan,at};
  const first=record(root,{...opts,release:"first"});
  const last=record(root,{...opts,release:"second",fullHistory:true});
  assert.equal(first.payload.entries[0].at,at);
  assert.equal(last.payload.entries.length,2);
  assert.equal(Date.parse(last.payload.entries[1].at)-Date.parse(at),1);
  assert.equal(inspectMemory(root,{dir}).entries.length,2);
});
