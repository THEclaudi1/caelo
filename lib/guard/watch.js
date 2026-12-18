import fs from "node:fs";
import path from "node:path";
import {randomUUID} from "node:crypto";
import {callGuardCi, sendAlert} from "../account-api.js";
import {privateDir,isInside} from "../private-dir.js";
import {fields,validate} from "./policy.js";
import {history,overview,readJSON,seal,verify,weeklyText,writeNew,digest} from "./history.js";
import {checkConfig,checkIncidents} from "./operations.js";
import {checkRevenue,checkSpend} from "./business.js";
import {checkJourneys,checkPerformance} from "./journeys.js";
import {checkBackups,checkDependencies,checkMigrations} from "./integrity.js";
import {checkReview} from "./review.js";

const HELP = [
  "Caelo Guard | use a trusted runner with GITHUB_REPOSITORY and CAELO_GUARD_TOKEN.",
  "Set CAELO_GUARD_HOME to a dedicated absolute folder outside the project.",
  "caelo guard init                 prepare a policy and input folder, without activating checks",
  "caelo guard watch [--base dir]   run the approved policy from this project root",
  "caelo guard baseline             explicitly approve the current configured settings",
  "caelo guard weekly [--html|--send] print a digest, render HTML or send a summary",
  "caelo guard verify FILE PIN      verify a signed receipt offline against its trusted fingerprint",
  "caelo guard heartbeat FILE PIN   independently check the latest receipt against the expected repo",
  "caelo guard draft --help         prepare an approved repair proposal",
  "See docs/guard-watch.md for required input exports and scheduling."
].join("\n");
const checks={revenue:checkRevenue,spend:checkSpend,journeys:checkJourneys,performance:checkPerformance,
  configuration:checkConfig,backups:checkBackups,dependencies:checkDependencies,migrations:checkMigrations,
  review:checkReview,incidents:checkIncidents};
const allowed={
  revenue:["maxAgeSeconds","graceSeconds"], spend:["maxAgeSeconds","trendPercent","budgetUSD"],
  backups:["maxAgeMs","artifactSha256"],dependencies:["maxAgeMs"],migrations:["maxAgeMs","paths"]
};
const fail=()=>{throw new Error();};
const validRepo=repo=>typeof repo==="string" && /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9_.-]{1,100}$/.test(repo) && !/\/\.{1,2}$/.test(repo);
const statuses=["pass","review","incomplete"];
const exitFor=results=>Math.max(...Object.values(results).map(r=>statuses.indexOf(r.status)));
const canonical=dir=>fs.realpathSync.native(path.resolve(dir));
const isolated=(a,b)=>!isInside(a,b)&&!isInside(b,a);
const checkDir=dir=>{
  if(!fs.lstatSync(dir).isDirectory() || path.relative(dir,canonical(dir))!=="") fail();
};
function replace(dir,file,value) {
  const tmp=path.join(dir,randomUUID()+".tmp");
  writeNew(tmp,value);
  fs.renameSync(tmp,path.join(dir,file));
}

async function access(env,repo) {
  if(!validRepo(repo)||!/^caelo_guard_[A-Za-z0-9_-]{43}$/.test(env.CAELO_GUARD_TOKEN)) fail();
  const r=await callGuardCi({repository:repo},env.CAELO_GUARD_TOKEN);
  if(r?.guard!==true || r.repository!==repo || !Number.isSafeInteger(r.paidUntil) || r.paidUntil<=Date.now()/1000) fail();
}
async function deliver(env,payload,text) {
  const sent=[];
  if(env.CAELO_SLACK_WEBHOOK) sent.push(await sendAlert(env.CAELO_SLACK_WEBHOOK,{text}));
  if(env.CAELO_ALERT_URL) sent.push(await sendAlert(env.CAELO_ALERT_URL,payload));
  if(sent.some(ok=>!ok)) {console.error("Alert delivery failed. Check notification settings.");return false;}
  if(sent.length) console.log("Guard notification accepted.");
  return true;
}
function notify(env,event,review,incomplete) {
  const text=event==="caelo.guard.recovered" ? "Caelo Guard | All checks in the same policy now pass." :
    "Caelo Guard | "+event+" | "+review+" need review, "+incomplete+" incomplete. Check the trusted runner.";
  return deliver(env,{event,review,incomplete},text);
}
async function notifyRun(env,state,log,receipt,code) {
  const previous=log.latest?.payload;
  const pending=path.join(state,"recovery.json");
  const current=receipt.payload;
  let retry=false;
  if(fs.existsSync(pending)) {
    const saved=verify(readJSON(pending),log.pin);
    if(saved.repo!==current.repo || saved.kind!=="recovery" || saved.sequence>=current.sequence) fail();
    retry=saved.policyDigest===current.policyDigest;
    if(code || !retry) fs.unlinkSync(pending);
  }
  if(code) {
    const count=status=>Object.values(current.checks).filter(s=>s.status===status).length;
    return notify(env,"caelo.guard.watch",count("review"),count("incomplete"));
  }
  if(!retry && (previous?.policyDigest!==current.policyDigest || exitFor(previous.checks)===0)) return true;
  if(!env.CAELO_SLACK_WEBHOOK && !env.CAELO_ALERT_URL) return !retry;
  if(!retry) writeNew(pending,seal({v:1,kind:"recovery",repo:current.repo,
    sequence:current.sequence,policyDigest:current.policyDigest},log.key));
  if(!await notify(env,"caelo.guard.recovered",0,0)) return false;
  fs.unlinkSync(pending);
  return true;
}
async function receiptCommand(command,args,env,repo) {
  const heartbeat=command==="heartbeat";
  try {
    const payload=verify(readJSON(args[0]),args[1]);
    if(!Number.isSafeInteger(payload.sequence)||payload.sequence<1||!validRepo(payload.repo)||!Number.isSafeInteger(payload.at)||
      !Object.entries(payload.checks).every(([k,r])=>Object.hasOwn(checks,k)&&statuses.includes(r.status)) ||
      !Object.keys(payload.checks).length || !Number.isInteger(payload.intervalHours) || payload.intervalHours<1 || payload.intervalHours>168) fail();
    if(heartbeat && (!validRepo(repo) || payload.repo!==repo || overview([payload],Date.now(),payload.intervalHours).stale)) fail();
    console.log("Verified signature for Guard run "+payload.sequence+" for "+payload.repo+" at "+new Date(payload.at).toISOString()+".");
    for(const [name,result] of Object.entries(payload.checks)) console.log(name+" | "+result.status);
    if(heartbeat && exitFor(payload.checks)===1) {console.log("Runner is current. Findings still need review.");return 1;}
    return 0;
  } catch {
    console.error(heartbeat?"Guard coverage is missing, stale, incomplete or untrusted.":"Receipt verification failed.");
    if(heartbeat) await notify(env,"caelo.guard.coverage_missing",0,1);
    return 2;
  }
}
export async function evaluate(context,policy,rows,baseline) {
  const results={};
  for(const [name,check] of Object.entries(checks)) {
    const config=policy.checks[name];
    if(!config) continue;
    try {
      if(allowed[name]) fields(config,allowed[name]);
      let previous=null;
      for(let i=rows.length-1;i>=0;i--) {
        if(rows[i].checks[name] && rows[i].checks[name].status!=="incomplete") {
          previous=rows[i].metrics[name];break;
        }
      }
      if(name==="configuration") previous=baseline;
      const base=name==="migrations"?context.env.CAELO_GUARD_BASE_SHA:context.base;
      const result=await check({...context,config,previous,results,base});
      if(!statuses.includes(result.status)||!Array.isArray(result.messages)||!result.metrics) fail();
      results[name]=result;
    } catch {
      results[name]={status:"incomplete",messages:["Check the approved configuration and fresh input for "+name+"."],metrics:{}};
    }
  }
  return results;
}

async function work(command,args,env,repo) {
  const root=canonical(".");
  const base=command==="watch" && args.length ? canonical(args[1]) : null;
  const home=env.CAELO_GUARD_HOME;
  if(!home||!path.isAbsolute(home)||!isolated(home,root)||base&&(!isolated(base,root)||!isolated(home,base))) fail();
  if(command==="init") {
    if(fs.existsSync(home)) fail();
    privateDir(home,root,"Guard",fail);
    fs.mkdirSync(path.join(home,"inputs"),{mode:0o700});
    fs.mkdirSync(path.join(home,"history"),{mode:0o700});
    writeNew(path.join(home,"policy.json"),{version:1,repository:repo,intervalHours:24,checks:{review:{}}});
    console.log("Starter created. Review policy.json before scheduling. Code review requires --base with an earlier checkout.");
    return 0;
  }
  checkDir(home);
  privateDir(home,root,"Guard",fail);
  const policy=validate(readJSON(path.join(home,"policy.json")),repo);
  const state=path.join(home,"history"), inputDir=path.join(home,"inputs");
  checkDir(state);
  const lock=path.join(state,"watch.lock");
  const fd=fs.openSync(lock,"wx",0o600);
  try {
    const log=history(state,repo,command!=="weekly");
    if(log.latest) {
      const checkpoint=readJSON(path.join(home,"latest.json"));
      if(digest(checkpoint)!==digest(log.latest)) fail();
    } else if(fs.existsSync(path.join(home,"latest.json"))) fail();
    const now=Date.now();
    if(command==="weekly") {
      const week=overview(log.rows,now,policy.intervalHours);
      if(log.latest?.payload.policyDigest!==digest(policy)) week.stale=true;
      for(const name of Object.keys(policy.checks))
        week.checks[name]??={pass:0,review:0,incomplete:0,latest:"incomplete"};
      if(args[0]==="--send") {
        if(!env.CAELO_SLACK_WEBHOOK && !env.CAELO_ALERT_URL) {
          console.error("Configure a Guard notification destination to send the digest.");
          return 2;
        }
        if(!await deliver(env,{event:"caelo.guard.weekly",...week},weeklyText(week))) return 2;
      } else if(args[0]==="--html") console.log((await import("./weekly.js")).weeklyHTML(week,log.rows,now));
      else console.log(weeklyText(week));
      return week.stale?2:0;
    }
    const key=log.key.export({type:"pkcs8",format:"der"});
    const baselineFile=path.join(state,"baseline.json");
    if(command==="baseline") {
      const config=policy.checks.configuration;
      const check=await checkConfig({config,env,key});
      if(check.metrics.missing) fail();
      replace(state,"baseline.json",seal({v:1,repo,kind:"configuration",metrics:check.metrics},log.key));
      console.log("Approved configuration fingerprints. Values stay private.");
      return 0;
    }
    checkDir(inputDir);
    const read=file=>{
      if(!/^[a-z-]+\.json$/.test(file)) fail();
      return readJSON(path.join(inputDir,file));
    };
    let baseline=null;
    if(policy.checks.configuration && fs.existsSync(baselineFile)) {
      const data=verify(readJSON(baselineFile),log.pin);
      if(data.kind!=="configuration"||data.repo!==repo) fail();
      baseline=data.metrics;
    }
    const commit=/^[a-f0-9]{40}$/.test(env.GITHUB_SHA)?env.GITHUB_SHA:null;
    const results=await evaluate({env,key,now,root,base,read,commit,inputDir},policy,log.rows,baseline);
    const summary={},metrics={};
    for(const [name,r] of Object.entries(results)) {
      console.log(name+" | "+r.status);
      for(const line of r.messages) console.log("  "+line);
      summary[name]={status:r.status};
      metrics[name]=r.metrics;
    }
    const receipt=log.save({at:Date.now(),commit,checks:summary,intervalHours:policy.intervalHours,policyDigest:digest(policy)},metrics);
    replace(home,"latest.json",receipt);
    console.log("Signed Guard run "+receipt.payload.sequence+". Trusted signer fingerprint: "+log.pin);
    const code=exitFor(results);
    if(!await notifyRun(env,state,log,receipt,code)) return 2;
    return code;
  } finally {fs.closeSync(fd);fs.unlinkSync(lock);}
}

export async function runWatch([command,...args],env=process.env) {
  const repo=env.GITHUB_REPOSITORY?.toLowerCase();
  if(args.length===1&&args[0]==="--help"&&command!=="draft"){console.log(HELP);return 0;}
  if(["verify","heartbeat"].includes(command)) return args.length===2 ? receiptCommand(command,args,env,repo) : 64;
  if(!["watch","weekly","baseline","init","draft"].includes(command) ||
    (args.length && command!=="draft" && !(command==="weekly"&&args.length===1&&["--html","--send"].includes(args[0])) &&
     !(command==="watch"&&args.length===2&&args[0]==="--base"&&args[1]))) {console.error(HELP);return 64;}
  try {
    if(command==="draft"&&args[0]==="--help") return await (await import("./draft.js")).runDraft(args,env);
    await access(env,repo);
  } catch {
    console.error("Guard access could not be confirmed. Check the token, registered repository and subscription.");
    if(command==="watch") await notify(env,"caelo.guard.coverage_missing",0,1);
    return 2;
  }
  try {
    if(command==="draft") return await (await import("./draft.js")).runDraft(args,env);
    return await work(command,args,env,repo);
  } catch {
    console.error("Guard could not complete. Check the private home, policy, inputs, signed history and whether a run is already active.");
    if(command==="watch") await notify(env,"caelo.guard.coverage_missing",0,1);
    return 2;
  }
}
