// Per-folder signing identity and bounded history. No keys, private notes or paths in exports.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { generateKeyPairSync, createPrivateKey, randomUUID } from "node:crypto";
import { privateDir, isInside } from "./private-dir.js";
import { readOrdinary, stateDir, writePrivateOnce, identity } from "./quick-fix.js";
import { sha, withLock } from "./fix/state.js";
import { scanDir } from "./scan.js";
import { label, signPassport, snapshot, verifyPassport } from "./passport.js";

export const passportDir = () => path.join(stateDir(), "..", "passports");
function fail(message) { throw Object.assign(new Error(message), {passport:true}); }
function access(target, dir, run) {
  const root = fs.realpathSync.native(target);
  const info = fs.statSync(root,{bigint:true});
  const home = os.homedir();
  if (!info.isDirectory() || root === path.parse(root).root ||
      isInside(root, fs.existsSync(home) ? fs.realpathSync.native(home) : home) ||
      isInside(dir,root)) fail("Choose a project folder, outside private state.");
  privateDir(dir,root,"Passport state",fail);
  // Only reuse a key across renames when the filesystem supplies a stable directory ID.
  const id = sha([info.ino && info.birthtimeNs ? "" : root,identity(info),info.birthtimeNs].join("\0"));
  const file = path.join(dir,id+".json");
  const keyFile = path.join(dir,id+".der");
  return withLock(file+".lock",()=>{
    const read = readOrdinary(file,2_000_000,true);
    const state = read ? JSON.parse(read.bytes.toString("utf8")) : null;
    const stored = readOrdinary(keyFile,256,true);
    if (state) {
      if (!stored || state.id !== id || !Array.isArray(state.decisions) || !Array.isArray(state.rules))
        fail("The private Passport record is incomplete.");
      verifyPassport(state.envelope);
    }
    const save = next => {
      const draft = path.join(dir,randomUUID()+".tmp");
      const text = JSON.stringify(next);
      if (Buffer.byteLength(text)>2_000_000) fail("Private history limit exceeded.");
      writePrivateOnce(draft,text);
      try { fs.renameSync(draft,file); } finally { fs.rmSync(draft,{force:true}); }
    };
    const signingKey = () => {
      if (stored) return createPrivateKey({key:stored.bytes, type:"pkcs8",format:"der"});
      const key = generateKeyPairSync("ed25519").privateKey;
      writePrivateOnce(keyFile,key.export({type:"pkcs8",format:"der"}));
      return key;
    };
    return run({root,id,state,save,signingKey});
  });
}

// Keep a private per-rule timeline for recurrence. A partial run cannot clear a rule.
function track(previous, scan, entry) {
  const seen = new Set(scan.findings.map(f=>f.ruleId).filter(rule=>/^[a-z0-9.-]{1,90}$/.test(rule)));
  const rules = new Map(previous.map(item=>[item.rule,item]));
  for (const rule of seen) {
    const item = rules.get(rule) ?? {rule,first:entry.at,returns:0};
    if (item.present === false) item.returns++;
    rules.set(rule,{...item,last:entry.at,present:true});
  }
  if (entry.status === "completed") {
    for (const item of rules.values()) if (!seen.has(item.rule)) item.present = false;
  }
  return [...rules.values()];
}

// This rejects recognizable token syntax, not every possible secret or private name.
const shareLabel = value => label(value) && !/(?:^|[ .])(?:sk-(?:proj-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{16,})(?:$|[ .])/.test(value);

export function record(target,{dir=passportDir(),project,latest=false,fullHistory=false,scan=scanDir,...options}={}) {
  if (latest && fullHistory) fail("Choose --latest or --full-history.");
  if (project !== undefined && !shareLabel(project)) fail("Use a public project label without credentials.");
  if (options.release !== undefined && !shareLabel(options.release)) fail("Use a public release label without credentials.");
  return access(target,dir,({root,id,state,save,signingKey})=>{
    const old = state?.envelope.payload;
    if (old && project && project !== old.project) fail("This folder already has a different public project label.");
    const name = project ?? old?.project;
    if (!shareLabel(name)) fail("Supply a public --project label of 1 to 64 letters, numbers, spaces, dots, underscores or hyphens.");
    const result = scan(root,{candidates:false});
    const entry = snapshot(result,options);
    if (entry.at === old?.entries.at(-1).at)
      entry.at = new Date(Date.parse(entry.at) + 1).toISOString();
    const entries = [...(old?.entries ?? []).slice(-119),entry];
    if (fullHistory && entries.some(e=>e.release !== null && !shareLabel(e.release)))
      fail("An earlier release label may contain a credential. Export the latest observation instead.");
    const key = signingKey();
    const envelope = signPassport({project:name,entries},key);
    if (state && state.envelope.publicKey !== envelope.publicKey) fail("Private key and history do not match.");
    save({id,envelope,rules:track(state?.rules ?? [],result,entry),decisions:state?.decisions ?? []});
    return fullHistory ? envelope : signPassport({project:name,entries:[entry]},key);
  });
}

export function recover(target,{dir=passportDir(),latest=false,fullHistory=false}={}) {
  if (latest && fullHistory) fail("Choose --latest or --full-history.");
  return access(target,dir,({state,signingKey})=>{
    if (!state) fail("No Passport history for this project.");
    const {project,entries}=state.envelope.payload;
    const selected=fullHistory ? entries : entries.slice(-1);
    if (!shareLabel(project) || selected.some(e=>e.release !== null && !shareLabel(e.release)))
      fail("A saved public label may contain a credential. Choose a record with safe public labels.");
    if (fullHistory) return state.envelope;
    const result=signPassport({project,entries:entries.slice(-1)},signingKey());
    if (result.publicKey!==state.envelope.publicKey) fail("Private key and history do not match.");
    return result;
  });
}

export function inspectMemory(target,{dir=passportDir()}={}) {
  return access(target,dir,({state})=>{
    if (!state) fail("No Passport history for this project.");
    const {project,entries}=state.envelope.payload;
    const today=new Date().toISOString().slice(0,10);
    return {project, fingerprint:verifyPassport(state.envelope),entries,rules:state.rules,
      decisions:state.decisions.map(d=>({...d,expired:d.until<today}))};
  });
}
export function decide(target,{dir=passportDir(),rule,decision,until}) {
  if (!["review","accept","fix"].includes(decision)) fail("Choose review, accept or fix.");
  const at = new Date().toISOString();
  if (!/^\d{4}-\d\d-\d\d$/.test(until) || !Number.isFinite(Date.parse(until)) ||
      new Date(until).toISOString().slice(0,10)!==until || until<at.slice(0,10)) fail("Choose a valid review date in UTC.");
  return access(target,dir,({state,save})=>{
    if (!state?.rules.some(item=>item.rule===rule && item.present)) fail("Choose a current rule from local history.");
    const item={at,rule,decision,until};
    save({...state,decisions:[...state.decisions.slice(-199),item]});
    return item;
  });
}
