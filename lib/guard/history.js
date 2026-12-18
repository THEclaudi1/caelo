import fs from "node:fs";
import path from "node:path";
import {createHash,createPrivateKey,createPublicKey,generateKeyPairSync,sign,verify as verifySignature} from "node:crypto";
import {readOrdinary} from "../quick-fix.js";
export const digest = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const bytes = value => Buffer.from("caelo-guard-watch/v1\n"+JSON.stringify(value));
const pub = privateKey => createPublicKey(privateKey).export({format:"der",type:"spki"}).toString("base64");
export function seal(payload,privateKey) {
  const publicKey=pub(privateKey);
  return {payload,publicKey,fingerprint:digest(publicKey),signature:sign(null,bytes(payload),privateKey).toString("base64")};
}
export function verify(envelope,pin) {
  const {publicKey,payload,signature,fingerprint}=envelope;
  if(!pin || pin!==fingerprint || pin!==digest(publicKey) || payload.v!==1 || typeof signature!=="string" ||
     Buffer.from(signature,"base64").toString("base64")!==signature) throw new Error("Untrusted receipt");
  const key=createPublicKey({key:Buffer.from(publicKey,"base64"),format:"der",type:"spki"});
  if(key.asymmetricKeyType!=="ed25519" || !verifySignature(null,bytes(payload),key,Buffer.from(signature,"base64"))) throw new Error("Invalid receipt");
  return payload;
}

export function overview(rows,now,intervalHours) {
  const period=intervalHours*3600000, cutoff=now-7*86400000;
  const week=rows.filter(r=>r.at>=cutoff && r.at<=now), checks={};
  let gaps=0, last=null;
  for(const row of week) {
    if(last!==null) gaps+=Math.max(0,Math.floor((row.at-last)/period)-1);
    last=row.at;
    for(const [name,result] of Object.entries(row.checks)) {
      const bucket=checks[name]??={pass:0,review:0,incomplete:0};
      bucket[result.status]++;
      bucket.latest=result.status;
    }
  }
  const latest=rows.at(-1);
  for(const [name,bucket] of Object.entries(checks)) {
    if(!latest?.checks[name]) bucket.latest="incomplete";
  }
  const stale=!latest || now<latest.at || now-latest.at>period*1.5 ||
    !Object.keys(latest.checks).length || Object.values(latest.checks).some(r=>r.status==="incomplete");
  if(last!==null) gaps+=Math.max(0,Math.floor((now-last)/period)-1);
  return {runs:week.length,gaps,stale,checks};
}
export function weeklyText(week) {
  const lines=["Guard | Last 7 days",week.runs+" runs. "+week.gaps+" estimated missed intervals between observed runs and now.",
    week.stale?"Latest coverage is missing, incomplete or overdue. Check the runner.":"Latest scheduled coverage is current."];
  for(const [name,c] of Object.entries(week.checks)) lines.push(name+": "+c.latest+" now, "+c.review+" runs needing review, "+c.incomplete+" incomplete.");
  return lines.join("\n");
}
export const readJSON=file=>JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(readOrdinary(file,8*1024*1024).bytes));
export function writeNew(file,data) {
  const text=JSON.stringify(data);
  if(Buffer.byteLength(text)>8*1024*1024) throw new Error();
  fs.writeFileSync(file,text,{mode:0o600,flag:"wx"});
}
export function history(dir,repo,create=false) {
  const filename=path.join(dir,"signer.pem");
  const names=fs.readdirSync(dir).filter(f=>/^\d{9}\.json$/.test(f)).sort();
  if(!fs.existsSync(filename)&&create&&!names.length) {
    const key=generateKeyPairSync("ed25519").privateKey;
    fs.writeFileSync(filename,key.export({format:"pem",type:"pkcs8"}),{flag:"wx",mode:0o600});
  }
  const key=createPrivateKey(readOrdinary(filename,4096).bytes);
  const pin=digest(pub(key)), rows=[];
  let previous=null, latest=null;
  for(const [index,name] of names.entries()) {
    const {receipt,metrics}=readJSON(path.join(dir,name));
    const row=verify(receipt,pin);
    if(name!==String(index+1).padStart(9,"0")+".json" || row.repo!==repo || row.previous!==previous || row.sequence!==index+1 ||
      row.metricsDigest!==digest(metrics) || row.at<(rows.at(-1)?.at??0)) throw new Error("History does not match");
    rows.push({...row,metrics});
    previous=digest(receipt);
    latest=receipt;
  }
  return {key,pin,rows,latest,save(data,metrics){
    const sequence=names.length+1;
    if(data.at<(rows.at(-1)?.at??0)) throw new Error();
    const receipt=seal({...data,v:1,repo,sequence,previous,metricsDigest:digest(metrics)},key);
    writeNew(path.join(dir,String(sequence).padStart(9,"0")+".json"),{receipt,metrics});
    rows.push({...receipt.payload,metrics});
    return receipt;
  }};
}
