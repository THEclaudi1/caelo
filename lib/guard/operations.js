import {createHmac} from "node:crypto";
import {fields} from "./policy.js";

export async function checkConfig({config,env,key,previous}) {
  fields(config,["keys"]);
  if (!key || !Array.isArray(config.keys) || !config.keys.length || config.keys.length>200 ||
      !config.keys.every(k=>typeof k==="string" && /^[A-Z][A-Z0-9_]{0,99}$/.test(k) && !/^(?:CAELO_|GITHUB_|RUNNER_)/.test(k)) ||
      new Set(config.keys).size!==config.keys.length) throw new Error();
  const hash = s=>createHmac("sha256",key).update(s).digest("hex");
  const values={}, missing=[], changed=[];
  config.keys.forEach((name,i)=>{
    const id=hash("name:"+name);
    if (!Object.hasOwn(env,name)||!env[name]) {missing.push(i+1);return;}
    values[id]=hash(JSON.stringify([name,env[name]]));
    if (previous && values[id]!==previous.values[id]) changed.push(i+1);
  });
  const removed=previous ? Object.keys(previous.values).filter(id=>!Object.hasOwn(values,id)).length : 0;
  const messages=[];
  if (missing.length) messages.push("Missing settings at policy positions "+missing.join(", ")+".");
  if (changed.length) messages.push("Changed settings at policy positions "+changed.join(", ")+".");
  if (removed && !missing.length) messages.push("The approved list has lost settings.");
  if (!previous) messages.push("Review the settings and run caelo guard baseline to approve this configuration.");
  const status=missing.length||changed.length||removed?"review":!previous?"incomplete":"pass";
  return {status,messages:messages.length?messages:["Settings match the approved baseline."],metrics:{values,missing:missing.length,changed:changed.length}};
}

export async function checkIncidents({config,read,now,results={}}) {
  fields(config,["windowMinutes","maxAgeHours"]);
  const {windowMinutes=60,maxAgeHours=24}=config;
  if(!Number.isInteger(windowMinutes)||windowMinutes<1||windowMinutes>1440||!Number.isInteger(maxAgeHours)||maxAgeHours<1||maxAgeHours>168) throw new Error();
  const x=read("incidents.json");
  fields(x,["complete","generatedAt","deployments","errors"]);
  const time=v=>{
    if(typeof v!=="string" || !/^\d{4}-\d\d-\d\dT.*Z$/.test(v) || !Number.isFinite(Date.parse(v)) || Date.parse(v)>now) throw new Error();
    return Date.parse(v);
  };
  const asOf=time(x.generatedAt);
  if(x.complete!==true || now-asOf>maxAgeHours*3600000 || !Array.isArray(x.deployments)||!Array.isArray(x.errors)||
    x.deployments.length>500 || x.errors.length>5000) throw new Error();
  const releases=x.deployments.map(d=>{
    fields(d,["at","commit"]);
    if(typeof d.commit!=="string" || !/^[a-f0-9]{40}$/.test(d.commit) || time(d.at)>asOf) throw new Error();
    return {at:time(d.at),sha:d.commit.slice(0,8)};
  }).sort((a,b)=>b.at-a.at);
  const groups=new Map();
  let total=0,nearDeploy=0;
  for(const event of x.errors) {
    fields(event,["at","category","count"]);
    const at=time(event.at);
    if(at>asOf||!["checkout","auth","access","database","api","jobs","timeout","other"].includes(event.category)||
       !Number.isSafeInteger(event.count)||event.count<1||event.count>1000000) throw new Error();
    const recent=releases.find(r=>r.at<=at && at-r.at<=windowMinutes*60000);
    const label=event.category+(recent?" after "+recent.sha:" outside the release window");
    groups.set(label,(groups.get(label)||0)+event.count);
    total+=event.count;
    if(recent) nearDeploy+=event.count;
  }
  const messages=[total+" errors in the supplied snapshot. "+nearDeploy+" close to a deployment."];
  for(const [label,count] of [...groups].sort((a,b)=>b[1]-a[1]).slice(0,10)) messages.push(count+" "+label+".");
  if(total && results.configuration?.status==="review") messages.push("Settings also differ from the approved baseline. Review the configuration timeline.");
  if(total) messages.push("Timing alone cannot establish the cause. Compare these releases with the previous working deployment.");
  return {status:total?"review":"pass",messages,metrics:{total,nearDeploy}};
}
