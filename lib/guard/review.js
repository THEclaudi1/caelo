import {scanDir} from "../scan.js";
import {matchFindings} from "../fix/compare.js";
import {verifyFixes} from "../fix/verify.js";
import {buildPlan} from "../fix/engine.js";
import {loadFixers} from "../fix/load.js";
import {digest} from "./history.js";
import {fields} from "./policy.js";

const marker=f=>digest([f.ruleId,f.file]);
const active=scan=>scan.findings.filter(f=>!f.candidate && ["critical","high","medium","low"].includes(f.severity));

// A marker identifies a pattern in the same file. Never persist path, line, source or secret text.
export async function checkReview({root,base,config,previous,commit,read}) {
  fields(config,[]);
  const head=scanDir(root,{candidates:false});
  const before=base && scanDir(base,{candidates:false});
  const watched=new Set(previous?.watched||[]);
  const metrics={watched:[...watched],returned:0,proposals:0,examined:head.examined};
  if(head.status!=="completed" || !head.examined || !before?.examined || before.status!=="completed")
    return {status:"incomplete",messages:["Review needs two complete, nonempty checkouts. Check the base and coverage gaps."],metrics};
  const current=active(head), prior=active(before);
  const {fresh,gone}=matchFindings(prior,current);
  const present=new Set(current.map(marker));
  metrics.returned=[...watched].filter(k=>present.has(k)).length;
  metrics.introduced=fresh.length;
  let unproven=0, armed=0;
  if(gone.length) {
    const verification=verifyFixes(root,{findings:prior});
    unproven=verification.unproven.length;
    let tests;
    try { tests=read("repair-tests.json"); } catch { /* No independent tests, no new marker. */ }
    if(commit && tests?.commit===commit && tests.passed===true && verification.status==="completed") {
      for(const f of verification.noLongerDetected) {
        const id=marker(f);
        if(!present.has(id) && !watched.has(id)) { watched.add(id);armed++; }
      }
    }
  }
  metrics.watched=[...watched];
  const messages=[fresh.length+" new findings. "+metrics.returned+" previously watched patterns present again."];
  if(armed) messages.push(armed+" patterns added to repair monitoring after rescan and matching test evidence.");
  if(gone.length && !armed) messages.push("Absent patterns are not proof of repair. Check coverage and supply passing test evidence for this commit.");
  if(unproven) messages.push(unproven+" findings could not be rechecked. Review moved, deleted or unreadable files.");
  for(const f of fresh.slice(0,8)) messages.push(f.severity+" | "+f.title+". "+f.fix);
  if(current.length) {
    const plan=buildPlan(root,{fixers:await loadFixers(),save:false});
    metrics.proposals=plan.items.filter(i=>i.tier!=="manual").length;
    messages.push(metrics.proposals+" proposed repairs. Open caelo fix to inspect edits before approval. Manual actions stay open. Use caelo undo to restore the last repair.");
  }
  return {status:unproven?"incomplete":fresh.length || metrics.returned?"review":"pass",messages,metrics};
}
