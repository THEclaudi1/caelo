import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { checkReview } from "../lib/guard/review.js";
const bad="export const cost = usage.input_tokens ?? 0 * inputPrice;\n";
const good="export const cost = (usage.input_tokens ?? 0) * inputPrice;\n";
function sample(t) {
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),"guard-review-"));
  t.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
  const root=path.join(tmp,"current"),base=path.join(tmp,"before");
  for(const f of [root,base]) fs.mkdirSync(f);
  fs.writeFileSync(path.join(base,"cost.ts"),bad);
  fs.writeFileSync(path.join(root,"cost.ts"),good);
  return {root,base,config:{},commit:"a".repeat(40),env:{},now:Date.now(),read(){return {commit:"a".repeat(40),passed:true}}};
}
test("a repaired pattern with matching test evidence is remembered, then flagged when reintroduced",async t=>{
  const ctx=sample(t);
  const first=await checkReview(ctx);
  assert.equal(first.status,"pass");
  assert.equal(first.metrics.watched.length,1);
  assert.doesNotMatch(JSON.stringify(first),/cost\.ts|usage\.input_tokens/);
  fs.writeFileSync(path.join(ctx.base,"cost.ts"),good);
  fs.writeFileSync(path.join(ctx.root,"cost.ts"),bad);
  const next=await checkReview({...ctx,previous:first.metrics});
  assert.equal(next.status,"review");
  assert.equal(next.metrics.returned,1); assert.equal(next.metrics.proposals,1);
  assert.match(next.messages.join(" "),/caelo fix/);
  assert.equal(fs.readFileSync(path.join(ctx.root,"cost.ts"),"utf8"),bad);
});
test("no repair claim for stale test evidence, removed file or missing base",async t=>{
  const ctx=sample(t);
  assert.equal((await checkReview({...ctx,read:()=>({commit:"b".repeat(40),passed:true})})).metrics.watched.length,0);
  fs.unlinkSync(path.join(ctx.root,"cost.ts"));
  const r=await checkReview(ctx);
  assert.equal(r.metrics.watched.length,0);
  assert.equal(r.status,"incomplete");
  assert.equal((await checkReview({...ctx,base:null})).status,"incomplete");
});
