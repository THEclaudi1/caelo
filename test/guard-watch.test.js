import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { generateKeyPairSync } from "node:crypto";
import { propose, validate } from "../lib/guard/policy.js";
import { seal, verify, digest, overview } from "../lib/guard/history.js";
import { checkConfig, checkIncidents } from "../lib/guard/operations.js";

test("editor proposals are explicit, partial requests never enable a silent policy", () => {
  const p = propose("Check renewals and keep AI costs below $500 a month");
  assert.equal(p.draft.checks.spend.budgetUSD, "500");
  assert.ok(p.draft.checks.revenue);
  assert.equal(p.approved,false);
  assert.equal(propose("give customers discounts").draft,null);
  assert.throws(()=>validate({...p.draft,repository:"org/app",checks:{oops:{}}},"org/app"));
  assert.throws(()=>validate({...p.draft,repository:"org/app"},"org/other"));
});
test("unsupported conditions are visible and never converted to a budget from another clause",()=>{
  const p=propose("Alert when revenue drops below $1000 unless the account is a trial and watch AI spend");
  assert.deepEqual(p.unmatchedClauses,[1]);
  assert.deepEqual(p.draft.checks.spend,{});
  assert.match(p.unsupported[0].reason,/exceptions/);
  assert.match(p.unsupported[0].reason,/thresholds/);
  assert.equal(propose("Keep AI spend below $5,000").draft.checks.spend.budgetUSD,undefined);
  assert.equal(propose("Keep AI spend below $500 for every customer").draft.checks.spend.budgetUSD,undefined);
  assert.equal(propose("Never disable checkout").draft,null);
  assert.equal(propose("Check checkout immediately").unmatchedClauses.length,1);
});
test("a recipient must pin the signer and a changed receipt fails", () => {
  const {privateKey}=generateKeyPairSync("ed25519");
  const signed=seal({v:1, at:123, repo:"org/app", checks:{}, commit:null, previous:null},privateKey);
  assert.equal(verify(signed,signed.fingerprint).at,123);
  assert.throws(()=>verify(signed,"0".repeat(64)));
  signed.payload.at=456;
  assert.throws(()=>verify(signed,signed.fingerprint));
});
test("a weekly report exposes missing runs, repeated reviews and stale coverage", () => {
  const hour=3600000, now=1000*hour;
  const row=(h,status)=>({at:now-h*hour,checks:{revenue:{status}},intervalHours:1});
  const week=overview([row(200,"pass"),row(6,"review"),row(4,"review")],now,1);
  assert.equal(week.runs,2); assert.equal(week.stale,true);
  assert.equal(week.checks.revenue.review,2); assert.ok(week.gaps>0);
  assert.ok(overview([],now,1).stale);
  assert.ok(overview([row(0,"incomplete")],now,1).stale);
  assert.equal(overview([row(1,"pass"),{at:now,checks:{spend:{status:"pass"}}}],now,1).checks.revenue.latest,"incomplete");
});
test("configuration fingerprints detect drift and missing settings without disclosing values",async()=>{
  const config={keys:["BILLING_MODE"]};
  const args={config, env:{BILLING_MODE:"private-value"}, key:"private-salt"};
  const first=await checkConfig(args);
  assert.equal(first.status,"incomplete");
  const previous=first.metrics;
  assert.equal((await checkConfig({...args,previous})).status,"pass");
  const next=await checkConfig({...args,previous,env:{BILLING_MODE:"second-value"}});
  assert.equal(next.status,"review");
  assert.doesNotMatch(JSON.stringify(next),/private-value|second-value|BILLING_MODE/);
  assert.equal((await checkConfig({...args,previous,env:{}})).status,"review");
});
test("incident evidence correlates only nearby earlier deployments, never raw errors", async()=>{
  const now=Date.now(), at=new Date(now-60000).toISOString();
  const data={complete:true,generatedAt:new Date(now).toISOString(),deployments:[{at,commit:"a".repeat(40)}],
    errors:[{at:new Date(now-5000).toISOString(),category:"checkout",count:4}]};
  const ctx={config:{},now,read:()=>data};
  const r=await checkIncidents(ctx);
  assert.equal(r.status,"review");assert.equal(r.metrics.nearDeploy,4);
  data.deployments[0].at=new Date(now).toISOString();
  assert.equal((await checkIncidents(ctx)).metrics.nearDeploy,0);
  data.errors[0].category="customer-private-data";
  await assert.rejects(()=>checkIncidents(ctx));
});
