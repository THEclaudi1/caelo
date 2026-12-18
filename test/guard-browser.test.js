import test from "node:test";
import assert from "node:assert/strict";
import {measureJourneys} from "../docs/guard-browser.mjs";
import {checkJourneys} from "../lib/guard/journeys.js";

test("trusted journeys report assertions without copying browser data",async()=>{
  const data=await measureJourneys([{id:"billing",steps:[
    {id:"sign-in",run:async()=>true},
    {id:"plan",run:async()=>{throw new Error("private content");}}
  ]}]);
  assert.equal(data.complete,true);
  assert.doesNotMatch(JSON.stringify(data),/private content/);
  assert.equal((await checkJourneys({read:()=>data})).status,"review");
});
test("a skipped action never passes and a nonboolean response cannot prove success",async()=>{
  let writes=0;
  const data=await measureJourneys([{id:"billing",steps:[
    {id:"login",run:async()=>({status:200})},
    {id:"change",run:async()=>{writes++;return true;}}
  ]}]);
  assert.equal(writes,0);
  assert.equal(data.complete,false);
  assert.equal((await checkJourneys({read:()=>data})).status,"incomplete");
});
