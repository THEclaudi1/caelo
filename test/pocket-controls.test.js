import test from 'node:test';
import assert from 'node:assert/strict';
import {controlsTemplate,reviewControls} from '../lib/pocket-controls.js';
const now = Date.parse('2026-12-23T00:00:00Z');
function complete() {
  const packet = controlsTemplate();
  for (const row of Object.values(packet.controls)) Object.assign(row,{evidence:true,reviewed:true,outcome:'pass',date:'2026-12-23'});
  return packet;
}
test('template is independent and intentionally incomplete', () => {
  assert.equal(reviewControls(controlsTemplate(),now).status,'partial');
  const packet=controlsTemplate(); packet.controls.ai_approval.evidence=true;
  assert.equal(controlsTemplate().controls.ai_approval.evidence,false);
});
test('complete positive dated human attestations pass', () => {
  const result=reviewControls(complete(),now);
  assert.equal(result.status,'pass'); assert.equal(result.checks.length,13);
  assert.ok(result.checks.every(row => row.status==='pass' && !('next' in row)));
});
test('missing controls and fields cannot pass', () => {
  assert.equal(reviewControls({version:1},now).status,'partial');
  for (const key of ['evidence','reviewed','outcome','date']) {
    const packet=complete(); delete packet.controls.ai_approval[key];
    assert.equal(reviewControls(packet,now).status,'partial');
  }
  const packet=complete(); delete packet.controls.ai_approval;
  assert.equal(reviewControls(packet,now).status,'partial');
});
test('negative and unknown outcomes remain distinct', () => {
  const packet=complete(); packet.controls.ai_approval.outcome='fail';
  assert.equal(reviewControls(packet,now).status,'fail');
  packet.controls.ai_approval.outcome='unknown';
  assert.equal(reviewControls(packet,now).status,'partial');
});
test('stale evidence and future or malformed dates', () => {
  for (const date of ['2026-09-23','2020-01-01']) {
    const packet=complete(); packet.controls.ai_approval.date=date;
    assert.equal(reviewControls(packet,now).status,'partial');
  }
  const packet=complete(); packet.controls.ai_approval.date='2026-09-24';
  assert.equal(reviewControls(packet,now).status,'pass');
  for (const date of ['2026-12-24','2026-02-30','2026-13-01','yesterday',42,'2026-12-23T00:00:00Z']) {
    const packet=complete(); packet.controls.ai_approval.date=date;
    assert.equal(reviewControls(packet,now).status,'fail');
  }
});
test('malformed inputs and unsupported fields fail without reflecting input', () => {
  for (const input of [null,[],true,'INJECT',{}, {version:2}, {version:1,controls:[]}, {version:1,extra:'INJECT'}, {version:1,controls:{INJECT:{}}}]) {
    const result=reviewControls(input,now); assert.equal(result.status,'fail');
    assert.ok(!JSON.stringify(result).includes('INJECT'));
  }
  for (const patch of [{evidence:'true'},{reviewed:1},{outcome:'INJECT'},{command:'INJECT'},{date:'INJECT'}]) {
    const packet=complete(); Object.assign(packet.controls.ai_approval,patch);
    const result=reviewControls(packet,now); assert.equal(result.status,'fail');
    assert.ok(!JSON.stringify(result).includes('INJECT'));
  }
  for (const row of [null,[],true,'INJECT']) {
    const packet=complete(); packet.controls.ai_approval=row;
    assert.equal(reviewControls(packet,now).status,'fail');
  }
  for (const clock of [NaN,Infinity,'2026-12-23',1e20]) assert.equal(reviewControls(complete(),clock).status,'fail');
});
