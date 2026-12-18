import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { importRevenueCsv, parseCsv, runImport } from "../docs/guard-revenue-import.mjs";
import { checkRevenue } from "../lib/guard/business.js";

const now = 1800000000000, day = 86400000;
const fixture = (at = now) => ({ complete: true, generatedAt: at, periodStart: at - day, periodEnd: at,
  paymentsCsv: `id,accountRef,status,periodStart,periodEnd\norder-1,account-1,settled,${at - day},${at + day}\n`,
  entitlementsCsv: `accountRef,active,paidUntil\naccount-1,true,${at + day}\n`,
  subscriptionsCsv: `id,accountRef,status,nextRenewalAt\nsub-1,account-1,active,${at + day}\n` });

test("CSV importer creates valid fixed-schema snapshot accepted by business adapter", async () => {
  const result = await importRevenueCsv(fixture(), { now });
  assert.equal(result.status, "pass");
  assert.equal(result.revenue.payments[0].periodEnd, now + day);
  assert.equal((await checkRevenue({ config: {}, now, read: () => result.revenue })).status, "pass");
});
test("CSV quoting, doubled quotes and CRLF parse without evaluation", () => {
  assert.deepEqual(parseCsv('"a","b"\r\n"c,d","e""f"\r\n'), [["a", "b"], ["c,d", 'e"f']]);
  for (const text of ['"unterminated', 'a"b', '"a"suffix', "a\rb"]) assert.throws(() => parseCsv(text));
});
test("refund and duplicate concerns survive conversion instead of being dropped", async () => {
  const refund = fixture(); refund.paymentsCsv = refund.paymentsCsv.replace("settled", "refunded");
  assert.equal((await importRevenueCsv(refund, { now })).metrics.unauthorizedAccess, 1);
  const duplicate = fixture(); duplicate.paymentsCsv += duplicate.paymentsCsv.split("\n")[1] + "\n";
  assert.equal((await importRevenueCsv(duplicate, { now })).metrics.duplicatePayments, 1);
});
test("stale, future, partial and malformed exports fail closed", async () => {
  for (const mutate of [x => { x.complete = false; }, x => { x.generatedAt += day; },
    x => { x.generatedAt -= 2 * day; }, x => { x.periodEnd -= 2 * day; },
    x => { x.secret = "private-value"; }, x => { x.entitlementsCsv = x.entitlementsCsv.replace("true", "1"); },
    x => { x.paymentsCsv = x.paymentsCsv.replace("periodStart", "period_start"); },
    x => { x.paymentsCsv = x.paymentsCsv.replace("account-1", "=DANGEROUS()"); },
    x => { x.subscriptionsCsv = x.subscriptionsCsv.replace(String(now + day), "9007199254740992"); }]) {
    const source = fixture(); mutate(source); await assert.rejects(importRevenueCsv(source, { now }));
  }
});
test("CLI creates export once outside project and never changes source", async t => {
  const temp = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "caelo-import-")));
  t.after(() => fs.rmSync(temp, { recursive: true, force: true }));
  const input = path.join(temp, "snapshot.json"), output = path.join(temp, "revenue.json");
  const bytes = JSON.stringify(fixture(Date.now())); fs.writeFileSync(input, bytes);
  assert.equal(await runImport([input, output]), 0);
  const converted = fs.readFileSync(output, "utf8");
  assert.equal(await runImport([input, output]), 2);
  assert.equal(fs.readFileSync(input, "utf8"), bytes); assert.equal(fs.readFileSync(output, "utf8"), converted);
  assert.equal(JSON.parse(converted).complete, true);
});
test("CLI refuses malformed snapshot and wrong destination without writing", async t => {
  const temp = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "caelo-import-bad-")));
  t.after(() => fs.rmSync(temp, { recursive: true, force: true }));
  const input = path.join(temp, "input.json"), output = path.join(temp, "revenue.json");
  fs.writeFileSync(input, '{"secret":"operator-private-value"}');
  assert.equal(await runImport([input, output]), 2); assert.equal(fs.existsSync(output), false);
  assert.equal(await runImport([input, path.join(temp, "other.json")]), 2);
  assert.equal(await runImport([]), 64);
});
