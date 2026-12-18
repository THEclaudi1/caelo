import test from "node:test";
import assert from "node:assert/strict";
import { checkRevenue, checkSpend } from "../lib/guard/business.js";

const now = 1800000000000, hour = 3600000, day = 24 * hour;
const window = () => ({ complete: true, generatedAt: now, periodStart: now - day, periodEnd: now });
const revenue = () => ({ ...window(),
  payments: [{ id: "opaque-order", accountRef: "opaque-account", status: "settled", periodStart: now - day, periodEnd: now + day }],
  entitlements: [{ accountRef: "opaque-account", active: true, paidUntil: now + day }],
  subscriptions: [{ id: "opaque-subscription", accountRef: "opaque-account", status: "active", nextRenewalAt: now + day }] });
const spend = () => ({ ...window(), provider: [{ id: "opaque-request", costMicros: 1000000, model: "private-model" }],
  app: [{ id: "opaque-request", costMicros: 1000000, model: "private-model" }] });
const run = (check, data, config = {}, previous = null) => check({ config, now, previous, read: async filename => {
  assert.equal(filename, check === checkRevenue ? "revenue.json" : "spend.json"); return structuredClone(data);
} });

test("revenue reconciles settled access and accepts empty complete business", async () => {
  assert.equal((await run(checkRevenue, revenue())).status, "pass");
  assert.equal((await run(checkRevenue, { ...window(), payments: [], entitlements: [], subscriptions: [] })).status, "pass");
});
test("missing access and incorrect expiry require review", async () => {
  const data = revenue(); data.entitlements = [];
  assert.equal((await run(checkRevenue, data)).metrics.missingAccess, 1);
  data.entitlements = revenue().entitlements; data.entitlements[0].paidUntil = now;
  assert.equal((await run(checkRevenue, data)).metrics.accessExpiryMismatch, 1);
});
test("refunds and revoked payments cannot establish coverage", async () => {
  for (const status of ["refunded", "revoked"]) {
    const data = revenue(); data.payments[0].status = status;
    const result = await run(checkRevenue, data);
    assert.equal(result.status, "review"); assert.equal(result.metrics.unauthorizedAccess, 1);
  }
});
test("duplicate payments, subscriptions and entitlements require review", async () => {
  const data = revenue();
  for (const key of ["payments", "subscriptions", "entitlements"]) data[key].push(structuredClone(data[key][0]));
  const result = await run(checkRevenue, data);
  assert.equal(result.status, "review");
  assert.equal(result.metrics.duplicatePayments, 1); assert.equal(result.metrics.duplicateSubscriptions, 1);
  assert.equal(result.metrics.duplicateEntitlements, 1); assert.equal(result.metrics.unauthorizedAccess, 2);
});
test("distinct settled orders for the same coverage period flag potential duplicate charges", async () => {
  const data = revenue(); data.payments.push({ ...data.payments[0], id: "another-order" });
  const result = await run(checkRevenue, data);
  assert.equal(result.status, "review"); assert.equal(result.metrics.duplicateSettlements, 1);
});
test("missed renewals respect grace and canceled subscriptions", async () => {
  const data = revenue(); data.payments[0].periodEnd = now - hour; data.entitlements[0].paidUntil = now - hour;
  data.subscriptions[0].nextRenewalAt = now - hour;
  assert.equal((await run(checkRevenue, data)).status, "pass");
  assert.equal((await run(checkRevenue, data, { graceSeconds: 0 })).metrics.missedRenewals, 1);
  data.subscriptions[0].status = "cancelled";
  assert.equal((await run(checkRevenue, data, { graceSeconds: 0 })).metrics.missedRenewals, 0);
});
test("renewal settled into the new period satisfies overdue subscription", async () => {
  const data = revenue(); data.subscriptions[0].nextRenewalAt = now - 2 * day;
  data.payments[0].periodStart = now - 2 * day;
  assert.equal((await run(checkRevenue, data)).metrics.missedRenewals, 0);
});
test("future coverage cannot grant current access", async () => {
  const data = revenue(); data.payments[0].periodStart = now + hour;
  assert.equal((await run(checkRevenue, data)).metrics.unauthorizedAccess, 1);
});
test("spend reconciles and applies exact decimal budget including zero", async () => {
  assert.equal((await run(checkSpend, spend())).status, "pass");
  assert.equal((await run(checkSpend, spend(), { budgetUSD: "1" })).status, "pass");
  assert.equal((await run(checkSpend, spend(), { budgetUSD: "0.999999" })).metrics.budgetExceeded, true);
  assert.equal((await run(checkSpend, spend(), { budgetUSD: "0" })).status, "review");
});
test("equal totals with missing request IDs do not reconcile", async () => {
  const data = spend(); data.app[0].id = "other-request";
  const result = await run(checkSpend, data);
  assert.equal(result.status, "review"); assert.equal(result.metrics.missing, 1); assert.equal(result.metrics.extra, 1);
});
test("cost mismatches and duplicates do not reconcile", async () => {
  const data = spend(); data.app[0].costMicros = 1;
  assert.equal((await run(checkSpend, data)).metrics.lower, 1);
  data.app[0].costMicros = 2000000;
  assert.equal((await run(checkSpend, data)).metrics.higher, 1);
  data.provider.push(structuredClone(data.provider[0]));
  assert.equal((await run(checkSpend, data)).metrics.providerDuplicates, 1);
});
test("matched costs with mismatched model usage require review", async () => {
  const data = spend(); data.app[0].model = "another-model";
  const result = await run(checkSpend, data);
  assert.equal(result.status, "review"); assert.equal(result.metrics.modelMismatches, 1);
});
test("comparable spend tracks costs, unit cost and model switches without names", async () => {
  const prior = spend(); prior.periodStart -= day; prior.periodEnd -= day;
  const previous = (await run(checkSpend, prior)).metrics;
  const data = spend(); data.provider[0].costMicros *= 2; data.app[0].costMicros *= 2;
  data.provider[0].model = data.app[0].model = "another-private-model";
  const result = await run(checkSpend, data, {}, previous);
  assert.equal(result.status, "review"); assert.equal(result.metrics.comparable, true);
  assert.equal(result.metrics.spendIncrease, true); assert.equal(result.metrics.unitCostIncrease, true); assert.equal(result.metrics.modelSwitches, 2);
  assert.equal(JSON.stringify(result).includes("private-model"), false);
});
test("overlapping or unequal windows never establish comparable trend coverage", async () => {
  const previous = (await run(checkSpend, spend())).metrics;
  const result = await run(checkSpend, spend(), {}, previous);
  assert.equal(result.metrics.comparable, false);
  assert.match(result.messages[0], /No comparable/);
});
test("stale, incomplete, future and old-window exports fail closed", async () => {
  for (const [check, fixture] of [[checkRevenue, revenue], [checkSpend, spend]]) {
    for (const mutate of [data => { data.complete = false; }, data => { data.generatedAt -= 2 * day; },
      data => { data.generatedAt += 1; }, data => { data.periodStart -= 2 * day; data.periodEnd -= 2 * day; }]) {
      const data = fixture(); mutate(data);
      assert.equal((await run(check, data)).status, "incomplete");
    }
  }
});
test("malformed exports, budgets and read failures do not expose input or errors", async () => {
  for (const [check, fixture] of [[checkRevenue, revenue], [checkSpend, spend]]) {
    const data = fixture(); data.secret = "customer-secret-value";
    const result = await run(check, data);
    assert.equal(result.status, "incomplete"); assert.equal(JSON.stringify(result).includes("customer-secret-value"), false);
    assert.deepEqual((await check({ now, read: async () => { throw new Error("private-error-value"); } })).metrics, {});
    assert.equal((await run(check, fixture(), { maxAgeSeconds: -1 })).status, "incomplete");
    const serialized = JSON.stringify(await run(check, fixture()));
    for (const raw of ["opaque-order", "opaque-account", "opaque-subscription", "opaque-request", "private-model"]) assert.equal(serialized.includes(raw), false);
  }
  for (const budgetUSD of [1, "-1", "1e2", "1.0000001", "secret"]) assert.equal((await run(checkSpend, spend(), { budgetUSD })).status, "incomplete");
});
test("empty cost exports and unsafe costs cannot assert spend coverage", async () => {
  const data = spend(); data.provider = data.app = [];
  assert.equal((await run(checkSpend, data)).status, "incomplete");
  for (const cost of [-1, 1.2, Number.MAX_SAFE_INTEGER + 1]) {
    const invalid = spend(); invalid.provider[0].costMicros = cost;
    assert.equal((await run(checkSpend, invalid)).status, "incomplete");
  }
});
test("aggregate spend retains exact micros beyond safe Number sums", async () => {
  const data = spend();
  data.provider = data.app = [
    { id: "one", model: "model", costMicros: Number.MAX_SAFE_INTEGER },
    { id: "two", model: "model", costMicros: Number.MAX_SAFE_INTEGER }
  ];
  const result = await run(checkSpend, data);
  assert.equal(result.status, "pass");
  assert.equal(result.metrics.providerMicros, "18014398509481982");
  assert.equal(result.metrics.modelDistribution[0].costMicros, "18014398509481982");
});
