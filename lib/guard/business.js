import { createHash } from "node:crypto";
import { reconcileCostRows } from "../guard-spend.js";

const DAY = 86400;
const ref = value => typeof value === "string" && /^[A-Za-z0-9._:-]{1,160}$/.test(value);
const integer = value => Number.isSafeInteger(value) && value >= 0;
const object = value => value && typeof value === "object" && !Array.isArray(value);
function requireValue(value) { if (!value) throw new Error("Invalid normalized business export."); }
function fields(row, names) {
  requireValue(object(row) && Object.keys(row).every(key => names.includes(key)) && names.every(key => Object.hasOwn(row, key)));
}
function settings(config) {
  requireValue(object(config));
  const maxAgeSeconds = config.maxAgeSeconds ?? DAY;
  const graceSeconds = config.graceSeconds ?? DAY;
  const trendPercent = config.trendPercent ?? 20;
  requireValue(integer(maxAgeSeconds) && maxAgeSeconds > 0 && integer(graceSeconds) && integer(trendPercent));
  return { maxAgeSeconds, graceSeconds, trendPercent };
}
function snapshot(data, now, maxAgeSeconds, arrays) {
  fields(data, ["complete", "generatedAt", "periodStart", "periodEnd", ...arrays]);
  requireValue(data.complete === true && integer(now) && integer(data.generatedAt) && integer(data.periodStart) && integer(data.periodEnd));
  requireValue(data.periodStart < data.periodEnd && data.periodEnd <= data.generatedAt && data.generatedAt <= now);
  requireValue(arrays.every(key => Array.isArray(data[key]) && data[key].length <= 100000));
  // A newly generated export of an old reporting window is still stale.
  requireValue(now - data.generatedAt <= maxAgeSeconds * 1000 && now - data.periodEnd <= maxAgeSeconds * 1000);
}
function result(metrics, concerns, pass) {
  return { status: concerns.length ? "review" : "pass", messages: concerns.length ? concerns : [pass], metrics };
}

export async function checkRevenue({ config = {}, read, now }) {
  try {
    const { maxAgeSeconds, graceSeconds } = settings(config);
    const data = await read("revenue.json");
    snapshot(data, now, maxAgeSeconds, ["payments", "entitlements", "subscriptions"]);
    const grace = graceSeconds * 1000, at = data.periodEnd;
    const payments = new Map(), entitlementRefs = new Set(), subscriptionRefs = new Set();
    let duplicatePayments = 0, duplicateEntitlements = 0, duplicateSubscriptions = 0;
    for (const payment of data.payments) {
      fields(payment, ["id", "accountRef", "status", "periodStart", "periodEnd"]);
      requireValue(ref(payment.id) && ref(payment.accountRef) && ["settled", "refunded", "revoked"].includes(payment.status));
      requireValue(integer(payment.periodStart) && integer(payment.periodEnd) && payment.periodStart < payment.periodEnd);
      if (payments.has(payment.id)) { duplicatePayments++; payments.set(payment.id, null); }
      else payments.set(payment.id, payment);
    }
    const coverage = new Map(), settledByAccount = new Map(), billingPeriods = new Map();
    let revokedPayments = 0, duplicateSettlements = 0;
    for (const payment of payments.values()) {
      if (!payment) continue;
      if (payment.status !== "settled") { revokedPayments++; continue; }
      const accountPayments = settledByAccount.get(payment.accountRef) ?? [];
      accountPayments.push(payment); settledByAccount.set(payment.accountRef, accountPayments);
      const periods = billingPeriods.get(payment.accountRef) ?? new Set();
      const periodKey = `${payment.periodStart}:${payment.periodEnd}`;
      if (periods.has(periodKey)) duplicateSettlements++;
      periods.add(periodKey); billingPeriods.set(payment.accountRef, periods);
      if (payment.periodStart <= at && at < payment.periodEnd + grace)
        coverage.set(payment.accountRef, Math.max(coverage.get(payment.accountRef) ?? 0, payment.periodEnd));
    }
    let unauthorizedAccess = 0, accessExpiryMismatch = 0;
    const active = new Set();
    for (const entitlement of data.entitlements) {
      fields(entitlement, ["accountRef", "active", "paidUntil"]);
      requireValue(ref(entitlement.accountRef) && typeof entitlement.active === "boolean" && integer(entitlement.paidUntil));
      if (entitlementRefs.has(entitlement.accountRef)) duplicateEntitlements++;
      entitlementRefs.add(entitlement.accountRef);
      if (!entitlement.active) continue;
      active.add(entitlement.accountRef);
      if (!coverage.has(entitlement.accountRef)) unauthorizedAccess++;
      else if (entitlement.paidUntil < coverage.get(entitlement.accountRef) || entitlement.paidUntil > coverage.get(entitlement.accountRef) + grace)
        accessExpiryMismatch++;
    }
    let missingAccess = 0, missedRenewals = 0;
    for (const account of coverage.keys()) if (!active.has(account)) missingAccess++;
    for (const subscription of data.subscriptions) {
      fields(subscription, ["id", "accountRef", "status", "nextRenewalAt"]);
      requireValue(ref(subscription.id) && ref(subscription.accountRef) && ["active", "cancelled"].includes(subscription.status) && integer(subscription.nextRenewalAt));
      if (subscriptionRefs.has(subscription.id)) duplicateSubscriptions++;
      subscriptionRefs.add(subscription.id);
      if (subscription.status === "active" && subscription.nextRenewalAt + grace < at &&
          !(settledByAccount.get(subscription.accountRef) ?? []).some(payment => payment.periodStart <= subscription.nextRenewalAt && payment.periodEnd > subscription.nextRenewalAt)) missedRenewals++;
    }
    const metrics = { periodStart: data.periodStart, periodEnd: at, payments: data.payments.length, revokedPayments,
      activeAccess: active.size, duplicatePayments, duplicateSettlements, duplicateEntitlements, duplicateSubscriptions,
      unauthorizedAccess, missingAccess, accessExpiryMismatch, missedRenewals };
    const concerns = [];
    for (const [key, label] of [["duplicatePayments", "Repeated payment records"], ["duplicateSettlements", "Multiple settled orders for the same account and coverage period"], ["duplicateEntitlements", "Repeated access records"],
      ["duplicateSubscriptions", "Repeated subscription records"], ["unauthorizedAccess", "Active access without settled coverage"],
      ["missingAccess", "Settled accounts missing active access"], ["accessExpiryMismatch", "Access expiry mismatches"], ["missedRenewals", "Overdue renewals beyond grace"]])
      if (metrics[key]) concerns.push(`${label}: ${metrics[key]}. Review the original exports before changing access or billing.`);
    return result(metrics, concerns, "Settled payments, renewals and active access reconcile within the configured grace period.");
  } catch {
    return { status: "incomplete", messages: ["Revenue monitoring incomplete. Supply a complete, fresh normalized revenue export and valid limits."], metrics: {} };
  }
}

export async function checkSpend({ config = {}, read, now, previous = null }) {
  try {
    const { maxAgeSeconds, trendPercent } = settings(config);
    const data = await read("spend.json");
    snapshot(data, now, maxAgeSeconds, ["provider", "app"]);
    requireValue(data.provider.length > 0 && data.app.length > 0);
    const distribution = new Map();
    for (const side of ["provider", "app"]) for (const row of data[side]) {
      fields(row, ["id", "costMicros", "model"]);
      requireValue(ref(row.id) && integer(row.costMicros) && ref(row.model));
      if (side === "provider") {
        const fingerprint = createHash("sha256").update(row.model).digest("hex");
        const entry = distribution.get(fingerprint) ?? { fingerprint, requests: 0, costMicros: 0n };
        entry.requests++; entry.costMicros += BigInt(row.costMicros); distribution.set(fingerprint, entry);
      }
    }
    let budget;
    if (config.budgetUSD !== undefined) {
      requireValue(typeof config.budgetUSD === "string" && /^\d{1,12}(?:\.\d{1,6})?$/.test(config.budgetUSD));
      const [whole, fraction = ""] = config.budgetUSD.split(".");
      budget = BigInt(whole + fraction.padEnd(6, "0"));
    }
    const comparison = reconcileCostRows(data.provider, data.app);
    const providerModels = new Map(data.provider.map(row => [row.id, row.model]));
    const modelMismatches = data.app.filter(row => providerModels.has(row.id) && providerModels.get(row.id) !== row.model).length;
    const modelDistribution = [...distribution.values()].sort((a, b) => a.fingerprint.localeCompare(b.fingerprint))
      .map(row => ({ ...row, costMicros: String(row.costMicros) }));
    const durationMs = data.periodEnd - data.periodStart;
    const comparable = object(previous) && previous.durationMs === durationMs && integer(previous.periodEnd) && previous.periodEnd <= data.periodStart &&
      typeof previous.providerMicros === "string" && /^\d+$/.test(previous.providerMicros) && integer(previous.providerRequests) &&
      Array.isArray(previous.modelDistribution) && previous.modelDistribution.every(row => object(row) && typeof row.fingerprint === "string" && /^[a-f0-9]{64}$/.test(row.fingerprint));
    const total = BigInt(comparison.providerMicros), exceeded = budget !== undefined && total > budget;
    let spendIncrease = false, unitCostIncrease = false, modelSwitches = 0;
    if (comparable) {
      const prior = BigInt(previous.providerMicros);
      spendIncrease = total * 100n > prior * (100n + BigInt(trendPercent));
      unitCostIncrease = previous.providerRequests > 0 && total * BigInt(previous.providerRequests) * 100n > prior * BigInt(data.provider.length) * (100n + BigInt(trendPercent));
      const priorModels = new Set(previous.modelDistribution.map(row => row.fingerprint));
      modelSwitches = modelDistribution.filter(row => !priorModels.has(row.fingerprint)).length;
      const currentModels = new Set(modelDistribution.map(row => row.fingerprint));
      modelSwitches += previous.modelDistribution.filter(row => !currentModels.has(row.fingerprint)).length;
    }
    const metrics = { ...comparison, modelMismatches, periodStart: data.periodStart, periodEnd: data.periodEnd, durationMs,
      providerRequests: data.provider.length, modelDistribution, comparable, budgetExceeded: exceeded, spendIncrease, unitCostIncrease, modelSwitches };
    const concerns = [];
    if (comparison.missing || comparison.extra || comparison.lower || comparison.higher || comparison.providerDuplicates || comparison.appDuplicates || modelMismatches)
      concerns.push("Provider and app request costs do not reconcile. Review missing, repeated and mismatched rows in the original exports.");
    if (exceeded) concerns.push("Provider spend exceeds the approved budget.");
    if (spendIncrease) concerns.push("Provider spend increased beyond the configured percentage for an equal reporting window.");
    if (unitCostIncrease) concerns.push("Average provider request cost increased beyond the configured percentage.");
    if (modelSwitches) concerns.push(`Model inventory changes since the comparable run: ${modelSwitches}. Review approved model usage.`);
    return result(metrics, concerns, comparable ? "Request costs reconcile within configured limits and comparable trends." : "Request costs reconcile within configured limits. No comparable prior window is available for trends.");
  } catch {
    return { status: "incomplete", messages: ["Spend monitoring incomplete. Supply a complete, fresh normalized spend export and valid limits."], metrics: {} };
  }
}
