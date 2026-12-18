import https from "node:https";
import dns from "node:dns/promises";
import net from "node:net";
import { createHash } from "node:crypto";

const DAY = 86_400_000;
const object = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const finite = (v) => typeof v === "number" && Number.isFinite(v) && v >= 0;
const canonical = (v) => Array.isArray(v) ? v.map(canonical) : object(v) ? Object.fromEntries(Object.keys(v).sort().map((key) => [key, canonical(v[key])])) : v;
const hash = (v) => createHash("sha256").update(JSON.stringify(canonical(v))).digest("hex");
const result = (status, messages = [], metrics = {}) => ({ status, messages, metrics });
const requireValue = (ok) => { if (!ok) throw new Error("Invalid monitoring input or policy."); };
const timestamp = (v) => typeof v === "string" && /^\d{4}-\d\d-\d\dT/.test(v) ? Date.parse(v) : NaN;
const stringList = (v) => Array.isArray(v) && v.length > 0 && v.length <= 100 && new Set(v).size === v.length && v.every((s) => typeof s === "string" && s.length > 0 && s.length <= 200);
function policyFingerprint(config) {
  requireValue(config.baselineRevision === undefined || (typeof config.baselineRevision === "string" && config.baselineRevision.length > 0 && config.baselineRevision.length <= 200));
  return hash(config);
}
function comparable(previous, policy, inventory, comparison) {
  if (previous === null || previous === undefined) return false;
  requireValue(object(previous));
  if (previous.policy !== undefined) {
    requireValue(typeof previous.policy === "string" && /^[a-f0-9]{64}$/.test(previous.policy));
    if (previous.policy !== policy) return false; // Trusted policy change authorizes a new baseline.
    requireValue(previous.inventory === inventory && previous.comparison === comparison);
  } else {
    // Older receipts have no separate policy fingerprint. A changed comparison
    // cannot establish whether the policy or an untrusted inventory changed.
    requireValue(previous.comparison === comparison);
  }
  return true;
}

function fresh(data, now, config) {
  requireValue(object(data) && data.complete === true && finite(now));
  const age = now - timestamp(data.generatedAt);
  const maxAgeMs = config.maxAgeMs ?? DAY;
  requireValue(finite(maxAgeMs) && maxAgeMs > 0 && Number.isFinite(age) && age >= 0 && age <= maxAgeMs);
}

/** Conservative public-unicast allowlist: IPv6 only 2000::/3, excluding special ranges. */
export function isPublicAddress(address) {
  const family = net.isIP(address);
  if (family === 4) {
    const [a, b, c] = address.split(".").map(Number);
    return !(a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && (b === 168 || b === 0 || (b === 88 && c === 99) || (b === 2))) ||
      (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) || (a === 203 && b === 0 && c === 113));
  }
  if (family !== 6) return false;
  const first = parseInt(address.split(":")[0], 16);
  return first >= 0x2000 && first <= 0x3fff &&
    !/^2001:/i.test(address) && !/^2002:/i.test(address) && !/^3fff:/i.test(address);
}

function targetPolicy(target, env) {
  requireValue(object(target) && typeof target.url === "string");
  requireValue(Object.keys(target).every((key) => ["url", "expectedStatus", "bodyIncludes", "headersFromEnv", "maxLatencyMs"].includes(key)));
  const url = new URL(target.url);
  requireValue(url.protocol === "https:" && !url.username && !url.password && !url.search && !url.hash && (!url.port || url.port === "443"));
  const hostname = url.hostname.replace(/^\[|\]$/g, "");
  requireValue(!hostname.endsWith(".") && !/^(?:localhost|.*\.localhost|.*\.local|.*\.internal)$/i.test(hostname));
  if (net.isIP(hostname)) requireValue(isPublicAddress(hostname));
  const expectedStatus = target.expectedStatus ?? 200;
  requireValue(Number.isInteger(expectedStatus) && expectedStatus >= 200 && expectedStatus <= 299);
  requireValue(target.bodyIncludes === undefined || (typeof target.bodyIncludes === "string" && target.bodyIncludes.length > 0 && target.bodyIncludes.length <= 4096));
  const headers = {};
  if (target.headersFromEnv !== undefined) {
    requireValue(object(target.headersFromEnv));
    for (const [name, variable] of Object.entries(target.headersFromEnv)) {
      requireValue(["authorization", "x-test-token"].includes(name.toLowerCase()) && typeof variable === "string" && /^CAELO_JOURNEY_[A-Z0-9_]+$/.test(variable));
      requireValue(typeof env[variable] === "string" && env[variable].length > 0 && env[variable].length <= 8192 && !/[\r\n]/.test(env[variable]));
      headers[name.toLowerCase()] = env[variable];
    }
  }
  const maxLatencyMs = target.maxLatencyMs ?? 5000;
  requireValue(finite(maxLatencyMs) && maxLatencyMs > 0);
  return { url, hostname, expectedStatus, headers, maxLatencyMs, bodyIncludes: target.bodyIncludes };
}

// The DNS answer is checked once, then pinned into the connection lookup. A new
// connection has no second DNS resolution, shared agent, proxy or redirect hop.
async function probe(target, timeoutMs, lookup, request) {
  const started = performance.now();
  let dnsTimer;
  let records;
  try {
    records = await Promise.race([
      net.isIP(target.hostname) ? [{ address: target.hostname, family: net.isIP(target.hostname) }] : lookup(target.hostname, { all: true, verbatim: true }),
      new Promise((_, reject) => { dnsTimer = setTimeout(() => reject(new Error("Synthetic DNS unavailable.")), timeoutMs); }),
    ]);
  } finally { clearTimeout(dnsTimer); }
  requireValue(Array.isArray(records) && records.length > 0 && records.every((r) => isPublicAddress(r.address) && net.isIP(r.address) === r.family));
  const pinned = records[0];
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      error ? reject(new Error("Synthetic request unavailable.")) : resolve(value);
    };
    let req;
    const timer = setTimeout(() => { finish(true); req?.destroy(); }, Math.max(1, timeoutMs - (performance.now() - started)));
    try { req = request(target.url, {
      method: "GET", headers: target.headers, agent: false, rejectUnauthorized: true,
      lookup: (_host, options, callback) => {
        if (typeof options === "function") callback = options;
        if (options?.all) callback(null, [{ address: pinned.address, family: pinned.family }]);
        else callback(null, pinned.address, pinned.family);
      },
    }, (response) => {
      let body = "", bytes = 0;
      const cert = response.socket?.getPeerCertificate?.();
      response.on("data", (chunk) => {
        bytes += chunk.length;
        if (bytes > 262144) { finish(true); req.destroy(); return; }
        body += chunk.toString("utf8");
      });
      response.on("error", () => finish(true));
      response.on("aborted", () => finish(true));
      response.on("end", () => finish(null, {
        ok: response.statusCode === target.expectedStatus && (!target.bodyIncludes || body.includes(target.bodyIncludes)),
        durationMs: Math.round((performance.now() - started) * 100) / 100,
        certificateExpiresAt: cert?.valid_to ? Date.parse(cert.valid_to) : NaN,
      }));
    }); } catch { finish(true); return; }
    req.on("error", () => finish(true));
    req.end();
  });
}

/** Dependency injection is for isolated tests; the runner uses checkJourneys. */
export function createJourneyChecker({ lookup = dns.lookup, request = https.request } = {}) {
  return async function ({ config = {}, read, now = Date.now(), previous = null, env = process.env } = {}) {
    try {
      requireValue(object(config) && finite(now));
      requireValue(Object.keys(config).every((key) => ["mode", "targets", "timeoutMs", "certificateWarningDays", "maxAgeMs", "maxLatencyMs", "maxRegressionPercent", "expectedJourneys", "expectedSteps", "baselineRevision"].includes(key)));
      const policy = policyFingerprint(config);
      let rows, comparison, inventory;
      const warningDays = config.certificateWarningDays ?? 14;
      requireValue(finite(warningDays));
      if (config.mode === "https") {
        requireValue(config.expectedJourneys === undefined && config.expectedSteps === undefined && config.maxAgeMs === undefined && config.maxLatencyMs === undefined);
        requireValue(Array.isArray(config.targets) && config.targets.length > 0 && config.targets.length <= 50);
        const timeoutMs = config.timeoutMs ?? 10000;
        requireValue(finite(timeoutMs) && timeoutMs >= 1 && timeoutMs <= 60000);
        const targets = config.targets.map((target) => targetPolicy(target, env));
        inventory = hash(config.targets);
        comparison = hash([policy, inventory]);
        rows = [];
        for (const target of targets) {
          const value = await probe(target, timeoutMs, lookup, request);
          requireValue(Number.isFinite(value.certificateExpiresAt));
          rows.push({ ...value, limit: target.maxLatencyMs, steps: 1 });
        }
      } else {
        requireValue(config.mode === undefined || config.mode === "offline");
        requireValue(config.targets === undefined && config.timeoutMs === undefined);
        const data = await read("journeys.json");
        fresh(data, now, config);
        requireValue(Array.isArray(data.journeys) && data.journeys.length > 0 && data.journeys.length <= 100);
        if (config.expectedSteps !== undefined) {
          requireValue(object(config.expectedSteps) && Object.keys(config.expectedSteps).length > 0 && Object.keys(config.expectedSteps).length === data.journeys.length && Object.values(config.expectedSteps).every(stringList));
        }
        const ids = new Set();
        rows = data.journeys.map((journey) => {
          requireValue(object(journey) && typeof journey.id === "string" && journey.id.length > 0 && !ids.has(journey.id));
          ids.add(journey.id);
          requireValue(stringList(journey.expectedSteps));
          if (config.expectedSteps !== undefined) requireValue(Object.hasOwn(config.expectedSteps, journey.id) && hash(journey.expectedSteps) === hash(config.expectedSteps[journey.id]));
          requireValue(Array.isArray(journey.steps) && journey.steps.length === journey.expectedSteps.length);
          let durationMs = 0;
          journey.steps.forEach((step, i) => {
            requireValue(object(step) && step.id === journey.expectedSteps[i] && ["pass", "fail"].includes(step.status) && finite(step.durationMs));
            durationMs += step.durationMs;
          });
          requireValue(finite(durationMs));
          const expiry = journey.certificateExpiresAt === undefined ? null : timestamp(journey.certificateExpiresAt);
          requireValue(expiry === null || Number.isFinite(expiry));
          const limit = config.maxLatencyMs ?? 5000;
          requireValue(finite(limit) && limit > 0);
          return { ok: journey.steps.every((s) => s.status === "pass"), durationMs, certificateExpiresAt: expiry, limit, steps: journey.steps.length };
        });
        if (config.expectedJourneys !== undefined) requireValue(Array.isArray(config.expectedJourneys) && config.expectedJourneys.length === ids.size && new Set(config.expectedJourneys).size === ids.size && config.expectedJourneys.every((id) => ids.has(id)));
        inventory = hash(data.journeys.map((j) => [j.id, j.expectedSteps, j.certificateExpiresAt !== undefined]).sort((a, b) => a[0].localeCompare(b[0])));
        comparison = hash([policy, inventory]);
      }
      const hasBaseline = comparable(previous, policy, inventory, comparison);
      if (hasBaseline) requireValue(finite(previous.maxDurationMs));
      const maxDurationMs = Math.max(...rows.map((r) => r.durationMs));
      const failures = rows.filter((r) => !r.ok).length;
      const latencyBreaches = rows.filter((r) => r.durationMs > r.limit).length;
      const certificates = rows.filter((r) => r.certificateExpiresAt !== null);
      const certificateWarnings = certificates.filter((r) => r.certificateExpiresAt - now <= warningDays * DAY).length;
      const regressionPercent = config.maxRegressionPercent ?? 25;
      requireValue(finite(regressionPercent));
      const regression = hasBaseline && maxDurationMs > previous.maxDurationMs * (1 + regressionPercent / 100);
      const messages = [];
      if (failures) messages.push("Synthetic response or journey step expectations failed.");
      if (latencyBreaches) messages.push("Synthetic duration exceeded the configured limit.");
      if (certificateWarnings) messages.push("TLS certificate expiry needs review.");
      if (regression) messages.push("Synthetic duration regressed against the last comparable run.");
      return result(messages.length ? "review" : "pass", messages, { comparison, policy, inventory, journeys: rows.length, steps: rows.reduce((n, r) => n + r.steps, 0), failures, maxDurationMs, latencyBreaches, certificateWarnings, certificatesChecked: certificates.length });
    } catch {
      return result("incomplete", ["Journey evidence is missing, unsafe, stale, malformed or unavailable."]);
    }
  };
}

export const checkJourneys = createJourneyChecker();

export async function checkPerformance({ config = {}, read, now = Date.now(), previous = null } = {}) {
  try {
    requireValue(object(config));
    requireValue(Object.keys(config).every((key) => ["maxAgeMs", "limits", "maxRegressionPercent", "expectedMetrics", "profile", "baselineRevision"].includes(key)));
    const policy = policyFingerprint(config);
    const data = await read("performance.json");
    fresh(data, now, config);
    requireValue(object(data.metrics) && Object.keys(data.metrics).length > 0 && Object.keys(data.metrics).length <= 100);
    const names = Object.keys(data.metrics).sort();
    requireValue(names.every((name) => /^[a-zA-Z][a-zA-Z0-9_]{0,63}$/.test(name) && finite(data.metrics[name])));
    if (config.expectedMetrics !== undefined) requireValue(stringList(config.expectedMetrics) && hash([...config.expectedMetrics].sort()) === hash(names));
    const limits = config.limits ?? {};
    requireValue(object(limits) && Object.entries(limits).every(([name, limit]) => names.includes(name) && finite(limit)));
    const maxRegressionPercent = config.maxRegressionPercent ?? 25;
    requireValue(finite(maxRegressionPercent));
    requireValue(data.profile === undefined || (typeof data.profile === "string" && data.profile.length <= 200));
    if (config.profile !== undefined) requireValue(typeof config.profile === "string" && config.profile.length <= 200 && data.profile === config.profile);
    const inventory = hash([names, data.profile ?? null]);
    const comparison = hash([policy, inventory]);
    const hasBaseline = comparable(previous, policy, inventory, comparison);
    const values = names.map((name) => data.metrics[name]);
    if (hasBaseline) requireValue(Array.isArray(previous.values) && previous.values.length === values.length && previous.values.every(finite));
    const absoluteBreaches = names.filter((name) => limits[name] !== undefined && data.metrics[name] > limits[name]).length;
    const relativeBreaches = hasBaseline ?
      values.filter((v, i) => finite(previous.values[i]) && v > previous.values[i] * (1 + maxRegressionPercent / 100)).length : 0;
    const messages = [];
    if (absoluteBreaches) messages.push("Performance metrics exceeded configured absolute limits.");
    if (relativeBreaches) messages.push("Performance metrics regressed against the last comparable run.");
    return result(messages.length ? "review" : "pass", messages, { comparison, policy, inventory, values, metricsChecked: values.length, absoluteBreaches, relativeBreaches });
  } catch {
    return result("incomplete", ["Performance evidence is missing, stale, malformed or incomplete."]);
  }
}
