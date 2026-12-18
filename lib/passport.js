// Caelo Passport v1. Only a signed summary leaves the local state directory.
// A matching signature says who holds the key, not whether a claim is true.
import { createHash, createPublicKey, sign, verify } from "node:crypto";
import { toJson } from "./report.js";
import { VERSION } from "./version.js";

const FORMAT = "caelo-passport/v1";
const count = n => Number.isSafeInteger(n) && n >= 0;
const nullable = (x, predicate) => x === null || predicate(x);
const instant = s => typeof s === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(s)
  && Number.isFinite(Date.parse(s)) && new Date(s).toISOString() === s;
export const label = s => typeof s === "string" && /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/.test(s) && s.trim() === s;
function check(valid) {
  if (!valid) throw new Error("Invalid Passport or evidence.");
}
function fields(value, names) {
  const keys = names.split(" ");
  check(value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).length === keys.length
    && keys.every(k => Object.hasOwn(value, k)));
}
function windowFields(w) {
  fields(w, "from to billedUsd successfulTasks qualityPct retries cacheHits gapUsd");
  check(instant(w.from) && instant(w.to) && w.from < w.to);
  const amount = n => Number.isFinite(n) && Math.abs(n) <= Number.MAX_SAFE_INTEGER;
  check(nullable(w.billedUsd, n => amount(n) && n >= 0) && nullable(w.gapUsd, amount));
  check(nullable(w.qualityPct, n => Number.isFinite(n) && n >= 0 && n <= 100));
  check([w.successfulTasks, w.retries, w.cacheHits].every(n => nullable(n, count)));
}
function validateSummary(kind, s) {
  check(instant(s?.at));
  if (kind === "economics") {
    fields(s, "at currency before after");
    check(s.currency === "USD");
    windowFields(s.before);
    windowFields(s.after);
    check(s.before.to <= s.after.from);
  } else if (kind === "guard") {
    fields(s, "at comparison introduced critical assigned");
    check(["complete", "partial", "unavailable"].includes(s.comparison));
    check([s.introduced,s.critical,s.assigned].every(n => nullable(n, count)));
    check(s.introduced === null ? s.critical === null && s.assigned === null
      : s.critical <= s.introduced && s.assigned <= s.introduced);
    if (s.comparison === "complete") check(count(s.introduced) && count(s.critical));
  } else {
    check(kind === "repair");
    fields(s, "at outcome changedFiles remaining manual");
    check(["applied", "rolled-back", "undone"].includes(s.outcome) && count(s.changedFiles)
      && nullable(s.remaining, count) && nullable(s.manual, count));
  }
  return s;
}
export function validateEvidence(kind, data) {
  check(data?.format === "caelo-" + kind + "/v1");
  if (data.demonstration !== undefined && data.demonstration !== false)
    throw Object.assign(new Error("Demonstration evidence cannot be attached to a Passport."), {passport:true});
  const summary = validateSummary(kind, data.summary);
  if (kind === "economics") {
    check(data.comparable === true && data.quality === "passed");
    for (const period of ["before", "after"]) {
      const window = summary[period];
      check(window.successfulTasks > 0 && window.qualityPct !== null && window.billedUsd !== null);
      check(Object.entries(window).every(([k, v]) => data[period]?.[k] === v));
    }
  }
  return summary;
}

// Use the same score as the CLI. Even a 0-finding partial run is ungraded.
export function snapshot(scan, { at = new Date().toISOString(), release = null, guard = null, repair = null, economics = null } = {}) {
  const { examined, skipped, counts, score } = toJson(scan);
  const status = scan.truncated || scan.status === "partial" ? "partial" : examined ? "completed" : "empty";
  counts.info = scan.findings.filter(f => f.severity === "info").length;
  return { at, version: VERSION, release, status, examined, skipped, counts, score, guard, repair, economics };
}
export function validatePayload(payload) {
  fields(payload, "project entries");
  check(label(payload.project) && Array.isArray(payload.entries) && payload.entries.length > 0 && payload.entries.length <= 120);
  let last = "";
  for (const e of payload.entries) {
    fields(e, "at version release status examined skipped counts score guard repair economics");
    check(instant(e.at) && e.at > last && nullable(e.release, label));
    last = e.at;
    check(typeof e.version === "string" && /^\d{1,5}\.\d{1,5}\.\d{1,5}$/.test(e.version));
    check(count(e.examined) && count(e.skipped) && ["completed","empty","partial"].includes(e.status));
    check(e.status === "completed" ? e.examined > 0 && count(e.score) && e.score <= 100 : e.score === null);
    if (e.status === "empty") check(e.examined === 0);
    fields(e.counts, "critical high medium low info");
    check(Object.values(e.counts).every(count));
    for (const kind of ["guard","repair","economics"]) if (e[kind] !== null) validateSummary(kind, e[kind]);
  }
}
const message = payload => Buffer.from(FORMAT + "\n" + JSON.stringify(payload));
export function signPassport(payload, key) {
  validatePayload(payload);
  check(key.asymmetricKeyType === "ed25519");
  const publicKey = createPublicKey(key).export({ type:"spki", format:"der" }).toString("base64url");
  return { format: FORMAT, publicKey, signature: sign(null, message(payload), key).toString("base64url"), payload };
}
function bytes(value, length) {
  check(typeof value === "string" && value.length < 128);
  const raw = Buffer.from(value, "base64url");
  check(raw.length === length && raw.toString("base64url") === value);
  return raw;
}
export function verifyPassport(file, expected) {
  fields(file, "format publicKey signature payload");
  check(file.format === FORMAT);
  validatePayload(file.payload);
  const raw = bytes(file.publicKey, 44);
  const key = createPublicKey({key: raw, type:"spki", format:"der"});
  check(key.asymmetricKeyType === "ed25519" && verify(null, message(file.payload), key, bytes(file.signature,64)));
  const fingerprint = createHash("sha256").update(raw).digest("hex");
  check(expected === undefined || fingerprint === expected);
  return fingerprint;
}

// UTC calendar month, limited to observations actually in this signed file.
export function monthReport(file,month) {
  const fingerprint=verifyPassport(file);
  check(typeof month==="string" && /^\d{4}-(0[1-9]|1[012])$/.test(month));
  const entries=file.payload.entries.filter(e=>e.at.slice(0,7)===month);
  if (!entries.length) throw Object.assign(new Error("No recorded releases in this month."),{passport:true});
  const first=entries[0], latest=entries.at(-1);
  const incomplete=entries.filter(e=>e.status!=="completed").length;
  const comparable=entries.length>1 && !incomplete && entries.every(e=>e.version===first.version);
  return {project:file.payload.project,month,fingerprint,observations:entries.length,incomplete,
    firstAt:first.at,latest,
    change:comparable ? {examined:latest.examined-first.examined,score:latest.score-first.score,
      critical:latest.counts.critical-first.counts.critical,high:latest.counts.high-first.counts.high} : null,
    scope:"Selected records only. Changes compare first and last observations and cannot establish repairs or continuous coverage."};
}

// Deliberately local, opt-in only. Latest entry per key wins, including partial scans.
export function benchmark(files) {
  const projects = new Map();
  for (const file of files) {
    const id = verifyPassport(file);
    const entry = file.payload.entries.at(-1);
    const previous = projects.get(id);
    if (previous?.at === entry.at) check(JSON.stringify(previous) === JSON.stringify(entry));
    if (!previous || previous.at < entry.at) projects.set(id, entry);
  }
  const rows = [...projects.values()].filter(e => e.status === "completed" && e.version === VERSION);
  if (rows.length < 5) throw new Error("A local benchmark needs five distinct complete projects on this version.");
  const median = values => {
    values.sort((a,b)=>a-b);
    const i=Math.floor(values.length/2);
    return values.length%2 ? values[i] : (values[i-1]+values[i])/2;
  };
  return {
    version: VERSION, projects: rows.length, excludedOrDuplicate: files.length - rows.length,
    medianScore: median(rows.map(e=>e.score)),
    medianFilesExamined: median(rows.map(e=>e.examined)),
    criticalProjects: rows.filter(e=>e.counts.critical > 0).length,
    scope: "Local selection of self-signed project records. No population ranking or assurance."
  };
}
