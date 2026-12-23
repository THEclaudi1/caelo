// Summarize already collected evidence. No URL, filesystem, credentials or tool execution.
import { parseDocument } from "./pocket-json.js";
import { summarizeSarif } from "./pocket-sarif.js";

import { convertGithub } from "./pocket-github.js";
import { reviewControls, controlsTemplate } from "./pocket-controls.js";
import { summarizeNative } from "./pocket-import.js";
import { renderReview } from "./pocket-html.js";

const HELP = `Caelo Pocket | offline evidence review
  caelo pocket template --revision <full commit SHA>
  caelo pocket review --revision <full commit SHA> [--json] < evidence.json
  caelo pocket sarif [--json] < report.sarif
  caelo pocket import <tool> [--json] < report.json
  caelo pocket controls-template
  caelo pocket controls [--json] < controls.json
  caelo pocket bundle-template --revision <full commit SHA>
  caelo pocket bundle --revision <full commit SHA> [--json|--html] < bundle.json

Native JSON tools: caelo, semgrep, trivy, gitleaks, checkov, trufflehog.
Bundle combines revision evidence, GitHub exports, controls and native reports.

Reads one local JSON document from standard input (8 MiB maximum).
Use review for the original evidence packet or bundle for the expanded checklist.
No network requests. Does not run tests, inspect a target or authenticate evidence.
Exit 0 evidence passed, 1 review required, 2 incomplete evidence, 64 invalid usage.`;

const MAX_BYTES = 8 * 1024 * 1024;
const sha = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i;
const object = x => x !== null && typeof x === "object" && !Array.isArray(x);
const actions = {
  twoFactor: "Require organization-wide two-factor authentication. Check phishing resistance separately.",
  protectedBranch: "Protect the release branch and verify rule coverage and bypass permissions.",
  dependabotSecurityUpdates: "Enable Dependabot security updates and assign a reviewer for update requests.",
  branchReviews: "Require approval of pull requests on the protected branch.",
  codeOwners: "Require code owner review and confirm owner coverage.",
  statusChecks: "Require named CI checks before merge.",
  signedCommits: "Verify that signed commits are required on this branch.",
  secretScanning: "Check secret scanning coverage and rotate any confirmed exposed credentials.",
  pushProtection: "Verify secret scanning push protection for the repository.",
  readOnlyActions: "Set the default workflow token to read-only and review job-level exceptions.",
  pinnedActions: "Review third-party actions and pin them to full commit SHAs.",
  dependencyUpdates: "Check dependency alerts, update policy and review ownership.",
  appAccessReviewed: "Review installed app permissions and token access.",
  ownerRead: "Confirm the authorized owner can read the intended record in the application test.",
  tenantIsolation: "Check server-side tenant policy and rerun the isolation regression.",
  anonymousDenied: "Review the authentication guard and rerun the unauthenticated access test.",
  adminOnly: "Review the role check before permitting administrative actions.",
  toolApproval: "Require explicit approval before an agent makes a consequential change.",
  retrievalIsolation: "Verify that retrieval respects tenant and document access restrictions.",
  secretRedaction: "Verify redaction in model output and retained logs.",
  sourceReports: "Attach a completed CodeQL or Semgrep report.",
  secretReports: "Attach a completed Gitleaks or TruffleHog report.",
  supplyReports: "Attach a completed Trivy or Checkov report.",
  reports: "Review original reports in the trusted local environment. Resolve results or rerun incomplete tools.",
  revision: "Use evidence for the exact expected revision.",
  freshness: "Collect a new packet with a valid UTC timestamp within the past 24 hours.",
};
const groups = {
  github: ["twoFactor","protectedBranch","dependabotSecurityUpdates","branchReviews","codeOwners","statusChecks","signedCommits","secretScanning","pushProtection","readOnlyActions"],
  governance: ["pinnedActions","dependencyUpdates","appAccessReviewed"],
  application: ["ownerRead","tenantIsolation","anonymousDenied","adminOnly"],
  agent: ["toolApproval","retrievalIsolation","secretRedaction"],
};
const reportTypes = {
  sourceReports: ["codeql","semgrep"],
  secretReports: ["gitleaks","trufflehog"],
  supplyReports: ["trivy","checkov"],
};
export function evidenceTemplate(revision) {
  if (typeof revision !== "string" || !sha.test(revision)) throw new Error("Invalid revision");
  const packet = {schemaVersion:1, revision, recordedAt:null};
  for (const [group, names] of Object.entries(groups)) {
    const tests = group === "application" || group === "agent";
    packet[group] = Object.fromEntries(names.map(key => [key, tests ? {passed:0,failed:0,skipped:0} : "unknown"]));
  }
  return {...packet, reports:[]};
}
function aggregate(states) {
  return states.includes("fail") ? "fail" : states.length && states.every(s => s === "pass") ? "pass" : "partial";
}
function testStatus(value) {
  if (!object(value)) return "partial";
  const { passed, failed, skipped } = value;
  if (Number.isSafeInteger(failed) && failed > 0) return "fail";
  if (![passed,failed,skipped].every(n => Number.isSafeInteger(n) && n >= 0)) return "partial";
  return passed && !skipped ? "pass" : "partial";
}

export function reviewEvidence(input, expected, now = Date.now()) {
  if (!object(input) || input.schemaVersion !== 1 || typeof expected !== "string" || !sha.test(expected)) throw new Error("Invalid packet");
  const checks = [];
  const add = (id, status) => checks.push({id, status, ...(status === "pass" ? {} : { next: actions[id] })});
  const matches = typeof input.revision === "string" && input.revision.toLowerCase() === expected.toLowerCase();
  add("revision", matches ? "pass" : "partial");
  const at = typeof input.recordedAt === "string" ? Date.parse(input.recordedAt) : NaN;
  const fresh = Number.isFinite(at) && new Date(at).toISOString() === input.recordedAt && at <= now && now - at <= 86400000;
  add("freshness", fresh ? "pass" : "partial");
  // Never attribute results from an old or unrelated run to the requested revision.
  if (!matches || !fresh) return {status:"partial", checks, reports:[]};
  for (const [group, names] of Object.entries(groups)) {
    for (const name of names) {
      const value = object(input[group]) ? input[group][name] : undefined;
      const tests = group === "application" || group === "agent";
      add(name, tests ? testStatus(value) : (value === "pass" || value === "fail") ? value : "partial");
    }
  }
  const files = input.reports ?? [];
  const reports = reportList(files).map(file => {
    if (!Array.isArray(file?.runs) || file.runs.length > 100) return summarizeSarif(file);
    const runs = file.runs.filter(run => {
      const source = run?.versionControlProvenance;
      return Array.isArray(source) && source.length > 0 && source.length <= 100 &&
        source.every(s => typeof s?.revisionId === "string" && s.revisionId.toLowerCase() === expected.toLowerCase());
    });
    const summary = summarizeSarif({version:file.version, runs});
    if (runs.length !== file.runs.length) {
      summary.excludedRuns = file.runs.length - runs.length;
      if (summary.status !== "fail") summary.status = "partial";
    }
    return summary;
  });
  for (const [id, tools] of Object.entries(reportTypes)) {
    const matching = reports.filter(r => r.tools.some(t => tools.includes(t)));
    add(id, aggregate(matching.map(r => r.status)));
  }
  add("reports", aggregate(reports.map(r => r.status)));
  return {status:aggregate(checks.map(c => c.status)), checks, reports};
}

// Keep other evidence even if a section is invalid. A null placeholder
// becomes an explicit incomplete result without evaluating excess records.
function reportList(value) {
  if (!Array.isArray(value)) return [null];
  return value.length > 16 ? [...value.slice(0,16), null] : value;
}

const nativeTools = ["caelo","semgrep","trivy","gitleaks","checkov","trufflehog"];

export function bundleTemplate(revision) {
  return {
    schemaVersion: 1,
    evidence: evidenceTemplate(revision),
    githubExports: null,
    controls: controlsTemplate(),
    nativeReports: [],
  };
}

export function reviewBundle(input, expected, now = Date.now()) {
  if (!object(input) || input.schemaVersion !== 1 || !object(input.evidence)) throw new Error("Invalid bundle");
  const evidence = {...input.evidence};
  // An explicit export replaces all hand-entered GitHub statuses. Never fill
  // gaps in a partial export from a second, potentially outdated source.
  if (input.githubExports != null) {
    evidence.github = convertGithub(input.githubExports);
    const commit = input.githubExports?.branch?.commit?.sha;
    if (typeof commit !== "string" || commit.toLowerCase() !== expected.toLowerCase()) {
      evidence.github = convertGithub({});
    }
  }
  const base = reviewEvidence(evidence, expected, now);
  if (base.checks.length === 2) return base;
  const controls = reviewControls(input.controls === undefined ? controlsTemplate() : input.controls, now);
  const native = input.nativeReports === undefined ? [] : input.nativeReports;
  const extra = reportList(native).map(entry => {
    if (!object(entry) || !nativeTools.includes(entry.tool) ||
        typeof entry.revision !== "string" || entry.revision.toLowerCase() !== expected.toLowerCase()) {
      return {status:"partial", tools:[], runs:0, results:0};
    }
    return summarizeNative(entry.tool, entry.report);
  });
  const checks = [...base.checks, ...controls.checks];
  if (extra.length) {
    const status = aggregate(extra.map(r => r.status));
    checks.push({id:"nativeReports", status, next: "Review the original native reports privately. Confirm complete coverage for this revision."});
  }
  return {status:aggregate(checks.map(c => c.status)), checks, reports:[...base.reports,...extra]};
}

async function readPacket(stream) {
  const chunks = [];
  let length = 0;
  for await (const chunk of stream) {
    length += chunk.length;
    if (length > MAX_BYTES) throw new Error("Oversize");
    chunks.push(chunk);
  }
  return parseDocument(Buffer.concat(chunks));
}

export async function runPocketReview(args) {
  if (args.length === 0 || (args.length === 1 && ["--help","-h"].includes(args[0]))) {
    console.log(HELP);
    return 0;
  }
  const format = ["--json","--html"].includes(args.at(-1)) ? args.at(-1) : "text";
  const [mode, flag, revision, ...extra] = format === "text" ? args : args.slice(0,-1);
  const withRevision = flag === "--revision" && sha.test(revision) && !extra.length;
  if (format !== "--html") {
    if (["template","bundle-template"].includes(mode) && withRevision) {
      const template = mode === "template" ? evidenceTemplate : bundleTemplate;
      console.log(JSON.stringify(template(revision), null, 2));
      return 0;
    }
    if (mode === "controls-template" && flag === undefined) {
      console.log(JSON.stringify(controlsTemplate(), null, 2));
      return 0;
    }
  }
  const modes = {
    review: ["supplied evidence", withRevision, data => reviewEvidence(data,revision)],
    bundle: ["combined evidence", withRevision, data => reviewBundle(data,revision)],
    sarif: ["single SARIF report", flag === undefined, summarizeSarif],
    controls: ["defensive controls", flag === undefined, reviewControls],
    import: ["single native report", nativeTools.includes(flag) && revision === undefined, data => summarizeNative(flag,data)],
  };
  if (!Object.hasOwn(modes, mode) || !modes[mode][1] || process.stdin.isTTY ||
      (format === "--html" && mode !== "bundle")) {
    console.error(HELP);
    return 64;
  }
  const [scope,,evaluate] = modes[mode];
  let report;
  try {
    report = evaluate(await readPacket(process.stdin));
  } catch {
    report = {status:"partial", error:"Missing, invalid or oversized evidence. Supply one supported JSON document."};
  }
  const output = {schemaVersion:1, scope, offline:true, ...report};
  if (format === "--html") console.log(renderReview(output, revision));
  else if (format === "--json") console.log(JSON.stringify(output));
  else {
    console.log("Caelo Pocket | " + scope + " | " + report.status.toUpperCase());
    if (report.error) console.log(report.error);
    if (report.checks) {
      const passed = report.checks.filter(c => c.status === "pass").length;
      console.log(passed + " of " + report.checks.length + " evidence checks passed.");
      for (const c of report.checks) if (c.next) console.log(c.status + " | " + c.id + " | " + c.next);
    }
    for (const row of report.reports ?? []) {
      if (row.excludedRuns) console.log("Excluded SARIF runs without matching revision evidence: " + row.excludedRuns);
    }
    if (report.tools) console.log(report.runs + " runs | " + report.results + " results | " + report.tools.join(", "));
    console.log("Offline review only. No target was tested. Evidence origin and coverage require independent verification.");
  }
  return {pass:0,fail:1,partial:2}[report.status] ?? 2;
}
