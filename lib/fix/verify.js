// Checks repairs that someone else made, such as a coding agent. Reads the project and never writes to it.
import { scanDir, score } from "../scan.js";
import { clean } from "../rules.js";
import { isKnownRule, isSelectable, limitOf, matchFindings, unprovenReason } from "./compare.js";
import { findKeys } from "./keys.js";
import { fail, openProject, projectRoot } from "./project.js";
import { loadPlan, openState, readSalt } from "./state.js";

const MAX_LIST = 2000;
const brief = (f) => ({ ruleId: clean(f.ruleId, 100), file: clean(f.file), ...(Number.isSafeInteger(f.line) && { line: f.line }) });

function checkList(findings) {
  if (!Array.isArray(findings) || !findings.length || findings.length > MAX_LIST || !findings.every((f) => f && typeof f.ruleId === "string" && typeof f.file === "string"))
    fail(`Pass the identifier of an earlier plan, or a list of 1 to ${MAX_LIST} findings that each have a ruleId and a file.`);
  return findings.map((f) => ({ ...brief(f), ...(typeof f.value === "string" && { value: f.value }) }));
}

/** Rules that are off by default run again when an earlier finding came from one of them. */
function selection(findings) {
  const extra = [...new Set(findings.map((f) => f.ruleId).filter(isSelectable))];
  if (!extra.length) return undefined;
  const env = (process.env.CAELO_CANDIDATE_RULES || "").trim();
  return /^(?:1|true|all)$/.test(env) ? "all" : [...env.split(",").filter((s) => s && s !== "0"), ...extra];
}

/**
 * Compares the project with an earlier plan (`planId`, from buildPlan) or an earlier list of findings. It never says
 * that something is fixed. `keysNotFound` lists keys that a search of the whole project did not find, `noLongerDetected`
 * lists every other finding that is gone, each with the reason why that is not proof.
 * `nothingDetected` is true when the scan is complete, no earlier finding is left or in doubt, and nothing is new.
 */
export function verifyFixes(target, { planId, findings, dir } = {}) {
  const root = projectRoot(target);
  let before;
  let salt;
  if (planId !== undefined) {
    const state = openState(root, dir);
    const saved = loadPlan(state, String(planId));
    if (saved.project !== state.key) fail("This plan belongs to a different project.");
    before = saved.findings;
    salt = readSalt(state);
  } else before = checkList(findings);

  const scan = scanDir(root, { candidates: selection(before) });
  const complete = scan.status === "completed";
  const { kept, gone, fresh } = matchFindings(before, scan.findings);
  const project = openProject(root);
  const { found, skipped } = complete && salt ? findKeys(project, gone.flatMap((f) => f.keys ?? []), salt) : { found: new Map(), skipped: [] };
  const keysNotFound = [];
  const noLongerDetected = [];
  const unproven = [];
  for (const f of gone) {
    const places = [...new Set((f.keys ?? []).flatMap((k) => found.get(k.hash) ?? []))];
    const doubt = !complete ? "The scan is incomplete, so a missing finding means nothing."
      : places.length ? `The same key is still in ${places.slice(0, 5).join(", ")}${places.length > 5 ? ` and ${places.length - 5} more files` : ""}, as it was, in parts or encoded.`
      : unprovenReason(project, f, scan.findings)
      ?? (f.keys?.length && skipped.length ? `Caelo could not search every file for this key, for example ${skipped.slice(0, 3).join(", ")}.` : null);
    if (doubt) unproven.push({ ...brief(f), reason: doubt });
    else if (f.keys?.length) keysNotFound.push({ ...brief(f), reason: "The key was not found in any file of the project, except env files that git ignores. Packages, caches, binary files and large files were searched for the plain key only. Git history and archives were not searched." });
    else noLongerDetected.push({ ...brief(f), reason: limitOf(f.ruleId) });
  }
  const open = (f) => ({ ...brief(f), title: f.title, severity: f.severity, fix: f.fix });
  const exposed = before.some((f) => /^(?:secrets|env)\./.test(f.ruleId) && isKnownRule(f.ruleId));
  return {
    nothingDetected: complete && !kept.length && !unproven.length && !fresh.length,
    status: scan.status,
    coverage: scan.coverage.gaps,
    score: complete && scan.examined > 0 ? score(scan.findings) : null,
    keysNotFound, noLongerDetected, remaining: kept.map(open), unproven, new: fresh.map(open),
    manual: [
      ...(exposed ? ["A key that was exposed stays exposed until you revoke it at its provider. No edit changes that."] : []),
      "No longer detected is not the same as fixed. This check covers known patterns only. Run your own tests too: a repair can pass here and still change how the app behaves.",
    ],
  };
}
