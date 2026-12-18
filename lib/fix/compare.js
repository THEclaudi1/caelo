// Compares two scans and decides what may be said about a finding that disappeared.
import { ACCOUNTING_RULES } from "../accounting.js";
import { CANDIDATE_RULES, DEFAULT_RULES } from "../candidate-rules.js";
import { notAProduct } from "../project-kind.js";
import { RECALL_RULES } from "../recall-rules.js";
import { envStatus, isEnvFile, readEnv, scanContent, secretFileContext } from "../rules.js";

// One finding stands for the whole project and is shown at the first place that has the problem, so it can
// move to another file without being a new problem.
const PROJECT_WIDE = new Set(["ai-spend.no-rate-limit", "ai-spend.no-usage-cap", "ai-spend.no-prompt-cache"]);
export const groupOf = (f) => (PROJECT_WIDE.has(f.ruleId) ? f.ruleId : f.ruleId === "browser.public-secret-name" ? `${f.ruleId}|${f.value}` : `${f.ruleId}|${f.file}`);

const SELECTABLE = new Set([...CANDIDATE_RULES, ...RECALL_RULES, ...ACCOUNTING_RULES]);
const ALWAYS_ON = new Set([...DEFAULT_RULES, "env.committed", "env.not-ignored", "supabase.rls-not-enabled", "ai-spend.no-prompt-cache"]);
export const isSelectable = (id) => SELECTABLE.has(id);
export const isKnownRule = (id) => SELECTABLE.has(id) || ALWAYS_ON.has(id) || /^secrets\.[a-z-]+$/.test(id);

/**
 * Pairs the findings of two scans. A line number is only a hint: a finding that moved is the same finding.
 * lineNow(finding) is the line where an old finding should be now. Returns { kept, gone, fresh, pairs: old finding -> new }.
 */
export function matchFindings(before, after, lineNow = (f) => f.line) {
  const groups = new Map();
  const group = (f) => {
    const key = groupOf(f);
    if (!groups.has(key)) groups.set(key, { old: [], now: [] });
    return groups.get(key);
  };
  for (const f of before) group(f).old.push(f);
  for (const f of after) group(f).now.push(f);
  const out = { kept: [], gone: [], fresh: [], pairs: new Map() };
  for (const g of groups.values()) {
    // Exact place and value first, then place, then value, then any of the same rule and file.
    for (const key of [(f, line) => `${line}|${f.value}`, (f, line) => line, (f) => f.value ?? "", () => ""]) {
      const open = new Map();
      for (const f of g.now) { const k = key(f, f.line); if (!open.has(k)) open.set(k, []); open.get(k).push(f); }
      const used = new Set();
      g.old = g.old.filter((f) => {
        const hit = open.get(key(f, lineNow(f)))?.shift();
        if (!hit) return true;
        used.add(hit);
        out.kept.push(hit);
        out.pairs.set(f, hit);
        return false;
      });
      g.now = g.now.filter((f) => !used.has(f));
    }
    for (const f of g.old) out.gone.push(f);
    for (const f of g.now) out.fresh.push(f);
  }
  return out;
}

/** Why "no longer detected" is not proof for this rule, in one sentence for the user. */
export function limitOf(ruleId) {
  if (/^(?:supabase|firebase)\./.test(ruleId)) return "Caelo reads files only. It cannot see whether this rule was applied to your live database, or whether it is strict enough. Check it there.";
  if (/rate-limit|usage-cap/.test(ruleId)) return "Caelo saw code that looks like a limit. It does not check that your routes use it. Test the limit with real requests.";
  if (/timeout/.test(ruleId)) return "Caelo saw a timeout near the call. It does not check that the call uses it. Test it with a slow response.";
  if (ruleId.startsWith("env.")) return "Caelo read the ignore rules and git's list of files. Earlier commits, other copies and uploaded folders were not checked.";
  if (ruleId.startsWith("secrets.")) return "Caelo did not look for this key elsewhere in the project. Pass the plan_id of a plan made before the repair to search for it.";
  return "The pattern is no longer there. Caelo did not run the app, so this does not show that the problem is gone.";
}

/**
 * Why the disappearance of a finding from a complete scan means nothing, or null when Caelo may say "no longer detected".
 * `project` is a fresh openProject() of the folder as it is now, and `reported` the findings of that scan.
 */
export function unprovenReason(project, f, reported) {
  if (!isKnownRule(f.ruleId)) return "Caelo has no check with this name, so nothing was checked.";
  if (!project.exists(f.file)) return "The file is gone. Deleting or moving a file does not show that the problem is fixed.";
  const text = project.scannedText(f.file);
  if (text === null) return "The scanner can no longer read this file as ordinary text.";
  if (!text.trim()) return "The file was emptied. That does not show that the problem is fixed.";

  const env = isEnvFile(f.file);
  // An untracked, ignored env file is where secrets belong.
  if (env && envStatus({ tracked: project.tracked(f.file), ignored: project.ignored(f.file) }) === "local") return null;
  if (f.ruleId.startsWith("env.")) return readEnv(text).secretNames.length ? "The file still holds secret-looking values, and git does not ignore it." : null;
  if (f.ruleId.startsWith("secrets.")) {
    const kind = f.ruleId.slice("secrets.".length);
    // Another key of the same kind that the scan still reports is its own finding, not a disguise of this one.
    const listed = reported.some((x) => x.ruleId === f.ruleId && x.file === f.file);
    const disguised = scanContent(f.file, text).some((x) => (x.ruleId === f.ruleId && !listed) || (x.ruleId.startsWith("secrets.") && x.provider === kind) || (x.ruleId === "secrets.public-key" && kind === "google-api"));
    return disguised ? "A key of this kind is still in the file. Caelo now reads it as test, example or public data." : null;
  }
  if (f.ruleId.startsWith("supabase.") && /\bnot\s+meant\s+to\s+be\s+run\b|\bfor\s+context\s+only\b/i.test(text)) return "The SQL file is now marked as not meant to be run, so it was not checked.";
  if (secretFileContext(f.file, text) === "test code") return "The file now looks like test code, so it was not checked.";
  if (notAProduct(f, project.kind())) return "Caelo now reads this code as a lesson, an archive or a local tool, so it was not checked.";
  return null;
}
