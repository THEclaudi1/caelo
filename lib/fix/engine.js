// The engine behind caelo --fix. It turns fixer proposals into one numbered plan, applies the chosen part as
// all or nothing, checks the result with a complete rescan, and can put every byte back. The contract is in
// docs/fix-all.md. Everything here is synchronous: no other code of this process runs between a check and a write.
import { git } from "../quick-fix.js";
import { clean, isEnvFile } from "../rules.js";
import { scanDir, score } from "../scan.js";
import { placeChanges, recordOf } from "./purchase.js";
import { groupOf, matchFindings, unprovenReason } from "./compare.js";
import { createMask, unifiedDiff } from "./display.js";
import { findKeys, keyMarks } from "./keys.js";
import { MAX_FILE, decode, encode, fail, isIgnoreFile, isScanned, locate, openProject, projectRoot, readFile } from "./project.js";
import { boughtDigest, checkWritable, finishApply, loadOffer, offerDigests, openState, readSalt, restore, saveOffer, savePlan, setBought, sha, unfinished, withLock, writeChanges } from "./state.js";

const TIERS = ["safe", "review", "manual"];
const MAX_FINDINGS = 2000; // a hostile folder can hold any number; the rest stay in the ordinary report
// Limits on the work for one plan, in characters handled. They count text and not time, so the same project
// always gives the same plan. A finding over the limit stays open, and the next run can reach it.
const MAX_PROPOSE = 150_000_000;
const MAX_MASK = 4_000_000_000;
const budget = (left) => (cost) => cost <= left && ((left -= cost), true);

// ---- Proposals -----------------------------------------------------------------------------------
const isCount = (n) => Number.isSafeInteger(n) && n >= 0;
const parses = (text) => { try { JSON.parse(text); return true; } catch { return false; } };

/** A checked copy of one edit with the line endings of its file, or null when it must not be made. */
function checkEdit(project, edit) {
  if (!edit || typeof edit.file !== "string" || typeof edit.text !== "string" || !edit.text.length && edit.create) return null;
  const { file } = edit;
  const place = locate(project.root, file);
  if (!place || place.nested || !isScanned(file)) return null;
  if (edit.create) return edit.create === true && !project.exists(file) ? { file, create: true, start: 0, end: 0, text: edit.text } : null;
  const now = project.file(file);
  const { start, end } = edit;
  if (typeof now?.text !== "string" || now.readOnly || !isCount(start) || !isCount(end) || start > end || end > now.text.length) return null;
  for (const at of [start, end]) if (now.text[at - 1] === "\r" && now.text[at] === "\n") return null;
  let { text } = edit;
  const crlf = now.text.includes("\r\n");
  if (crlf && !/(?:^|[^\r])\n/.test(now.text)) text = text.replace(/\r?\n/g, "\r\n");
  else if (!crlf && now.text.includes("\n")) text = text.replace(/\r\n/g, "\n");
  return now.text.slice(start, end) === text ? null : { file, start, end, text };
}

const wholeLines = (e) => /\n$/.test(e.text);
function conflicts(project, a, b) {
  if (a.file.toLowerCase() !== b.file.toLowerCase()) return false;
  if (a.file === b.file && a.start === b.start && a.end === b.end && a.text === b.text) return false;
  if (a.create || b.create) return !(a.file === b.file && isIgnoreFile(a.file) && wholeLines(a) && wholeLines(b));
  if (a.start === a.end && b.start === b.end && a.start === b.start) {
    // Two insertions at one point have a safe order only when both add whole lines between lines.
    const text = project.read(a.file);
    const between = (e) => wholeLines(e) && (a.start === 0 || text[a.start - 1] === "\n" || (isIgnoreFile(a.file) && a.start === text.length && /^\r?\n/.test(e.text)));
    return !(between(a) && between(b));
  }
  return a.start < b.end && b.start < a.end;
}

/** Per file: sorted edits with duplicates removed and additions at one point joined, and the resulting text. */
function render(project, edits) {
  const files = new Map();
  for (const e of edits) files.set(e.file, [...(files.get(e.file) || []), e]);
  return [...files].map(([file, list]) => {
    const now = list[0].create ? null : project.file(file);
    const before = now ? now.text : null;
    const merged = [];
    for (const e of [...list].sort((a, b) => a.start - b.start || a.end - b.end)) {
      const last = merged.at(-1);
      if (last && last.start === e.start && last.end === e.end) {
        if (!last.parts.includes(e.text)) {
          last.parts.push(e.text);
          last.text += last.text.endsWith("\n") ? e.text.replace(/^\r?\n/, "") : e.text;
        }
      } else merged.push({ ...e, parts: [e.text] });
    }
    let after = "";
    let at = 0;
    for (const e of merged) { after += (before ?? "").slice(at, e.start) + e.text; at = e.end; }
    after += (before ?? "").slice(at);
    const encoding = now?.encoding ?? "utf8";
    const next = encode(after, encoding);
    const back = decode(next);
    const ok = next.length <= MAX_FILE && back?.text === after && back.encoding === encoding &&
      !(file.endsWith(".json") && (before === null || parses(before)) && !parses(after));
    return { file, now, before, after, next, edits: merged, ok };
  });
}

/** Ignore rules added for an env file that git does not track. Nothing else is applied without being named. */
const isSafe = (project, p) => p.edits.every((e) => isIgnoreFile(e.file) && e.start === e.end) &&
  // A key inside the untracked env file is settled by the same ignore rule.
  p.findings.every((f) => (f.ruleId === "env.not-ignored" || (f.ruleId.startsWith("secrets.") && isEnvFile(f.file))) && project.tracked(f.file) === false);

const strings = (v) => (Array.isArray(v) ? v.filter((s) => typeof s === "string" && s.trim()) : []);

function propose(project, ctx, fixers, finding, afford) {
  const size = (file) => project.file(file)?.text?.length ?? 0;
  if (!afford(size(finding.file))) return null;
  let steps = null;
  for (const fixer of fixers) {
    if (!fixer.rules.includes(finding.ruleId)) continue;
    let p;
    try { p = fixer.propose(ctx, finding); } catch { continue; } // the finding stays open; its text may hold a secret
    if (!p || !TIERS.includes(p.tier) || typeof p.title !== "string" || typeof p.why !== "string" || !Array.isArray(p.edits ?? [])) continue;
    const base = { id: String(fixer.id), tier: p.tier, title: p.title, why: p.why, secrets: strings(p.secrets), manual: strings(p.manual), findings: [finding] };
    if (p.tier === "manual") {
      if (!p.edits?.length && base.manual.length) steps ??= { ...base, edits: [] };
      continue;
    }
    if (!afford((p.edits ?? []).reduce((n, e) => n + (typeof e?.file === "string" ? size(e.file) : 0), 0))) continue;
    const edits = (p.edits ?? []).map((e) => checkEdit(project, e));
    if (!edits.length || edits.includes(null) || edits.some((a, i) => edits.some((b, j) => j < i && conflicts(project, a, b)))) continue;
    if (render(project, edits).every((r) => r.ok)) return { ...base, edits };
  }
  return steps;
}

/** The open changes of a bought plan, with their own numbers and the findings they settle now. */
function boughtChanges(project, scan, record) {
  const placed = record ? placeChanges(project, record) : [];
  const open = placed.filter((p) => p.edits && !p.done && !p.blocked);
  const owner = new Map(open.flatMap((p) => p.findings.map((f) => [f, p])));
  const { pairs } = matchFindings([...owner.keys()], scan.findings, (f) => owner.get(f).lineNow(f));
  for (const p of open) {
    p.findings = p.findings.map((f) => pairs.get(f)).filter(Boolean);
    const edits = p.edits.map((e) => checkEdit(project, e));
    if (!p.findings.length) p.done = true;
    else if (edits.includes(null) || !render(project, edits).every((r) => r.ok)) Object.assign(p, { blocked: "A file of this change cannot be edited safely now, for example because it is read-only.", help: "Make the file writable and apply again, or make the change by hand." });
    else Object.assign(p, { edits, bought: true });
  }
  // A change that cannot be placed matters only while a finding it could settle is still there.
  const groups = new Set(scan.findings.map(groupOf));
  for (const p of placed) if (p.blocked && !p.findings.some((f) => groups.has(groupOf(f)))) Object.assign(p, { blocked: undefined, done: true });
  return { items: open.filter((p) => p.bought), done: placed.filter((p) => p.done), blocked: placed.filter((p) => p.blocked), last: Math.max(0, ...placed.map((p) => p.n)) };
}

/**
 * The plan with its raw edits. Stays inside this process. `diffs: false` is enough to count the changes.
 * With `record`, the changes of that bought plan come first and keep their numbers.
 */
function draftPlan(root, fixers, scan = scanDir(root), { diffs: wantDiffs = true, record = null } = {}) {
  const project = openProject(root);
  const mine = boughtChanges(project, scan, record);
  const held = new Set(mine.items.flatMap((p) => p.findings));
  const { read, exists, files, tracked, ignored } = project;
  const ctx = Object.freeze({ root, findings: scan.findings, read, exists, files, tracked, ignored });
  const unfixed = [];
  const proposals = new Map();
  const affordProposal = budget(MAX_PROPOSE);
  for (const [i, finding] of scan.findings.entries()) {
    const p = i < MAX_FINDINGS ? propose(project, ctx, fixers, finding, affordProposal) : null;
    if (!p) { if (!held.has(finding)) unfixed.push(finding); continue; }
    // One edit, or one set of steps, can answer several findings.
    const key = p.edits.length ? JSON.stringify(p.edits.map((e) => [e.file, e.start, e.end, e.text]).sort()) : JSON.stringify([finding.ruleId, p.title, p.manual]);
    const same = proposals.get(key);
    if (!same) { proposals.set(key, p); continue; }
    same.findings.push(finding);
    for (const field of ["secrets", "manual"]) same[field] = [...new Set([...same[field], ...p[field]])];
    if (p.tier === "review") same.tier = "review";
  }
  // A bought change settles its findings. A new draft that also covers them waits until it is applied.
  const drafts = [...proposals.values()].filter((p) => !p.findings.every((f) => held.has(f)));
  const all = [...mine.items, ...drafts];
  for (const p of all) if (p.tier === "safe" && !isSafe(project, p)) p.tier = "review";
  all.sort((a, b) => Boolean(b.bought) - Boolean(a.bought) || TIERS.indexOf(a.tier) - TIERS.indexOf(b.tier));

  const mask = createMask(all.flatMap((p) => p.secrets));
  const affordMask = budget(MAX_MASK);
  const items = [];
  const later = [];
  const taken = [];
  let last = mine.last;
  for (const p of all) {
    if ((!p.bought && p.findings.some((f) => held.has(f))) || p.edits.some((e) => taken.some((t) => conflicts(project, t, e)))) { later.push(p); continue; }
    const diffs = wantDiffs ? render(project, p.edits).map((r) => (affordMask(r.after.length * mask.cost) ? unifiedDiff(r.file, r.before, r.after, r.edits, mask) : null)) : [];
    if (diffs.includes(null)) { unfixed.push(...p.findings); continue; } // a change nobody can read is not offered
    for (const e of p.edits) taken.push(e);
    items.push({ ...p, n: p.bought ? p.n : ++last, diff: diffs.join("\n") });
  }
  return { root, scan, project, mask, items, later, unfixed, done: mine.done, blocked: mine.blocked };
}

const place = (f) => ({ ruleId: f.ruleId, file: f.file, line: f.line });
const scanEvidence = (scan) => ({ status: scan.status, findings: scan.findings.length, examined: scan.examined, gaps: Object.values(scan.coverage.gaps).reduce((a, n) => a + n, 0) });
const scoreOf = (scan) => (scan.status === "completed" && scan.examined > 0 ? score(scan.findings) : null);

/** The plan as everyone outside this file sees it: masked, safe to print, no edits. */
function publish(draft, salt, folderId) {
  const say = (text, max = 1000) => clean(draft.mask(text), max);
  const { scan } = draft;
  const items = draft.items.map((p) => ({ n: p.n, id: clean(p.id), ...place(p.findings[0]), tier: p.tier, title: say(p.title), why: say(p.why), diff: p.diff,
    manual: p.manual.map((s) => say(s)), findings: p.findings.map(place), ...(p.bought && { bought: true }) }));
  let digest = null;
  let id = null;
  if (salt) {
    draft.record = recordOf(draft, salt, folderId);
    digest = sha(draft.record);
    id = sha(JSON.stringify([salt, digest, scan.status, scan.findings])).slice(0, 32);
  }
  const counts = Object.fromEntries(["critical", "high", "medium", "low"].map((s) => [s, scan.findings.filter((f) => f.severity === s).length]));
  return { id, digest, status: scan.status, score: scoreOf(scan), counts, items,
    later: draft.later.map((p) => ({ ...place(p.findings[0]), title: say(p.title) })),
    unfixed: draft.unfixed.map((f) => ({ ...place(f), title: f.title, fix: f.fix })),
    ...(draft.blocked.length && { blocked: draft.blocked.map((p) => ({ n: p.n, title: say(p.title), reason: p.blocked, help: p.help })) }) };
}

/** Every step that stays with the user. `open` limits the steps of findings without a fix to those still found. */
function manualSteps(plan, open = plan.unfixed) {
  const steps = new Set(plan.items.flatMap((i) => i.manual));
  const byFix = new Map();
  for (const f of open) byFix.set(f.fix, [...(byFix.get(f.fix) || []), `${f.file}${f.line ? `:${f.line}` : ""}`]);
  for (const [fix, at] of byFix) steps.add(`${at.slice(0, 3).join(", ")}${at.length > 3 ? ` and ${at.length - 3} more` : ""}: ${fix}`);
  if ([...plan.items.flatMap((i) => i.findings), ...plan.unfixed].some((f) => /^(?:secrets|env)\./.test(f.ruleId)))
    steps.add("A key that was exposed stays exposed until you revoke it at its provider. No edit changes that.");
  return [...steps];
}

/**
 * Scans and plans. Writes nothing to the project. `dir` is the private state folder; `save: false` skips it,
 * and then the plan has no digest and no id. `offer: true` also keeps the exact changes, so that a grant bought
 * for this plan covers them later.
 */
export function buildPlan(target, { fixers = [], dir, save = true, offer = false } = {}) {
  const root = projectRoot(target);
  let state = null;
  let note;
  if (save) {
    // A read-only container has no private folder. The preview still works there.
    try { state = openState(root, dir); } catch (error) { note = `This plan cannot be applied or used by its identifier. ${error.fix ? error.message : "Caelo's private folder is unavailable."}`; }
  }
  if (state && unfinished(state))
    fail("An earlier apply or undo is still running or was interrupted. If nothing is running, put your files back with caelo --fix <path> --undo.");
  const draft = draftPlan(root, fixers, undefined, { record: state && boughtRecord(state) });
  const salt = state && readSalt(state);
  const plan = publish(draft, salt, state?.folderId);
  if (state) savePlan(state, plan.id, { v: 2, project: state.key, findings: draft.scan.findings.map((f) => ({ ...f, keys: keyMarks(draft.project.scannedText(f.file), f, salt) })) });
  if (state && offer && plan.items.some((i) => i.tier !== "manual")) saveOffer(state, plan.digest, draft.record);
  return { ...plan, manual: manualSteps(plan), ...(note && { note }) };
}

/** How many findings have an edit to preview. For the one line in a normal report, so it never throws. */
export function fixableCount(target, scan, fixers) {
  if (!fixers.length || scan.status !== "completed" || !scan.findings.length) return 0;
  try {
    return draftPlan(projectRoot(target), fixers, scan, { diffs: false }).items.filter((i) => i.edits.length).reduce((n, i) => n + i.findings.length, 0);
  } catch { return 0; }
}

// ---- Apply ---------------------------------------------------------------------------------------
/** The plan bought last in this project, or null. A damaged one is ignored here; a grant for it is refused. */
function boughtRecord(state) {
  const digest = boughtDigest(state);
  try { return digest && loadOffer(state, digest); } catch (error) { if (error.fix || error.quickFix) return null; throw error; }
}

/** True when each number in `include` names the same change in a new draft and in the bought plan. */
function sameNumbers(project, fresh, mine, include) {
  // In an env or ignore file the two can differ in where a line goes. Everything else must be the same edit.
  const exact = (i) => JSON.stringify(i.edits.filter((e) => !e.create && e.start !== project.read(e.file).length).map((e) => [e.file, e.start, e.end, e.text]).sort());
  return include.every((n) => {
    const [a, b] = [fresh, mine].map((d) => d.items.find((i) => i.n === n));
    return a && b?.bought && a.id === b.id && a.tier === b.tier && a.findings.length === b.findings.length && a.findings.every((f) => b.findings.includes(f)) && exact(a) === exact(b);
  });
}

/**
 * The part of `chosen` that a grant for the plan `digest` covers. Throws when a change named by the user is not
 * covered. A safe change that nobody named is left out instead, so a new one cannot block what was bought.
 */
function covered(state, chosen, include) {
  const extra = chosen.find((i) => !i.bought && include.includes(i.n));
  if (extra) fail(`Number ${extra.n} was not in the plan this grant was bought for. Nothing was changed.`);
  const mine = chosen.filter((i) => i.bought);
  if (!mine.length) fail("No change of the plan you bought is left to apply by itself. Preview again, and name its review changes with --include.");
  return mine;
}

function checkStuck({ blocked }, include) {
  const stuck = blocked.find((p) => include.includes(p.n));
  if (stuck) fail(`Number ${stuck.n} cannot be applied now. ${stuck.blocked} Nothing was changed. ${stuck.help}`);
}

// Resolve bulk approval under the project lock, before grant lookup and again before writing.
// Name safe edits too, so an older grant cannot silently drop part of the requested batch.
function selection(plan, include, all) {
  if (all === undefined) return include;
  if (!plan.id || all !== plan.id || plan.status !== "completed" || include.length)
    fail("The preview changed or is incomplete. Nothing was changed. Run caelo --fix again to review the current plan.");
  return plan.items.filter((item) => item.tier === "safe" || item.tier === "review").map((item) => item.n);
}

function choose({ items, done, blocked }, include) {
  checkStuck({ blocked }, include);
  for (const n of include) {
    if (done.some((p) => p.n === n)) fail(`Number ${n} is already applied, or its finding is gone. Nothing was changed.`);
    const item = items.find((i) => i.n === n);
    if (!item) fail(`There is no change numbered ${clean(n, 20)} in this plan. Preview it again.`);
    if (item.tier === "manual") fail(`Number ${n} has manual steps only, so there is nothing to apply for it.`);
  }
  const chosen = items.filter((i) => i.tier === "safe" || include.includes(i.n));
  if (!chosen.length) {
    fail(items.some((i) => i.tier === "review") ? "No change in this plan is applied by itself. Read the review changes, then name the ones you want, for example --include 1."
      : "There is nothing to apply in this plan.");
  }
  return chosen;
}

/** The last look before the first write. */
function checkUnchanged(root, change) {
  let now;
  try { now = readFile(root, change.file); } catch { now = undefined; }
  if (now === undefined || now?.hash !== change.now?.hash || now?.id !== change.now?.id)
    fail(`${clean(change.file)} changed since the plan was made. Nothing was changed. Preview the plan again.`);
  if (now) checkWritable(locate(root, change.file).full, change.file);
}

const countLines = (text) => text.split("\n").length - 1;
/** Where the line of an old finding is after the edits. */
function lineMap(changes) {
  const byFile = new Map(changes.filter((c) => c.before !== null).map((c) => [c.file, c]));
  const starts = new Map();
  return (f) => {
    const c = byFile.get(f.file);
    if (!c || !f.line) return f.line;
    if (!starts.has(c)) starts.set(c, [0, ...Array.from(c.before.matchAll(/\n/g), (m) => m.index + 1)]);
    const start = starts.get(c)[f.line - 1];
    return c.edits.reduce((line, e) => (e.end <= start ? line + countLines(e.text) - countLines(c.before.slice(e.start, e.end)) : line), f.line);
  };
}

/** Why the written changes are not kept, or null when a complete rescan no longer detects their findings. */
function whyNot(draft, chosen, changes, scan) {
  const { root } = draft;
  if (scan.status !== "completed") return "The scan after the change was incomplete.";
  const changed = changes.find((c) => !readFile(root, c.file)?.bytes.equals(c.next));
  if (changed) return `${clean(changed.file)} changed while it was being checked.`;
  const { gone, fresh } = matchFindings(draft.scan.findings, scan.findings, lineMap(changes));
  if (fresh.length) return `The scan after the change reports a new finding: ${fresh[0].title} (${fresh[0].file}:${fresh[0].line}).`;
  const project = openProject(root);
  for (const f of chosen.flatMap((i) => i.findings)) {
    const name = `${f.title} (${f.file}:${f.line})`;
    if (!gone.includes(f)) return `The scan after the change still reports: ${name}.`;
    const doubt = unprovenReason(project, f, scan.findings);
    if (doubt) return `${name} cannot be checked. ${doubt}`;
    if (f.ruleId !== "env.not-ignored") continue;
    // Git has the last word on its own ignore rules, when it is installed and this is a repository.
    let status = 0;
    try { ({ status } = git(root, ["check-ignore", "--quiet", "--", "./" + f.file], [0, 1])); } catch { /* git cannot say */ }
    if (status === 1) return `Git does not ignore ${f.file} after the change.`;
  }
  return null;
}

/**
 * Applies the safe changes and the review changes named in `include`, or nothing at all.
 * authorize(plan, covers) must return exactly true; it runs once, before the first write of the fix. covers(digest)
 * limits the apply to the changes of the plan with that digest, which a grant can have been bought for earlier.
 * Throws when it refuses to start. A fix that fails its check is undone and returned with rolledBack: true.
 */
export function applyPlan(target, { fixers = [], include = [], all, authorize, dir } = {}) {
  const root = projectRoot(target);
  const state = openState(root, dir);
  return withLock(state.lock, () => {
    const recovered = restore(root, state, { onlyUnfinished: true }) !== null;
    const salt = readSalt(state);
    let draft = draftPlan(root, fixers, undefined, { record: boughtRecord(state) });
    let plan = publish(draft, salt, state.folderId);
    if (plan.status !== "completed") fail("The scan is incomplete, so a fix could not be checked. Nothing was changed. Run caelo <path> to see the coverage gaps.");
    include = selection(plan, include, all);
    let wanted = choose(draft, include);
    let chosen = wanted;
    const covers = (digest) => {
      if (digest === plan.digest) {
        saveOffer(state, digest, draft.record);
        setBought(state, digest);
        return true;
      }
      const record = loadOffer(state, digest);
      if (!record) fail("This grant belongs to a different plan or project, or that plan is no longer saved on this computer. Nothing was changed. If you bought it for this folder, you can still make the previewed changes by hand.");
      if (digest !== boughtDigest(state)) {
        setBought(state, digest);
        // The user read the numbers of some preview. Never guess which change they meant.
        const mine = draftPlan(root, fixers, draft.scan, { record });
        checkStuck(mine, include);
        if (!sameNumbers(draft.project, draft, mine, include)) fail("The project changed since you bought this plan. The grant is valid and your changes are saved, but their numbers may differ from the last preview. Nothing was changed. Preview again, then apply with the same grant.");
        draft = mine;
        plan = publish(draft, salt, state.folderId);
        // An older purchase can reorder or re-anchor edits. Never extend bulk approval to a different preview.
        if (all !== undefined) selection(plan, [], all);
        wanted = choose(draft, include);
      }
      chosen = covered(state, wanted, include);
      return true;
    };
    if (typeof authorize !== "function" || authorize(structuredClone(plan), covers) !== true) fail("This plan was not authorized. Nothing was changed.");
    const changes = render(draft.project, chosen.flatMap((i) => i.edits));
    if (!changes.every((c) => c.ok)) fail("These changes do not work together. Nothing was changed. Name fewer of them with --include.");
    for (const c of changes) checkUnchanged(root, c);

    let scan;
    let reason;
    try {
      writeChanges(root, state, changes);
      scan = scanDir(root);
      reason = whyNot(draft, chosen, changes, scan);
      if (!reason) finishApply(state);
    } catch (error) {
      reason = error.fix || error.quickFix ? error.message : `A file could not be written or checked (${error.code ?? "unexpected error"}).`;
    }
    if (reason) {
      reason = clean(draft.mask(reason), 1000);
      try { restore(root, state, { onlyUnfinished: true }); } catch (error) {
        fail(`The fix did not pass its check. ${reason} ${error.fix || error.quickFix ? error.message : "The original files could not be put back yet. Run caelo --fix <path> --undo."}`, { files: error.files });
      }
      return { evidence: { changedFiles: 0, before: scanEvidence(draft.scan), after: scanEvidence(draft.scan), attempt: scan ? scanEvidence(scan) : null, restored: true }, applied: [], rolledBack: true, reason, recovered, before: plan.score, after: plan.score, remaining: draft.scan.findings, manual: manualSteps(plan) };
    }
    // The fix is kept, but a copy of the key can be in a place the scanner skips, such as an old build.
    const marks = chosen.flatMap((i) => i.findings).flatMap((f) => keyMarks(draft.project.scannedText(f.file), f, salt));
    let copies = [], unsearched = [];
    try {
      const search = findKeys(openProject(root), marks, salt);
      copies = [...new Set([...search.found.values()].flat())];
      unsearched = search.skipped;
    } catch { unsearched = ["part of the project"]; } // the apply is done, and this is only advice
    const steps = copies.length ? [`A key from these changes is still in ${copies.slice(0, 5).join(", ")}${copies.length > 5 ? ` and ${copies.length - 5} more files` : ""}. Rebuild or delete ${copies.length > 1 ? "these files" : "this file"}.`] : [];
    if (unsearched.length) steps.push(`Caelo could not search every file for old key copies, for example ${unsearched.slice(0, 3).join(", ")}. Their removal remains unproven.`);
    const open = new Set(plan.unfixed.map((f) => `${f.ruleId}|${f.file}`));
    const listed = (list) => plan.items.filter((i) => list.some((c) => c.n === i.n));
    const skipped = listed(wanted.filter((i) => !chosen.includes(i)));
    return { evidence: { changedFiles: changes.length, before: scanEvidence(draft.scan), after: scanEvidence(scan), restored: false }, applied: listed(chosen), ...(skipped.length && { skipped }), rolledBack: false, recovered, before: plan.score, after: scoreOf(scan),
      remaining: scan.findings, manual: [...steps, ...manualSteps(plan, scan.findings.filter((f) => open.has(`${f.ruleId}|${f.file}`)))] };
  });
}

/**
 * The digests a purchase for this project can have, most likely first: the plan as it is now, the one bought last,
 * then saved plans from newest to oldest. The one bought last goes to the end when it does not have the wanted
 * changes, so that it cannot hide a later purchase. Interrupted work is put back first, as applyPlan would do.
 */
export function purchaseClaims(target, { fixers = [], include = [], all, dir } = {}) {
  const root = projectRoot(target);
  const state = openState(root, dir);
  return withLock(state.lock, () => {
    const recovered = restore(root, state, { onlyUnfinished: true }) !== null;
    const draft = draftPlan(root, fixers, undefined, { record: boughtRecord(state) });
    const plan = publish(draft, readSalt(state), state.folderId);
    const { digest } = plan;
    include = selection(plan, include, all);
    const wanted = choose(draft, include);
    const last = boughtDigest(state);
    const fits = include.length ? wanted.every((i) => i.bought || !include.includes(i.n)) : wanted.some((i) => i.bought);
    const others = offerDigests(state).filter((d) => d !== last);
    return { recovered, claims: [...new Set([digest, ...(fits ? [last, ...others] : [...others, last])])].filter(Boolean) };
  });
}

/**
 * Puts the files of the last apply back, byte for byte. Always free. Refuses when a file was edited since, unless
 * keepEdits is set: then that file stays, and its original is saved outside the project.
 * Returns { restored, interrupted, kept: [{ file, original: path of the saved copy, or null }] }.
 */
export function undo(target, { dir, keepEdits = false } = {}) {
  const root = projectRoot(target);
  const state = openState(root, dir);
  return withLock(state.lock, () => restore(root, state, { keepEdits }) ?? fail("There is nothing to undo in this project."));
}
