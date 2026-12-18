// caelo --fix: prints a plan, applies the chosen part of it, or undoes the last apply.
import { existsSync, statSync } from "node:fs";
import { clean } from "../rules.js";
import { VERSION } from "../version.js";
import { applyPlan, buildPlan, purchaseClaims, undo } from "./engine.js";
import { evidenceFile, repairReceipt } from "./evidence.js";
import { loadFixers } from "./load.js";
import { FIX_RELEASE, grantAuthorizer } from "./release.js";
import { inCi } from "../after-scan.js";

const OFF = FIX_RELEASE.enabled === true ? "" : " (not available yet)";
export const FIX_USAGE = `usage:
  caelo fix [path]                         review this project and approve all supported repairs
  caelo undo [path]                        restore the files from the last repair (free)
  caelo undo [path] --keep-edits           keep files edited since the repair and save their originals elsewhere
  caelo fix [path] --json                  print the repair plan without changing files

For scripts and older integrations
  caelo --fix                               preview this folder, then choose whether to apply all supported repairs
  caelo --fix <path>                        preview every change; writes nothing to the project (free)
  caelo --fix <path> --apply                apply the safe changes, rescan and check them${OFF}
  caelo --fix <path> --apply --include 2,5  also apply these review changes${OFF}
  caelo --fix <path> --apply --all <id>     approve all safe and review changes in this exact preview${OFF}
  caelo --fix <path> --undo                 put the files of the last apply back (free)
  caelo --fix <path> --undo --keep-edits    the same, but keep files you edited since and save their originals elsewhere
  add --receipt <file> with --apply or --undo to save a new local counts-only receipt outside the project
  add --json for a machine-readable plan or result, with every detail`;

const MAX_STEPS = 40;
const MAX_OTHER = 10; // in a preview, where the report and --json have the rest
const MAX_DIFF = 40;
const many = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const at = (f) => `${f.file}${f.line ? `:${f.line}` : ""}`;
const grade = (n) => (n === null ? "n/a" : `${n}/100`);

/** A bare --fix previews the current folder. Keep explicit paths mandatory for scripted writes. */
export function parseFixArgs(argv) {
  const out = { path: null, apply: false, undo: false, keepEdits: false, include: null, json: false };
  const seen = new Set();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("-")) { if (out.path !== null) return null; out.path = a; continue; }
    if (seen.has(a)) return null;
    seen.add(a);
    if (a === "--fix") continue;
    if (a === "--apply" || a === "--undo" || a === "--json") out[a.slice(2)] = true;
    else if (a === "--keep-edits") out.keepEdits = true;
    else if (a === "--all" && /^[a-f0-9]{32}$/.test(argv[i + 1] ?? "")) out.all = argv[++i];
    else if (a === "--receipt" && argv[i + 1] && !argv[i + 1].startsWith("-")) out.receipt = argv[++i];
    else if (a === "--include" && /^\d{1,6}(?:,\d{1,6})*$/.test(argv[i + 1] ?? "")) out.include = argv[++i].split(",").map(Number);
    else return null;
  }
  if (out.all && (!out.apply || out.include)) return null;
  if (out.path === null && seen.has("--fix") && !out.apply && !out.undo) out.path = ".";
  return out.path && !(out.apply && out.undo) && (out.undo || !out.keepEdits) && (out.include === null || out.apply) && (!out.receipt || out.apply || out.undo) ? out : null;
}

export async function runRepair(argv) {
  const [command, ...rest] = argv;
  if (rest.length === 1 && ["--help", "-h"].includes(rest[0])) {
    console.log(FIX_USAGE);
    return 0;
  }
  const hasPath = rest.some((arg, i) => !arg.startsWith("-") && !["--all", "--include", "--receipt"].includes(rest[i - 1]));
  const args = ["--fix", ...(command === "undo" ? ["--undo"] : []), ...rest, ...(hasPath ? [] : ["."])];
  return runFix(args, { interactive: command === "fix" && rest.every((arg) => !arg.startsWith("-")) });
}

function listSteps(out, steps) {
  if (!steps.length) return;
  out.push("", "STILL UP TO YOU");
  for (const s of steps.slice(0, MAX_STEPS)) out.push(`- ${s}`);
  if (steps.length > MAX_STEPS) out.push(`- and ${steps.length - MAX_STEPS} more. Run caelo <path> for the full report.`);
}

const HEADINGS = {
  keys: ["EXPOSED KEYS: start here. Revoke each key at its provider. No edit makes an exposed key safe again."],
  safe: ["SAFE: only adds an ignore rule. A deploy that uploads this folder may stop sending the ignored file.", "Applied by --apply."],
  review: ["REVIEW: can change how the app behaves. Read each change.", "Approve individual numbers with --include or approve the whole preview."],
  manual: ["MANUAL: no edit can do this for you."],
};
const groupOf = (i) => (i.tier !== "safe" && i.findings.some((f) => /^(?:secrets\.|env\.committed)/.test(f.ruleId)) ? "keys" : i.tier);
const EXPOSED = "A key that was exposed stays exposed until you revoke it at its provider. No edit changes that.";
const DETAIL = "caelo --fix <path> --json";

/** The changed lines under the file and line they are at. */
function listDiff(out, diff, full) {
  const lines = [];
  let file = "";
  let left = 0; // changed lines still to come in this hunk: their text can look like a header
  for (const line of diff.split("\n")) {
    const hunk = /^@@ -(\d+),(\d+) \+(\d+),(\d+) @@$/.exec(line);
    if (left) { left--; lines.push("   | " + line); }
    else if (hunk) { left = Number(hunk[2]) + Number(hunk[4]); lines.push(`   ${file}:${hunk[4] === "0" ? hunk[1] : hunk[3]}`); }
    else if (line.startsWith("+++ b/")) file = line.slice(6);
  }
  for (const line of full ? lines : lines.slice(0, MAX_DIFF)) out.push(line);
  if (!full && lines.length > MAX_DIFF) out.push(`   and ${lines.length - MAX_DIFF} more lines: ${DETAIL}`);
}

/** Each step is printed once, with the first change that needs it. */
export function formatPlan(plan, target, { enabled = false, interactive = false } = {}) {
  const out = [`Caelo fix plan: ${clean(target, 1000)}`, `score now: ${grade(plan.score)}. This is a preview: nothing in the project was changed.`];
  if (plan.status !== "completed") out.push("The scan is incomplete, so this plan cannot be applied. Run caelo <path> to see the coverage gaps.");
  const told = new Set([EXPOSED]);
  for (const group of ["keys", "safe", "review", "manual"]) {
    const items = plan.items.filter((i) => groupOf(i) === group);
    if (!items.length) continue;
    out.push("", HEADINGS[group].slice(0, enabled && !interactive ? 2 : 1).join(" "));
    for (const i of items) {
      out.push(`${i.tier === "manual" ? "-" : `${i.n}.`} ${i.title}  ${at(i)}${i.findings.length > 1 ? ` and ${many(i.findings.length - 1, "more finding")}` : ""}${group === "keys" && i.tier === "review" ? `  [review: can change how the app behaves${enabled && !interactive ? `; name it with --include ${i.n}` : ""}]` : ""}${i.bought ? "  [in the plan you bought]" : ""}`, `   why: ${i.why}`);
      if (i.diff) listDiff(out, i.diff, interactive);
      for (const s of i.manual) if (!told.has(s)) { told.add(s); out.push(`   you: ${s}`); }
    }
  }
  if (!plan.items.length) out.push("", plan.unfixed.length ? "Caelo has no exact fix to offer for these findings." : "No findings, so there is nothing to fix.");
  for (const b of plan.blocked ?? []) out.push("", `${b.n}. ${b.title}  [in the plan you bought]`, `   cannot be applied now: ${b.reason}`, `   you: ${b.help}`);
  if (plan.later.length) out.push("", `${many(plan.later.length, "more change")} would touch the same lines as a change above. Preview again after making it: ${plan.later.slice(0, 5).map((f) => `${f.title} (${at(f)})`).join("; ")}`);
  const other = plan.manual.filter((s) => !told.has(s));
  if (other.length) {
    out.push("", "NO EXACT EDIT: fix these by hand");
    for (const s of other.slice(0, MAX_OTHER)) out.push(`- ${s}`);
    if (other.length > MAX_OTHER) out.push(`- and ${other.length - MAX_OTHER} more: ${DETAIL}`);
  }
  out.push("");
  if (plan.manual.includes(EXPOSED) && !plan.items.some((i) => groupOf(i) === "keys")) out.push(EXPOSED);
  if (plan.note) out.push(`note: ${clean(plan.note, 1000)}`);
  if (plan.items.some((i) => i.tier !== "manual")) {
    if (!interactive) out.push(`You can make these changes yourself and run caelo <path> to check them.${enabled ? "" : " Letting Caelo make them is not available yet."}`);
    if (enabled && plan.items.every((i) => i.bought || i.tier === "manual")) out.push("You already bought these changes. Use the same grant.");
    else if (enabled && plan.digest && plan.status === "completed") out.push(`To let Caelo apply and check this plan, get a grant at https://caelo.sh/fix#${plan.digest}`);
    if (enabled && plan.id && plan.status === "completed" && !interactive)
      out.push(`After reviewing all edits, approve the whole plan with caelo --fix ${target === "." ? "." : "<path>"} --apply --all ${plan.id}`);
  }
  if (!interactive && (plan.items.length || plan.unfixed.length)) out.push(`Every detail: ${DETAIL}`);
  out.push("A higher score is not proof that the app is secure.");
  return out.join("\n");
}

export function formatResult(result, target, { simple = false } = {}) {
  const out = [`Caelo fix: ${clean(target, 1000)}`];
  if (result.recovered) out.push("An earlier apply or undo was interrupted. Its files were put back first.");
  if (result.rolledBack) out.push("Nothing was kept. Every file is back to its original bytes.", `reason: ${result.reason}`, `score: ${grade(result.before)}`);
  else {
    out.push(`Applied ${many(result.applied.length, "change")}. A complete rescan no longer detects their findings, and nothing new appeared. That is not proof that the problems are fixed.`);
    for (const i of result.applied) out.push(`${i.n}. ${i.title}  ${at(i)}`);
    for (const i of result.skipped ?? []) out.push(`left out, not in the plan you bought: ${i.n}. ${i.title}  ${at(i)}`);
    out.push(`score before: ${grade(result.before)}`, `score after: ${grade(result.after)}`);
  }
  out.push(`findings remaining: ${result.remaining.length}`);
  for (const f of result.remaining.slice(0, MAX_STEPS)) out.push(`- ${f.title}  ${at(f)}  (${f.ruleId})`);
  if (result.remaining.length > MAX_STEPS) out.push(`- and ${result.remaining.length - MAX_STEPS} more`);
  listSteps(out, result.manual);
  out.push("");
  if (!result.rolledBack) out.push(`Run your own tests before you deploy. To put the files back: ${simple ? "caelo undo" + (target === "." ? "" : " <path>") : "caelo --fix <path> --undo"}`, "If you change one of these files first, for example to put a new key in .env, add --keep-edits to that command.");
  out.push("A higher score is not proof that the app is secure.");
  return out.join("\n");
}

/** Read one response without closing or detaching stdin before the next prompt. */
async function readResponse(stream, hidden = false) {
  const tty = hidden && stream.isTTY === true;
  const wasRaw = stream.isRaw === true;
  if (tty) {
    stream.setRawMode(true);
    process.stderr.write("Paste the grant for this plan and press Enter. Input is hidden.\n");
  }
  let value = "";
  try {
    for await (const chunk of stream.iterator({ destroyOnReturn: false })) {
      for (const byte of Buffer.from(chunk)) {
        if (byte === 10 || byte === 13) return value;
        if (byte === 3 || byte === 4) return "";
        if (byte === 8 || byte === 127) value = value.slice(0, -1);
        else if (byte < 33 || byte > 126 || value.length >= 4096) return "";
        else value += String.fromCharCode(byte);
      }
    }
    return value;
  } finally { if (tty && !stream.destroyed) { stream.setRawMode(wasRaw); stream.pause(); } }
}

const MAX_ASKED = 10;
/**
 * In a signed-in terminal the paid grant comes from caelo.sh, as for --apply-fix. The server gets plan digests and
 * nothing else, and applyPlan checks the signature. Returns { grant, recovered }; no grant means: ask for it.
 */
async function purchasedGrant(target, options, interactive) {
  if (!interactive) return {};
  const { loadSession } = await import("../account-store.js");
  const session = loadSession();
  if (!session) return {};
  const { claims, recovered } = purchaseClaims(target, options);
  const { callApi } = await import("../account-api.js");
  // The plan bought last can be at the end of the list. It is always asked about.
  for (const claimDigest of new Set([...claims.slice(0, MAX_ASKED - 1), ...claims.slice(-1)])) {
    try {
      const { grant } = await callApi("grant", { claimDigest }, session.token);
      if (typeof grant !== "string") continue;
      console.error(`Found your purchase on caelo.sh (signed in as ${session.username}).`);
      return { grant, recovered };
    } catch (error) {
      if (error.status === 404) continue;
      console.error(error.message);
      return { recovered };
    }
  }
  console.error(`No purchase of this plan was found for ${session.username}.`);
  return { recovered };
}

async function confirmAll(items) {
  const review = items.filter((i) => i.tier === "review").length;
  const scope = items.length === 1 ? "this change" : `all ${items.length} supported changes`;
  const warning = review ? (items.length === 1 ? " This can change app behavior." : ` ${review} may change app behavior.`) : "";
  process.stderr.write(`\nApply ${scope}?${warning} Manual steps stay open.\nA Quick Fix grant is required. Type apply to continue or press Enter to stop: `);
  return await readResponse(process.stdin) === "apply";
}

// Exit codes are those of a scan: 1 when a critical finding is open, else 2 for incomplete coverage. A fix
// that was rolled back, refused or failed is 2, and bad usage is 64.
export async function runFix(argv, { interactive: requested = argv.length === 1 } = {}) {
  const args = parseFixArgs(argv);
  if (!args) { console.error(FIX_USAGE); return 64; }
  if (!existsSync(args.path) || !statSync(args.path).isDirectory()) { console.error(`not a directory: ${clean(args.path, 300)}`); return 64; }
  const print = (data, text) => console.log(args.json ? JSON.stringify({ schemaVersion: 1, caelo: VERSION, ...data }, null, 2) : text);
  const terminal = !args.json && !inCi() && Boolean(process.stdin.isTTY && process.stdout.isTTY && process.stderr.isTTY);
  let receipt;
  try {
    if (args.receipt) receipt = evidenceFile(args.receipt, args.path);
    if (args.undo) {
      const r = undo(args.path, { keepEdits: args.keepEdits });
      const out = [r.interrupted ? "The interrupted work was undone." : "The last apply was undone."];
      if (r.restored.length) out.push("These files have their original bytes again, so the problems they had are back too:", ...r.restored.map((f) => `- ${clean(f)}`));
      if (r.kept.length) {
        out.push("These files were left as they are:", ...r.kept.map((k) => `- ${clean(k.file)}  ${k.original ? `original: ${clean(k.original, 2000)}` : "Caelo had made this file, so it has no original"}`));
        if (r.kept.some((k) => k.original)) out.push("The saved originals can hold secrets. Delete them when you no longer need them.");
      }
      print(r, out.join("\n"));
      receipt?.write(repairReceipt(r, { undo: true }));
      return 0;
    }
    const fixers = await loadFixers();
    if (!args.apply) {
      const enabled = FIX_RELEASE.enabled === true;
      const plan = buildPlan(args.path, { fixers, offer: enabled });
      const interactive = enabled && requested && terminal;
      print(plan, formatPlan(plan, args.path, { enabled, interactive }));
      const edits = plan.items.filter((i) => i.tier === "safe" || i.tier === "review");
      if (!interactive || !plan.id || plan.status !== "completed" || !edits.length)
        return plan.counts.critical ? 1 : plan.status === "completed" ? 0 : 2;
      if (!await confirmAll(edits)) {
        console.error("Repair cancelled. No changes were applied.");
        return plan.counts.critical ? 1 : 0;
      }
      args.all = plan.id;
    }
    if (FIX_RELEASE.enabled !== true) {
      console.error("Applying fixes is not available yet. Nothing was changed. The preview is free: caelo --fix <path>");
      return 2;
    }
    const options = { fixers, include: args.include ?? [], all: args.all };
    if (!terminal && process.stdin.isTTY) {
      console.error("Noninteractive repair requires a grant on standard input. Pipe a grant or retry in an interactive terminal without --json.");
      return 2;
    }
    const { grant, recovered } = await purchasedGrant(args.path, options, terminal);
    let authorization = grant;
    if (authorization === undefined) {
      if (terminal) console.error("Already purchased? Run caelo login with the account you used to pay, then retry this command.\nYou can also recover your grant at https://caelo.sh/fix and paste it below. Press Enter to cancel.");
      authorization = await readResponse(process.stdin, true);
      if (!authorization) {
        console.error("Repair cancelled. No changes were applied.");
        return 2;
      }
    }
    const r = applyPlan(args.path, { ...options, authorize: grantAuthorizer(authorization) });
    if (recovered) r.recovered = true;
    print(r, formatResult(r, args.path, { simple: requested }));
    receipt?.write(repairReceipt(r));
    return r.rolledBack ? 2 : r.remaining.some((f) => f.severity === "critical") ? 1 : 0;
  } catch (error) {
    console.error(error.fix || error.quickFix ? error.message : "The fix could not finish because of an unexpected error. If an apply had started, run caelo --fix <path> --undo.");
    return 2;
  } finally { receipt?.abort(); }
}
