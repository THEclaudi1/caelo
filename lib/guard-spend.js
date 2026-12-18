import { callGuardCi } from "./account-api.js";
import { readOrdinary } from "./quick-fix.js";

// Snapshot adapter counterpart to the JSONL reconciliation below. Preserve raw
// totals, reject repeated IDs as comparison evidence, and compare every request.
export function reconcileCostRows(providerRows, appRows) {
  const collect = rows => {
    const costs = new Map(); let total = 0n, duplicates = 0;
    for (const row of rows) {
      if (!row || typeof row.id !== "string" || !/^[a-zA-Z0-9._:-]{1,160}$/.test(row.id) ||
          !Number.isSafeInteger(row.costMicros) || row.costMicros < 0) throw new Error("Invalid cost row.");
      total += BigInt(row.costMicros);
      if (costs.has(row.id)) { duplicates++; costs.set(row.id, null); }
      else costs.set(row.id, BigInt(row.costMicros));
    }
    return { costs, total, duplicates };
  };
  const provider = collect(providerRows), app = collect(appRows);
  let missing = 0, extra = 0, lower = 0, higher = 0;
  for (const [id, cost] of provider.costs) {
    const recorded = app.costs.get(id);
    if (cost === null || recorded === null) continue;
    if (recorded === undefined) missing++;
    else if (cost > recorded) lower++;
    else if (cost < recorded) higher++;
  }
  for (const [id, cost] of app.costs) if (cost !== null && !provider.costs.has(id)) extra++;
  return { providerMicros: String(provider.total), appMicros: String(app.total),
    providerDuplicates: provider.duplicates, appDuplicates: app.duplicates, missing, extra, lower, higher };
}

const USAGE = `usage: caelo guard spend [provider.jsonl app.jsonl] [--budget <USD>]
  Compare two local exports covering the same time window and USD cost basis.
  One JSON object per request per line: {"id":"request-1","costMicros":12500}
  One million micros equals one US dollar. Use opaque IDs. Omit prompts and customer data.
  Requires CAELO_GUARD_TOKEN and GITHUB_REPOSITORY. Only the access check uses the network.
  Exit 0 means matched within budget, 1 means review needed, 2 means unavailable or incomplete.`;

function ledger(file) {
  const { id, bytes } = readOrdinary(file, 8 * 1024 * 1024);
  const rows = new Map();
  let total = 0n, duplicates = 0, number = 0;
  const lines = new Map(), repeats = [];
  for (const line of new TextDecoder("utf-8", { fatal: true }).decode(bytes).split(/\r?\n/)) {
    number++;
    if (!line.trim()) continue;
    if (line.length > 1024) throw new Error();
    const row = JSON.parse(line);
    if (!row || Object.keys(row).length !== 2 || typeof row.id !== "string" ||
        !/^[a-zA-Z0-9._:-]{1,160}$/.test(row.id) || !Number.isSafeInteger(row.costMicros) || row.costMicros < 0) throw new Error();
    total += BigInt(row.costMicros);
    if (rows.has(row.id)) {
      duplicates++;
      if (repeats.length < 5) repeats.push(number);
      rows.set(row.id, null);
    } else {
      lines.set(row.id, number);
      rows.set(row.id, BigInt(row.costMicros));
    }
  }
  if (!rows.size) throw new Error();
  return { id, rows, total, duplicates, lines, repeats };
}

function usd(micros) {
  return "$" + micros / 1000000n + "." + String(micros % 1000000n).padStart(6, "0");
}

export function reconcile(providerFile, appFile, budget) {
  const provider = ledger(providerFile), app = ledger(appFile);
  if (provider.id === app.id) throw new Error();
  let missing = 0, extra = 0, lower = 0, higher = 0, under = 0n, over = 0n;
  const examples = [];
  for (const [id, cost] of provider.rows) {
    const recorded = app.rows.get(id);
    if (cost === null || recorded === null) continue;
    if (recorded === undefined) { missing++; under += cost; }
    else if (cost > recorded) { lower++; under += cost - recorded; }
    else if (cost < recorded) { higher++; over += recorded - cost; }
    if (cost !== recorded && examples.length < 10)
      examples.push(`Provider line ${provider.lines.get(id)}: ${usd(cost)}. ${recorded === undefined ? "Missing in app." : `App line ${app.lines.get(id)}: ${usd(recorded)}.`}`);
  }
  for (const [id, cost] of app.rows) {
    if (cost !== null && !provider.rows.has(id)) {
      extra++; over += cost;
      if (examples.length < 10) examples.push(`App line ${app.lines.get(id)}: ${usd(cost)}. Missing in provider export.`);
    }
  }
  const exceeded = budget !== undefined && provider.total > budget;
  const review = Boolean(exceeded || missing || extra || lower || higher || provider.duplicates || app.duplicates);
  const report = [
    "Caelo Guard | AI spend review",
    `Raw export totals including repeats: provider ${usd(provider.total)}, app ${usd(app.total)}.`,
    `Repeated rows by request ID: provider ${provider.duplicates}, app ${app.duplicates}.`,
    ...(provider.duplicates ? ["Repeated provider lines (first five): " + provider.repeats.join(", ")] : []),
    ...(app.duplicates ? ["Repeated app lines (first five): " + app.repeats.join(", ")] : []),
    "Comparison excludes repeated IDs on either side.",
    `Missing in app: ${missing}. Recorded too low: ${lower}. Combined difference: ${usd(under)}.`,
    `Only in app: ${extra}. Recorded too high: ${higher}. Combined difference: ${usd(over)}.`,
    ...(budget === undefined ? [] : [`Provider export ${exceeded ? "exceeds" : "is within"} the ${usd(budget)} budget.`]),
    ...examples,
    review ? "Review required. Compare the original exports before making billing changes." : "Both exports match.",
  ].join("\n");
  return { review, report };
}

export async function runGuardSpend(args, env = process.env) {
  if (args.length === 1 && args[0] === "--help") { console.log(USAGE); return 0; }
  const files = [];
  let budget;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--budget" && budget === undefined && /^\d{1,12}(?:\.\d{1,6})?$/.test(args[i+1])) {
      const [whole, fraction = ""] = args[++i].split(".");
      budget = BigInt(whole + fraction.padEnd(6, "0"));
    } else if (!args[i].startsWith("-")) files.push(args[i]);
    else { console.error(USAGE); return 64; }
  }
  if (files.length === 0) files.push("provider.jsonl", "app.jsonl");
  if (files.length !== 2) { console.error(USAGE); return 64; }
  const repository = env.GITHUB_REPOSITORY, token = env.CAELO_GUARD_TOKEN;
  try {
    if (!/^[\w.-]+\/[\w.-]+$/.test(repository) || !/^caelo_guard_[A-Za-z0-9_-]{43}$/.test(token)) throw new Error();
    const access = await callGuardCi({ repository }, token);
    if (access?.guard !== true || access.repository !== repository.toLowerCase() ||
        !Number.isSafeInteger(access.paidUntil) || access.paidUntil <= Date.now() / 1000) throw new Error();
  } catch {
    console.error("Guard access could not be confirmed for this repository. No exports were read.");
    return 2;
  }
  try {
    const { review, report } = reconcile(files[0], files[1], budget);
    console.log(report);
    return review ? 1 : 0;
  } catch {
    console.error("Comparison incomplete. Provide two distinct, nonempty UTF-8 JSONL exports up to 8 MiB each. See caelo guard spend --help.");
    return 2;
  }
}
