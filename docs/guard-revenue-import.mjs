import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readOrdinary } from "../lib/quick-fix.js";
import { isInside } from "../lib/private-dir.js";
import { checkRevenue } from "../lib/guard/business.js";

const ensure = condition => { if (!condition) throw new Error("Invalid normalized CSV snapshot."); };
const columns = {
  paymentsCsv: ["id", "accountRef", "status", "periodStart", "periodEnd"],
  entitlementsCsv: ["accountRef", "active", "paidUntil"],
  subscriptionsCsv: ["id", "accountRef", "status", "nextRenewalAt"]
};

// RFC-style comma-separated records, with doubled quotes, LF/CRLF and strict
// quoting. No spreadsheet expressions, delimiters or code are evaluated.
export function parseCsv(text) {
  ensure(typeof text === "string" && Buffer.byteLength(text) <= 8 * 1024 * 1024 && !text.includes("\0"));
  const rows = []; let row = [], value = "", quoted = false, closed = false, started = false;
  const field = () => { row.push(value); value = ""; closed = false; started = false; };
  const record = () => { field(); rows.push(row); row = []; ensure(rows.length <= 100001); };
  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    if (quoted) {
      if (char === '"') {
        if (text[i + 1] === '"') { value += '"'; i++; }
        else { quoted = false; closed = true; }
      } else value += char;
    } else if (char === '"') { ensure(!started && !closed); quoted = true; started = true; }
    else if (char === ",") field();
    else if (char === "\n" || char === "\r") {
      if (char === "\r") { ensure(text[i + 1] === "\n"); i++; }
      record();
    } else { ensure(!closed); value += char; started = true; }
    ensure(value.length <= 4096 && row.length <= 5);
  }
  ensure(!quoted);
  if (started || closed || value || row.length) record();
  return rows;
}

export async function importRevenueCsv(source, { now = Date.now() } = {}) {
  const names = ["complete", "generatedAt", "periodStart", "periodEnd", ...Object.keys(columns)];
  ensure(source && typeof source === "object" && !Array.isArray(source) && Object.keys(source).length === names.length && names.every(name => Object.hasOwn(source, name)));
  const output = { complete: source.complete, generatedAt: source.generatedAt, periodStart: source.periodStart, periodEnd: source.periodEnd };
  for (const [name, headers] of Object.entries(columns)) {
    const [header, ...rows] = parseCsv(source[name]);
    ensure(JSON.stringify(header) === JSON.stringify(headers));
    output[name.replace("Csv", "")] = rows.map(values => {
      ensure(values.length === headers.length);
      return Object.fromEntries(headers.map((key, i) => {
        let value = values[i];
        if (["periodStart", "periodEnd", "paidUntil", "nextRenewalAt"].includes(key)) {
          ensure(/^(?:0|[1-9]\d{0,15})$/.test(value)); value = Number(value); ensure(Number.isSafeInteger(value));
        } else if (key === "active") { ensure(value === "true" || value === "false"); value = value === "true"; }
        return [key, value];
      }));
    });
  }
  // Validation also catches stale/future/partial snapshots and opaque reference
  // violations. Valid reconciliation concerns are retained for the runner.
  const check = await checkRevenue({ config: {}, now, read: async filename => { ensure(filename === "revenue.json"); return output; } });
  ensure(check.status !== "incomplete");
  return { revenue: output, status: check.status, metrics: check.metrics };
}

export async function runImport(args) {
  if (args.length === 1 && args[0] === "--help") {
    console.log("usage: node docs/guard-revenue-import.mjs <snapshot.json> <external-input-dir/revenue.json>\nOffline normalized CSV snapshot conversion. Creates a new file; never replaces an existing export."); return 0;
  }
  if (args.length !== 2 || args.some(arg => arg.startsWith("--"))) return 64;
  try {
    const destination = path.resolve(args[1]);
    const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
    ensure(path.basename(destination) === "revenue.json" && !isInside(project, destination));
    const parent = path.dirname(destination);
    ensure(fs.realpathSync.native(parent) === parent && fs.statSync(parent).isDirectory());
    const source = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(readOrdinary(path.resolve(args[0]), 8 * 1024 * 1024).bytes));
    const result = await importRevenueCsv(source);
    const descriptor = fs.openSync(destination, "wx", 0o600);
    try { fs.writeFileSync(descriptor, JSON.stringify(result.revenue) + "\n"); fs.fsyncSync(descriptor); }
    finally { fs.closeSync(descriptor); }
    console.log(`Normalized revenue export created. Reconciliation status: ${result.status}. Run Guard with this trusted input directory.`);
    return 0;
  } catch {
    console.error("Revenue import incomplete. Supply a fresh complete snapshot with the exact CSV headers and a new external revenue.json destination. No business state was changed.");
    return 2;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = await runImport(process.argv.slice(2));
