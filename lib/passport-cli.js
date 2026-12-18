import { readOrdinary, stateDir } from "./quick-fix.js";
import { evidenceFile } from "./fix/evidence.js";
import { benchmark, monthReport, validateEvidence, verifyPassport } from "./passport.js";
import { existsSync } from "node:fs";
import path from "node:path";
import { configDir } from "./account-store.js";
import { decide, inspectMemory, record, recover } from "./passport-store.js";

export const HELP = `usage:
  caelo passport <path> --project <public label> [--release <label>] [--out <new.json>] [--latest|--full-history]
      Optionally attach --guard <file> --repair <file> --economics <file> from that project.
      Only use evidence you have checked. The signature covers your statements, not provider identity.
      Exports include the latest observation. --full-history shares up to 120 saved observations.
      Omitting --out prints the signed JSON. The project label is remembered after the first run.
  caelo passport verify <file> [--fingerprint <trusted SHA-256 hex>]
  caelo passport export <path> --out <new.json> [--latest|--full-history]   recover a saved record without rescanning
  caelo passport month <file> --month YYYY-MM   summarize recorded releases in a UTC month
  caelo passport history <path>                 private rule history and decisions
  caelo passport review <path> --rule <id> --decision <review|fix|accept> --until YYYY-MM-DD
  caelo passport benchmark <file> ...           local comparison, five distinct projects minimum
Public labels and counts are shared. Only use non-sensitive labels. No data is sent.
Exit 1 for critical findings, 2 for incomplete coverage, empty input or a failed check, 64 for usage.`;

function flags(args, allowed) {
  const result = {};
  for (let i=0; i<args.length; i++) {
    const flag = args[i];
    if (!flag.startsWith("--")) return null;
    const name = flag.slice(2);
    const key = name === "full-history" ? "fullHistory" : name;
    if (!allowed.includes(name) || Object.hasOwn(result,key)) return null;
    if (name === "latest" || name === "full-history") { result[key] = true; continue; }
    const value=args[++i];
    if (!value || value.startsWith("--")) return null;
    result[name]=value;
  }
  return result.latest && result.fullHistory ? null : result;
}
function load(file) {
  return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(readOrdinary(file,1_000_000).bytes));
}
const print = value => console.log(JSON.stringify(value,null,2));
const usage = () => { console.error(HELP); return 64; };

// Exports cannot be written into private Caelo state or account folders.
function reserveOutput(output, project) {
  return evidenceFile(output, project,
    [path.dirname(stateDir()), path.dirname(configDir())].filter(existsSync));
}

export function runPassport(args) {
  const [command,target,...rest]=args;
  if (command==="--help" || command==="-h") { console.log(HELP); return 0; }
  if (!command || command.startsWith("-")) return usage();
  try {
    if (command==="verify") {
      const options=flags(rest,["fingerprint"]);
      if (!target || !options) return usage();
      const file=load(target);
      const fingerprint=verifyPassport(file,options.fingerprint);
      print({valid:true,fingerprint,pinned:Boolean(options.fingerprint),project:file.payload.project,
        latest:file.payload.entries.at(-1),scope:"Signature integrity only. Confirm the fingerprint separately with the sender."});
      return 0;
    }
    if (command==="month") {
      const options=flags(rest,["month"]);
      if (!target || !options?.month) return usage();
      print(monthReport(load(target),options.month));
      return 0;
    }
    if (command==="export") {
      const options=flags(rest,["latest","full-history","out"]);
      if (!target || !options?.out) return usage();
      const file=recover(target,options);
      const output=reserveOutput(options.out,target);
      try { output.write(file); } finally { output.abort(); }
      console.log("Saved Passport recovered. Signing key fingerprint (SHA-256) "+verifyPassport(file));
      return 0;
    }
    if (command==="history" || command==="review") {
      const options=flags(rest,command==="history"?[]:["rule","decision","until"]);
      if (!target || !options || (command==="review" && Object.keys(options).length!==3)) return usage();
      print(command==="history"?inspectMemory(target):decide(target,options));
      return 0;
    }
    if (command==="benchmark") {
      if (!target || rest.length>99) return usage();
      print(benchmark([target,...rest].map(load)));
      return 0;
    }
    const kinds=["guard","repair","economics"];
    const opts=flags(args.slice(1),["out","project","release","latest","full-history",...kinds]);
    if (!opts) return usage();
    for (const kind of kinds) if (opts[kind]) opts[kind]=validateEvidence(kind,load(opts[kind]));
    const output=opts.out && reserveOutput(opts.out,command);
    try {
      const file=record(command,opts);
      const entry=file.payload.entries.at(-1);
      if (output) {
        output.write(file);
        console.log("Passport exported. Signing key fingerprint (SHA-256) " + verifyPassport(file));
        console.log("Coverage " + entry.status + ". Critical findings " + entry.counts.critical + ".");
      } else print(file);
      return entry.status!=="completed" ? 2 : entry.counts.critical ? 1 : 0;
    } finally { output?.abort(); }
  } catch (err) {
    // Never print a JSON parser error that could quote someone else's data.
    console.error(err.passport || err.fix ? err.message :
      command==="benchmark" && err.message.startsWith("A local benchmark") ? err.message :
      "Cannot process this Passport. Check the project, signature, fingerprint, local state and evidence files.");
    return 2;
  }
}
