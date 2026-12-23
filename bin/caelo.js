#!/usr/bin/env node
// Caelo: see straight to the bottom of your code. CLI + MCP entry.
//   npx caelo <path>          scan a folder and print the report
//   npx caelo <path> --json   same result as JSON
//   npx caelo --mcp           run as an MCP server over stdio (for Cursor / Claude Code / etc.)
import { existsSync, statSync } from "node:fs";
import path from "node:path";
import { scanDir } from "../lib/scan.js";
import { formatReport, toJson } from "../lib/report.js";
import { VERSION } from "../lib/version.js";

const USAGE = `usage:
  caelo <path>           scan a folder and print the report
  caelo <path> --json    print the result as JSON (findings only, nothing else)
  caelo connect <client> print local MCP settings (caelo connect --help lists clients)
  caelo passport <path>  create a signed, local release history (see caelo passport --help)
  caelo --mcp            run as an MCP server over stdio
  caelo pocket --help    review existing security evidence offline
  caelo fix [path]       review and approve repairs for this project
  caelo undo [path]      undo the last repair for this project
  caelo --fix <path>     preview repairs as diffs; writes nothing to the project
  caelo --fix <path> --apply [--include 2,5]          apply the safe repairs and the ones you name with a paid grant
  caelo --fix <path> --apply --all <id>               apply every supported repair in that reviewed preview with a paid grant
  caelo --fix <path> --undo [--keep-edits]            put the files of the last apply back
  add --receipt <file>   save local counts after an apply or undo
  caelo --preview-fix <path> [--file relative/.env]   preview one eligible .gitignore change
  caelo --apply-fix <path>                            apply the previewed rule with a grant on stdin
  caelo login            sign in through caelo.sh (optional; scans never need an account)
  caelo account          show your plan, what it includes and your purchases
  caelo guard            check access and show where to open Guard in your browser
  caelo guard ci [path]  run Caelo Guard in CI (see docs/guard-ci.md; local results print without Guard)
  add --evidence <file>  export the Guard comparison for a Passport
  caelo guard spend      compare provider.jsonl with app.jsonl locally (see guard spend --help)
  caelo guard watch      run approved business checks (see guard watch --help)
  caelo guard weekly     summarize the last seven days of signed runs
  caelo guard heartbeat  check for a missing, incomplete or late run
  caelo guard draft      prepare a Guard repair proposal for review
  caelo logout           sign this computer out
  caelo prompts off      hide sign-in and paid offers (caelo prompts on shows them again)
  caelo --version        print the version
  caelo --help           print this help

exit codes: 0 no critical findings, 1 at least one critical finding, 2 incomplete coverage or internal error, 64 bad usage`;

const FLAGS = new Set(["--mcp", "--json", "--help", "-h", "--version", "-v"]);

const ACCOUNT_COMMANDS = new Set(["login", "logout", "account", "guard"]);

// A script may already scan a folder called "account". Outside a terminal an existing folder wins;
// in a terminal, `caelo ./account` scans it.
function isAccountCommand(argv) {
  if (argv.length === 2 && argv[0] === "prompts") return argv[1] === "on" || argv[1] === "off";
  if (argv.length !== 1 || !ACCOUNT_COMMANDS.has(argv[0])) return false;
  return Boolean(process.stdin.isTTY && process.stdout.isTTY) || !statSync(argv[0], { throwIfNoEntry: false })?.isDirectory();
}

function isRepairCommand(argv) {
  if (!["fix", "undo"].includes(argv[0])) return false;
  // Preserve scripts that scan folders with these names. Explicit ./fix and ./undo always scan.
  const scan = argv.length === 1 || (argv.length === 2 && argv[1] === "--json");
  return !scan || Boolean(process.stdin.isTTY && process.stdout.isTTY) || !statSync(argv[0], { throwIfNoEntry: false })?.isDirectory();
}

async function main() {
  const argv = process.argv.slice(2);
  // Keep "caelo pocket" and "caelo pocket --json" available for existing project folders.
  const folderForm = argv.length === 1 || (argv[1]?.startsWith("-") && !["-h", "--help"].includes(argv[1]));
  if (argv[0] === "pocket" && !(folderForm && statSync("pocket", { throwIfNoEntry: false })?.isDirectory())) {
    const { runPocketReview } = await import("../lib/pocket-review.js");
    process.exitCode = await runPocketReview(argv.slice(1));
    return;
  }
  if (isRepairCommand(argv)) {
    const { runRepair } = await import("../lib/fix/cli.js");
    process.exitCode = await runRepair(argv);
    return;
  }
  if (argv[0] === "connect" && argv.length === 2 && argv[1] !== "--json") {
    const { connect } = await import("../lib/connect.js");
    process.exitCode = connect(argv[1]);
    return;
  }
  if (argv[0] === "passport" && argv.length > 1 && argv[1] !== "--json") {
    const { runPassport } = await import("../lib/passport-cli.js");
    process.exitCode = runPassport(argv.slice(1));
    return;
  }
  if (argv.includes("--preview-fix") || argv.includes("--apply-fix")) {
    const { runQuickFix } = await import("../lib/quick-fix-cli.js");
    await runQuickFix(argv);
    return;
  }
  if (argv.includes("--fix")) {
    const { runFix } = await import("../lib/fix/cli.js");
    process.exitCode = await runFix(argv);
    return;
  }
  if (argv[0] === "guard" && ["watch","weekly","heartbeat","baseline","verify","draft","init"].includes(argv[1])) {
    const { runWatch } = await import("../lib/guard/watch.js");
    process.exitCode = await runWatch(argv.slice(1));
    return;
  }
  if (argv[0] === "guard" && argv[1] === "spend") {
    const { runGuardSpend } = await import("../lib/guard-spend.js");
    process.exitCode = await runGuardSpend(argv.slice(2));
    return;
  }
  if (argv[0] === "guard" && argv[1] === "ci") {
    const { runGuardCi } = await import("../lib/guard-ci.js");
    process.exitCode = await runGuardCi(argv.slice(2));
    return;
  }
  if (isAccountCommand(argv)) {
    const { runAccount } = await import("../lib/account-cli.js");
    process.exitCode = await runAccount(argv);
    return;
  }
  const flags = argv.filter((a) => a.startsWith("-"));
  const paths = argv.filter((a) => !a.startsWith("-"));

  const unknown = flags.find((f) => !FLAGS.has(f));
  if (unknown) {
    console.error(`unknown option: ${unknown}\n\n${USAGE}`);
    process.exitCode = 64;
    return;
  }
  if (flags.includes("--help") || flags.includes("-h")) {
    console.log(USAGE);
    return;
  }
  if (flags.includes("--version") || flags.includes("-v")) {
    console.log(VERSION);
    return;
  }
  if (flags.includes("--mcp")) {
    const { startMcp } = await import("../lib/mcp.js");
    await startMcp();
    return; // stays alive on stdio
  }
  if (paths.length !== 1) {
    console.error(`${paths.length ? "expected exactly one path" : "missing path"}\n\n${USAGE}`);
    process.exitCode = 64;
    return;
  }
  const target = paths[0];
  const root = path.resolve(target);
  if (!existsSync(root) || !statSync(root).isDirectory()) {
    console.error(`not a directory: ${target}`);
    process.exitCode = 64;
    return;
  }
  const result = scanDir(root);
  process.exitCode = result.findings.some((f) => f.severity === "critical") ? 1 : result.status === "partial" ? 2 : 0;
  if (flags.includes("--json")) {
    console.log(JSON.stringify(toJson(result), null, 2));
    return;
  }
  const { eligibleFix } = await import("../lib/quick-fix.js");
  const { afterScan, offersEnabled } = await import("../lib/after-scan.js");
  const offers = offersEnabled();
  const quickFix = eligibleFix(result)?.enrollment;
  const { loadFixers } = await import("../lib/fix/load.js");
  const { fixableCount } = await import("../lib/fix/engine.js");
  const fixable = fixableCount(root, result, await loadFixers());
  console.log(formatReport(result, { footer: true, quickFix, offers, fixable }));
  // Interactive terminals only. Never changes the exit code set above.
  if (offers) await afterScan(result, { offered: quickFix === true });
}

main().catch((err) => {
  // The message can name a file path but never file contents.
  console.error(`caelo: internal error: ${err && err.message ? err.message : err}`);
  process.exitCode = 2;
});
