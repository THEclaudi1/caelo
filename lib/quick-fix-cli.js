import { applyFix, previewFix } from "./quick-fix.js";
import { inCi } from "./after-scan.js";

async function readGrant(stream) {
  if (stream.isTTY) process.stderr.write("Paste the grant and press Enter. Input is hidden.\n");
  const wasRaw = stream.isRaw === true;
  if (stream.isTTY) stream.setRawMode(true);
  let value = "";
  try {
    for await (const chunk of stream.iterator({ destroyOnReturn: false })) {
      for (const byte of chunk) {
        if (byte === 10 || byte === 13) return value;
        if (byte === 3 || byte === 4) throw new Error("Cancelled");
        if (byte === 8 || byte === 127) { value = value.slice(0, -1); continue; }
        if (byte < 33 || byte > 126 || value.length >= 4096) throw new Error("Invalid grant input");
        value += String.fromCharCode(byte);
      }
    }
    return value;
  } finally {
    if (stream.isTTY && !stream.destroyed) { stream.setRawMode(wasRaw); stream.pause(); }
  }
}

// In a signed-in terminal the paid code can come straight from caelo.sh. The server checks the account and
// the payment, and applyFix checks the signature, so nothing stored locally can stand in for a purchase.
async function purchasedGrant(project) {
  if (!process.stdin.isTTY) return null;
  const { loadSession } = await import("./account-store.js");
  const session = loadSession();
  if (!session) return null;
  let claimDigest;
  try { claimDigest = previewFix(project).claim; } catch { return null; }
  if (!claimDigest) return null;
  const { callApi } = await import("./account-api.js");
  try {
    const { grant } = await callApi("grant", { claimDigest }, session.token);
    if (typeof grant !== "string") return null;
    console.error("Found your purchase on caelo.sh (signed in as " + session.username + ").");
    return grant;
  } catch (error) {
    console.error(error.status === 404 ? "No purchase of this fix was found for " + session.username + "." : error.message);
    return null;
  }
}

export async function runQuickFix(argv) {
  const preview = argv.includes("--preview-fix");
  const apply = argv.includes("--apply-fix");
  if (!preview && !apply) return false;
  const usage = "Usage: caelo --preview-fix <project> [--file relative/.env] or caelo --apply-fix <project> (grant on stdin)";
  const flags = argv.filter(a => a === "--preview-fix" || a === "--apply-fix");
  const options = argv.filter(a => a !== "--preview-fix" && a !== "--apply-fix");
  const fileAt = options.indexOf("--file");
  let file;
  if (preview && fileAt >= 0) {
    file = options[fileAt + 1];
    options.splice(fileAt, 2);
  }
  if (flags.length !== 1 || options.length !== 1 || options[0].startsWith("-") || (fileAt >= 0 && (!file || file.startsWith("-")))) {
    console.error(usage);
    process.exitCode = 64;
    return true;
  }
  try {
    if (preview) {
      const plan = previewFix(options[0], { file });
      console.log("Preview for " + plan.file + "\nAdd one line to the repository's root .gitignore:\n+ " + plan.rule);
      if (plan.checkout) {
        console.log("You can make this change yourself. Quick Fix costs $39 for every change in one repair plan for one project. This legacy preview covers only this rule; use caelo --fix . for a full plan.");
        console.log("Check checkout availability at " + plan.checkout);
        console.log("After payment, run npx caelo --apply-fix . from the same project. Paste the grant when prompted, or run caelo login first and Caelo fetches it for you.");
      } else {
        console.log("You can add the line yourself, then rerun npx caelo . from the project folder to verify the change.");
      }
    } else {
      if (process.stdin.isTTY && (inCi() || !process.stdout.isTTY || !process.stderr.isTTY)) {
        console.error("Noninteractive repair requires a grant on standard input. Pipe a grant or retry in an interactive terminal.");
        process.exitCode = 2;
        return true;
      }
      const token = await purchasedGrant(options[0]) ?? await readGrant(process.stdin);
      const result = applyFix(options[0], token);
      console.log((result.already ? "Already applied. " : "") + "Git and a complete Caelo rescan verified the ignore rule for " + result.file + ".");
      console.log("Findings remaining in this scan: " + result.remaining + ". Rotate any credentials that may already have been exposed.");
    }
  } catch (error) {
    console.error(error.quickFix ? error.message : "Quick Fix could not finish. Check the grant, project, and preview before retrying.");
    process.exitCode = 2;
  }
  return true;
}
