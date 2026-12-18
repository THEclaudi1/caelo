// What an interactive terminal may add below a finished report: one sign-in offer, or one relevant note
// about Guard. No network code is loaded here unless the person says yes to signing in.
import readline from "node:readline";
import { loadSession, promptsOff, setPrompts } from "./account-store.js";

const CI = ["CI", "CONTINUOUS_INTEGRATION", "GITHUB_ACTIONS", "GITLAB_CI", "TF_BUILD", "BUILD_NUMBER", "TEAMCITY_VERSION", "PRE_COMMIT"];
const ANSWER_TIME = 30_000;
const set = (name) => !["", "0", "false"].includes((process.env[name] ?? "").toLowerCase());

export const inCi = () => CI.some(set);
export const offersEnabled = () => !set("CAELO_NO_PROMPTS") && !promptsOff();
const interactive = () => Boolean(process.stdin.isTTY && process.stdout.isTTY) && !inCi();

/** One sentence tied to a serious finding, limited to what Guard does. Null when nothing relevant was found. */
export function guardNote(result) {
  if (result.status !== "completed" || result.truncated) return null;
  const serious = result.findings.filter((f) => f.severity === "critical" || f.severity === "high");
  if (!serious.length) return null;
  return serious.some((f) => f.ruleId.startsWith("supabase."))
    ? "This scan read your SQL files. Caelo Guard (US$249/month) checks SQL changes in one GitHub repository on default-branch pushes and pull requests. Each additional repository is US$99/month. See: caelo guard"
    : "Caelo Guard (US$249/month) scans pushes to your default branch and pull requests in one GitHub repository. Each additional repository is US$99/month. See: caelo guard";
}

function ask(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    let answer = "";
    // An unattended terminal moves on by itself, so a script run by hand is never stuck here.
    const timer = setTimeout(() => { process.stdout.write("\n"); rl.close(); }, ANSWER_TIME);
    rl.on("SIGINT", () => { process.stdout.write("\n"); rl.close(); });
    rl.on("close", () => { clearTimeout(timer); process.stdin.pause(); resolve(answer.trim().toLowerCase()); });
    rl.question(question, (text) => { answer = text; rl.close(); });
  });
}

export async function afterScan(result, { offered }) {
  if (!interactive()) return;
  const session = loadSession();
  if (session) {
    const note = !offered && session.offerGuard && guardNote(result);
    if (note) console.log(`\n${note}\nHide notes like this: caelo prompts off`);
    return;
  }
  const exitCode = process.exitCode;
  const stop = () => process.exit(exitCode);
  process.on("SIGINT", stop);
  try {
    console.log("\nOptional: sign in to see your Caelo plan and purchases in this terminal. Scans stay free, and nothing from this scan is sent. Enter your password only in the browser at caelo.sh.");
    const answer = await ask("Sign in now? (y = yes, Enter = not now, never = stop asking) ");
    if (answer === "never") {
      setPrompts(false);
      console.log("Caelo will not ask again. Turn offers back on with caelo prompts on.");
    } else if (answer === "y" || answer === "yes") {
      const { login } = await import("./account-cli.js");
      await login({ offered });
    }
  } catch (error) {
    console.error(error.message);
  } finally {
    process.off("SIGINT", stop);
    process.exitCode = exitCode;
  }
}
