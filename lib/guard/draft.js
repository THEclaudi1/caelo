import fs from "node:fs";
import path from "node:path";
import { git, readOrdinary } from "../quick-fix.js";
import { projectRoot, readFile } from "../fix/project.js";
import { openState, loadOffer, loadPlan, readSalt, sha, unfinished, withLock } from "../fix/state.js";
import { grantAuthorizer, FIX_RELEASE } from "../fix/release.js";

const USAGE = "usage: caelo guard draft <project> --preview <reviewed-id> --digest <paid-plan-digest> [--pushed-branch <branch> --base <branch>]\nPipe the Quick Fix grant on stdin. Produces a local PR proposal only; never pushes or creates a PR.";
const branchName = value => typeof value === "string" && value.length <= 150 && /^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(value) &&
  !value.includes("..") && !value.includes("//") && !value.endsWith("/") && !value.endsWith(".") && value.split("/").every(part => part && !part.endsWith(".lock") && !part.startsWith("."));
const ensure = condition => { if (!condition) throw new Error("Draft proposal could not be verified."); };

// Testable core uses the same signed grant authorizer as paid apply. CLI never
// accepts issuer keys, authorizers or state paths from flags or environment.
export function prepareDraft({ root, preview, digest, grant, repository, pushedBranch, base = "main", dir, config = FIX_RELEASE }) {
  ensure(/^[a-f0-9]{32}$/.test(preview) && /^[a-f0-9]{64}$/.test(digest));
  ensure(typeof repository === "string" && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository) && !repository.split("/").some(part => part === "." || part === ".."));
  ensure(branchName(base) && (pushedBranch === undefined || branchName(pushedBranch)));
  root = projectRoot(root);
  const top = git(root, ["rev-parse", "--show-toplevel"]).stdout.trim();
  ensure(fs.realpathSync.native(top) === root);
  const remotes = git(root, ["config", "--local", "--get-all", "remote.origin.url"]).stdout.trim().split(/\r?\n/);
  ensure(remotes.length === 1);
  const remote = /^(?:https:\/\/github\.com\/|git@github\.com:)([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+?)(?:\.git)?$/.exec(remotes[0]);
  ensure(remote && remote[1].toLowerCase() === repository.toLowerCase());
  if (pushedBranch !== undefined) {
    ensure(pushedBranch !== base);
    // Only local remote-tracking evidence is read. A human must already have
    // pushed this named branch; no fetch or remote probe runs here.
    const remoteHead = git(root, ["rev-parse", "--verify", `refs/remotes/origin/${pushedBranch}^{commit}`]).stdout.trim();
    const localHead = git(root, ["rev-parse", "--verify", `refs/heads/${pushedBranch}^{commit}`]).stdout.trim();
    ensure(/^[a-f0-9]{40,64}$/.test(remoteHead) && remoteHead === localHead);
  }
  const state = openState(root, dir);
  return withLock(state.lock, () => {
    ensure(!unfinished(state));
    let record;
    ensure(grantAuthorizer(grant, config)({ id: preview, digest }, paidDigest => {
      ensure(paidDigest === digest);
      record = loadOffer(state, paidDigest);
      return Boolean(record);
    }) === true);
    const saved = loadPlan(state, preview);
    ensure(saved.v === 2 && saved.project === state.key && Array.isArray(saved.findings));
    const findings = saved.findings.map(({ keys, ...finding }) => finding);
    ensure(sha(JSON.stringify([readSalt(state), digest, "completed", findings])).slice(0, 32) === preview);
    const journal = JSON.parse(readOrdinary(state.last, 200000000).bytes.toString("utf8"));
    ensure(journal.v === 1 && Array.isArray(journal.files) && journal.files.length > 0 && journal.files.length <= 10000);
    const permitted = new Set(record.files.map(file => file.file));
    const seen = new Set();
    for (const file of journal.files) {
      ensure(typeof file.file === "string" && permitted.has(file.file) && !seen.has(file.file) && typeof file.after === "string");
      seen.add(file.file);
      const current = readFile(root, file.file);
      const after = Buffer.from(file.after, "base64");
      ensure(after.toString("base64") === file.after && current && current.bytes.equals(after));
    }
    const compare = pushedBranch === undefined ? null : `https://github.com/${repository}/compare/${encodeURIComponent(base)}...${encodeURIComponent(pushedBranch)}?expand=1`;
    const proposal = ["# Draft PR proposal", "", "Title: Review paid Caelo repairs", "",
      `The paid grant matches the reviewed preview. Current bytes match the last completed local apply for ${journal.files.length} plan-covered files.`,
      "", "Review the actual diff and run your trusted checks before publishing. The local apply journal is not a signed proof of repair, and this proposal does not attest that a branch contains only these changes.",
      "", "Manual steps remain open. Exposed credentials still require provider rotation. Rollback is available through caelo undo while the apply record remains available.",
      "", ...(compare ? ["GitHub comparison for the explicitly named, previously pushed branch:", compare,
        "Local and origin tracking refs match. Remote freshness and branch contents were not checked over the network.",
        "Inspect the comparison, choose Create pull request, then choose Create draft pull request. Keep merging subject to human review."] :
        ["Review and commit only the intended changes on a dedicated branch using your trusted Git workflow. Push it explicitly, then rerun with --pushed-branch and --base to obtain a comparison link."]),
      "", "No project files, index, branch, commits or remote state were changed. No PR was created.", ""].join("\n");
    return { proposal, compare, changedFiles: journal.files.length };
  });
}

export async function runDraft(args, env = process.env) {
  if (args.length === 1 && args[0] === "--help") { console.log(USAGE); return 0; }
  const options = {};
  for (let i = 0; i < args.length; i++) {
    const option = { "--preview": "preview", "--digest": "digest", "--pushed-branch": "pushedBranch", "--base": "base" }[args[i]];
    if (option && options[option] === undefined && args[i + 1] && !args[i + 1].startsWith("--")) options[option] = args[++i];
    else if (!args[i].startsWith("-") && options.root === undefined) options.root = args[i];
    else { console.error(USAGE); return 64; }
  }
  if (!options.root || !/^[a-f0-9]{32}$/.test(options.preview) || !/^[a-f0-9]{64}$/.test(options.digest) ||
      (options.pushedBranch !== undefined && !branchName(options.pushedBranch)) || (options.base !== undefined && !branchName(options.base))) {
    console.error(USAGE); return 64;
  }
  try {
    // Avoid displaying a grant in a visible terminal; piped stdin is required.
    ensure(!process.stdin.isTTY);
    let input = "";
    for await (const chunk of process.stdin) {
      input += chunk.toString("utf8"); ensure(input.length <= 4098);
    }
    const grant = input.trim(); ensure(grant.length > 0 && !/\s/.test(grant));
    const result = prepareDraft({ ...options, grant, repository: env.GITHUB_REPOSITORY });
    console.log(result.proposal); return 0;
  } catch {
    console.error("Draft proposal incomplete. Verify the exact reviewed preview, signed paid grant, unchanged completed apply, and matching GitHub origin. No PR was created.");
    return 2;
  }
}
