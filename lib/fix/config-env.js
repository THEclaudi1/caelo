// Ignore rules for env files.
//
// The rule is the exact path (/apps/web/.env), not `.env*`: it cannot hide .env.example or a settings
// file the team commits on purpose.
//
// Tier. An ignore rule for a file git does not track changes nothing in git, in a git-based deploy or in
// CI, because the file was never there. It can change a deploy that uploads the folder: the command line
// tools of Vercel, Railway, Google Cloud, Expo and Elastic Beanstalk skip what .gitignore lists, and
// Turborepo and Nx leave ignored files out of their cache keys. So it is `safe` only when git confirms
// the file is untracked and the project shows no trace of those tools, and `review` otherwise.
import { gitignoreVerdict } from "../git.js";
import { isEnvFile } from "../rules.js";
import { appendLines, dirOf, inDir, manualOnly, perContext, upFrom } from "./config-lex.js";

const UPLOAD_FILE_RE = /(?:^|\/)(?:vercel\.json|now\.json|\.vercelignore|railway\.(?:json|toml)|nixpacks\.toml|app\.ya?ml|\.gcloudignore|cloudbuild\.ya?ml|eas\.json|\.easignore|\.ebignore|turbo\.jsonc?|nx\.json)$|(?:^|\/)\.(?:elasticbeanstalk|ebextensions)\//;
const UPLOAD_COMMAND_RE = /\bvercel(?:@\S{1,40})?\s{1,20}(?:deploy|build|--prod|--yes|-y|\.)|\b(?:npx|bunx|pnpm dlx)\s{1,20}vercel\b|"\s{0,20}:\s{0,20}"vercel\b|\brailway\s{1,20}up\b|\bgcloud\s{1,20}(?:beta\s{1,20})?(?:app|run|functions|builds)\s{1,20}(?:deploy|submit)\b|\beas\s{1,20}(?:build|update)\b|\beb\s{1,20}deploy\b/;
const COMMAND_FILE_RE = /(?:^|\/)(?:package\.json|Makefile|justfile|Taskfile\.ya?ml|README[^/]*|DEPLOY[^/]*|CLAUDE\.md|AGENTS\.md)$|\.(?:sh|ps1|bat)$|(?:^|\/)\.github\/workflows\/[^/]+$/i;

/** Whether something in the project uploads or caches by .gitignore. */
const readsGitignore = perContext((ctx) => {
  const files = ctx.files();
  if (files.some((f) => UPLOAD_FILE_RE.test(f))) return true;
  // .vercel is what `vercel` leaves in a folder it deploys. The scanner skips it, so ask by name.
  const dirs = new Set(["", ...files.filter((f) => /(?:^|\/)package\.json$/.test(f)).map(dirOf)]);
  for (const d of dirs) if (ctx.exists(inDir(d, ".vercel/project.json")) || ctx.exists(inDir(d, ".vercel/repo.json"))) return true;
  return files.some((f) => COMMAND_FILE_RE.test(f) && UPLOAD_COMMAND_RE.test(ctx.read(f) || ""));
});

export const ignoreRule = (rel) => "/" + rel.replace(/([*?[\]#! ])/g, "\\$1");

/** Whether a rule in the root .gitignore can decide about this file. */
function rootDecides(ctx, rel) {
  if (/[\\\u0000-\u001f\u007f]/.test(rel) || ignoreRule(rel).length > 256) return false;
  for (const d of upFrom(rel)) {
    if (!d) return true;
    if (ctx.exists(`${d}/.git`)) return false; // another repository, with its own rules
    const nested = `${d}/.gitignore`;
    // A nested file that has an opinion (a "!" line) overrides the root.
    if (ctx.exists(nested) && gitignoreVerdict(ctx.read(nested) ?? "!*", rel.slice(d.length + 1)) !== null) return false;
  }
  return true;
}

/** Every env file an ignore rule would settle, by tier, so one edit covers them all. */
const plan = perContext((ctx) => {
  const tiers = { safe: [], review: [] };
  const files = new Set(ctx.findings.filter((f) => f.ruleId === "env.not-ignored" || (/^secrets\./.test(f.ruleId) && isEnvFile(f.file))).map((f) => f.file));
  for (const f of [...files].sort()) {
    if (ctx.read(f) === null || ctx.tracked(f) === true || ctx.ignored(f) !== false || !rootDecides(ctx, f)) continue;
    tiers[ctx.tracked(f) === false && !readsGitignore(ctx) ? "safe" : "review"].push(f);
  }
  return tiers;
});

const ROTATE = "If this file was ever committed or shared, revoke every secret in it and issue new ones.";

/** The proposal for an env file that git does not ignore. Also settles key findings inside that file. */
export function proposeIgnore(ctx, finding) {
  const rel = finding.file;
  if (ctx.read(rel) === null) return null;
  if (ctx.tracked(rel) === true) return proposeCommitted(ctx, finding);
  const tiers = plan(ctx);
  const tier = tiers.safe.includes(rel) ? "safe" : tiers.review.includes(rel) ? "review" : null;
  const current = ctx.read(".gitignore");
  if (!tier || (current === null && ctx.exists(".gitignore"))) {
    return manualOnly("Keep this env file out of git", "The root .gitignore does not decide about this file, so Caelo does not edit it.", [
      `Make the .gitignore nearest to ${rel} ignore it, and remove any line there that starts with ! and brings it back.`, ROTATE]);
  }
  const files = tiers[tier];
  const rules = files.map(ignoreRule);
  const unsure = files.some((f) => ctx.tracked(f) !== false);
  return {
    tier,
    title: files.length > 1 ? `Ignore ${files.length} env files in git` : "Ignore the env file in git",
    why: unsure ? "Nothing stops git from committing this file, and there is no git data here to show whether it already was."
      : tier === "safe" ? "Git does not track this file yet, and the next `git add .` would commit its secrets."
        : "The next `git add .` would commit its secrets, but this project uses a tool that skips ignored files, so a deploy or build from this folder may stop seeing it.",
    edits: [current === null ? { file: ".gitignore", create: true, text: rules.join("\n") + "\n" } : appendLines(".gitignore", current, rules)],
    secrets: [],
    manual: ["If you deploy by uploading this folder from your machine, set these variables in the host's settings: an ignored file may no longer be uploaded.", ROTATE],
  };
}

/**
 * Git tracks the file. Ignoring it changes nothing until it leaves the index, which Caelo never touches,
 * so an edit here could not clear the finding and would be rolled back. The rule is the first step instead.
 */
export function proposeCommitted(ctx, finding) {
  const rel = finding.file;
  if (ctx.read(rel) === null) return null;
  const quoted = `"${rel.replace(/(["\\$`])/g, "\\$1")}"`;
  return manualOnly("Take the env file out of git", "Git already tracks this file, so its secrets are in the repository and its history, and only you can remove them.", [
    "Revoke or rotate every secret in the file first. Anyone who has the repository has them.",
    "Set the new values where the app runs. A host that deploys from git has been reading them from this file.",
    `Add this line to the root .gitignore: ${ignoreRule(rel)}`,
    `Stop tracking the file but keep your copy: git rm --cached -- ${quoted}`,
    "Commit both changes.",
    "The old values stay in git history. If the repository is or was shared, remove the file from history with git filter-repo, then ask everyone to clone again.",
  ]);
}
