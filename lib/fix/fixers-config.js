// Fixers for secrets, env files and database rules. The contract is docs/fix-all.md.
//
// Every `propose` is pure: it reads through ctx and returns edits, never writes. When the exact edit is
// not certain it returns steps instead.
import { proposeCommitted, proposeIgnore } from "./config-env.js";
import { SECRET_RULES, proposeDocs, proposeSecret } from "./config-secrets.js";
import { proposeRls } from "./config-sql.js";
import { manualOnly } from "./config-lex.js";

// The detectors behind these four are right about half the time (the precision gates in
// candidate-rules.js), and the right condition depends on what the data is for. So: steps, no edits.

function policySteps(ctx, f) {
  const table = /^[^:]+/.exec(f.value || "")?.[0] || "the table";
  return manualOnly("Check who this policy lets in", "The condition is true for every row, which is right for shared data and wrong for personal data.", [
    `Decide who should reach rows of ${table}. If it is meant to be open to this role, leave it.`,
    `If not, write a new migration that drops the policy from ${f.file}, line ${f.line}, and creates it again with a real condition, for example using ((select auth.uid()) = user_id), with your own owner column.`,
    "Use the same condition in with check, so a user cannot write a row that belongs to someone else.",
    "Try it as two different users before you run it on the live database.",
  ]);
}

function readSteps(ctx, f) {
  return manualOnly("Check which tables everyone may read", "These policies show every row, which is right for public content and wrong for personal data.", [
    `Go through the list: ${(f.value || "").replace(/^.*? on: /, "")}.`,
    "For each table with personal data, write a new migration that replaces the select policy with one for the owner, for example using ((select auth.uid()) = user_id), with your own owner column.",
    "Leave the tables that are public on purpose.",
  ]);
}

function firebaseSteps(ctx, f) {
  const json = /\.json$/.test(f.file);
  return manualOnly("Put a condition on this Firebase rule", "The rule has no condition, so anyone on the internet can use it without signing in.", [
    `Decide who needs the data behind ${f.file}, line ${f.line}. Public reading can be right. Public writing almost never is.`,
    json ? 'Replace true with a condition such as "auth != null && auth.uid === $uid", using the variable in your own path.'
      : "Replace the open condition with one such as request.auth != null && request.auth.uid == resource.data.ownerId, using your own field. For create, check request.resource.data instead.",
    "Signed in alone is not enough for personal data: any account would pass. Check the owner.",
    "Test it in the Firebase emulator or the Rules Playground, then deploy the rules.",
  ]);
}

function publicNameSteps(ctx, f) {
  return manualOnly("Check whether this browser variable is a secret", "A variable with a public prefix is copied into the code every visitor downloads.", [
    `Look up what ${f.value} holds. If the provider calls it publishable or public, leave it.`,
    "If it is a secret, revoke it and create a new one.",
    `Move the call that uses it (${f.file}, line ${f.line}) to a server route or function, and have the browser call that.`,
    "Give the server the new key under a name without the public prefix, and delete the old variable from your env files and host.",
    "Build and deploy again. Renaming the variable alone does not help if browser code still needs it.",
  ]);
}

export const fixers = [
  { id: "env-ignore", rules: ["env.not-ignored"], propose: proposeIgnore },
  { id: "env-committed", rules: ["env.committed"], propose: proposeCommitted },
  { id: "secret-steps", rules: SECRET_RULES, propose: proposeSecret },
  { id: "secret-in-docs", rules: ["secrets.in-docs"], propose: proposeDocs },
  { id: "supabase-rls", rules: ["supabase.rls-not-enabled"], propose: proposeRls },
  { id: "supabase-policy-steps", rules: ["supabase.permissive-policy"], propose: policySteps },
  { id: "supabase-read-steps", rules: ["supabase.public-read-policy"], propose: readSteps },
  { id: "firebase-steps", rules: ["firebase.open-rule"], propose: firebaseSteps },
  { id: "browser-variable-steps", rules: ["browser.public-secret-name"], propose: publicNameSteps },
];
