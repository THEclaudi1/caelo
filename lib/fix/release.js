// The only switch for applying fixes. On since 11 Dec 2026: one Quick Fix purchase covers every change in one plan for one project.
// Nothing outside this file can turn it on: no flag, environment variable or local file is read here.
import { QUICK_FIX_RELEASE } from "../quick-fix-release.js";
import { decodeGrant } from "../quick-fix.js";
import { fail } from "./project.js";

export const FIX_RELEASE = Object.freeze({ ...QUICK_FIX_RELEASE, enabled: true });

/** authorize() for applyPlan. covers(digest) checks the changes against the plan that the signed grant names. */
export const grantAuthorizer = (token, config = FIX_RELEASE) => (plan, covers) => {
  if (config.enabled !== true) fail("Applying fixes is not available yet. The preview and --undo are free.");
  return covers(decodeGrant(token, config));
};
