import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

/** True when `child` is `parent` or somewhere below it. */
export function isInside(parent, child) {
  const relative = path.relative(parent, child);
  return !path.isAbsolute(relative) && relative !== ".." && !relative.startsWith(".." + path.sep);
}

/** Creates or checks a folder that only the current user can open. It must be outside `root`, when given. */
export function privateDir(dir, root, label, fail) {
  if (!path.isAbsolute(dir) || (root && isInside(root, dir))) fail(`${label} must be outside the scanned repository.`);
  const created = fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = fs.lstatSync(dir);
  if (st.isSymbolicLink() || !st.isDirectory() || path.relative(dir, fs.realpathSync.native(dir)) !== "") fail(`${label} is unavailable.`);
  if (process.platform === "win32") {
    // Windows ignores POSIX creation modes. Protect the folder with the current user's SID.
    const setAcl = [
      "$ErrorActionPreference='Stop'",
      "$p=$env:CAELO_PRIVATE_PLAN_DIR",
      "$me=[Security.Principal.WindowsIdentity]::GetCurrent().User",
      "$acl=[System.IO.Directory]::GetAccessControl($p)",
      "if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @($me.Value,'S-1-5-32-544')) {exit 1}",
      "if ($env:CAELO_NEW_PLAN_DIR -eq 'yes') {" +
        "$acl.SetAccessRuleProtection($true,$false);" +
        // A new folder can also carry explicit grants for other accounts (some machines add them to every
        // new folder). Remove them too, so only the current user is allowed in.
        "foreach ($r in @($acl.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier]))) {if ($r.IdentityReference.Value -ne $me.Value) {[void]$acl.RemoveAccessRuleAll($r)}};" +
        "$rule=[Security.AccessControl.FileSystemAccessRule]::new($me,'FullControl','ContainerInherit,ObjectInherit','None','Allow');" +
        "$acl.AddAccessRule($rule); [System.IO.Directory]::SetAccessControl($p,$acl); $acl=[System.IO.Directory]::GetAccessControl($p) }",
      "$rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])",
      "foreach ($rule in $rules) {if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @($me.Value,'S-1-5-18','S-1-5-32-544')) {exit 1}}",
    ].join("; ");
    const shell = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    const check = spawnSync(shell, ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", setAcl], {
      cwd: path.dirname(process.execPath), env: { ...process.env, CAELO_PRIVATE_PLAN_DIR: dir, CAELO_NEW_PLAN_DIR: created ? "yes" : "no" },
      timeout: 10_000, windowsHide: true, stdio: "ignore",
    });
    if (check.error || check.signal || check.status === null) {
      fail(`${label}: Windows permissions could not be verified${check.error?.code === "ETIMEDOUT" ? " within 10 seconds" : ""}. Cannot continue without verifying private state permissions. Try again when the system is less busy.`);
    }
    if (check.status !== 0) fail(`${label} must be private to your Windows user.`);
  } else if (st.uid !== process.getuid() || (st.mode & 0o077)) fail(`${label} must be private to your user.`);
}
