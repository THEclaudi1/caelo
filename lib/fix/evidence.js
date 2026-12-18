// Explicit local evidence exports contain aggregate counts, never source, paths or secret values.
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { VERSION } from "../version.js";
import { fail } from "./project.js";

const within = (root, file) => { const rel = path.relative(root, file); return !rel || !rel.startsWith(".." + path.sep) && rel !== ".." && !path.isAbsolute(rel); };

// The new file is empty until its permissions and open-file identity have been checked.
// Parent folder permissions are left as they are.
function protectEvidence(file) {
  if (process.platform !== "win32") return;
  const script = [
    "$ErrorActionPreference='Stop'",
    "$p=$env:CAELO_EVIDENCE_EXPORT",
    "$me=[Security.Principal.WindowsIdentity]::GetCurrent().User",
    "$acl=[System.IO.File]::GetAccessControl($p)",
    "if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @($me.Value,'S-1-5-32-544')){exit 1}",
    "$acl.SetAccessRuleProtection($true,$false)",
    "foreach($r in $acl.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier])){[void]$acl.RemoveAccessRuleAll($r)}",
    "$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($me,'FullControl','Allow'))",
    "[System.IO.File]::SetAccessControl($p,$acl)",
    "$acl=[System.IO.File]::GetAccessControl($p)",
    "if(-not $acl.AreAccessRulesProtected){exit 1}",
    "foreach($r in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -ne $me.Value){exit 1}}",
  ].join("; ");
  const shell = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const checked = spawnSync(shell, ["-NoProfile", "-NonInteractive", "-Command", script], {
    cwd: path.dirname(process.execPath), env: { ...process.env, CAELO_EVIDENCE_EXPORT: file },
    timeout: 10_000, windowsHide: true, stdio: "ignore",
  });
  if (checked.status !== 0) throw new Error();
}

/** Reserve a new ordinary file before doing work. The destination must be outside the project. */
export function evidenceFile(output, project, excluded = []) {
  const root = fs.realpathSync(project);
  let file, fd;
  try {
    const absolute = path.resolve(output);
    file = path.join(fs.realpathSync(path.dirname(absolute)), path.basename(absolute));
    if ([root, ...excluded.map((folder) => fs.realpathSync(folder))].some((folder) => within(folder, file))) fail("Choose an evidence file outside the project so it cannot alter the scan or repair.");
    fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), 0o600);
  } catch (error) {
    if (error.fix) throw error;
    fail("The evidence file must be new, outside the project, in an existing writable folder. Nothing was changed.");
  }
  const identity = fs.fstatSync(fd, { bigint: true });
  let finished = false;
  const removeOwnFile = () => {
    const current = fs.lstatSync(file, { throwIfNoEntry: false, bigint: true });
    if (current?.dev === identity.dev && current?.ino === identity.ino && current.isFile()) fs.unlinkSync(file);
  };
  const checkIdentity = () => {
    const opened = fs.fstatSync(fd, { bigint: true });
    const current = fs.lstatSync(file, { bigint: true });
    for (const stat of [opened, current]) {
      if (!stat.isFile() || stat.nlink !== 1n || stat.dev !== identity.dev || stat.ino !== identity.ino ||
          (process.platform !== "win32" && (stat.uid !== BigInt(process.getuid()) || stat.mode & 0o077n))) throw new Error();
    }
  };
  try {
    checkIdentity();
    protectEvidence(file);
    checkIdentity();
  } catch {
    fs.closeSync(fd);
    removeOwnFile();
    fail("Cannot create a private evidence export. Choose a new file in a writable local folder. Nothing was changed.");
  }
  return {
    write(data) {
      if (finished) fail("The evidence file was already closed.");
      try {
        const text = JSON.stringify(data, null, 2) + "\n";
        checkIdentity();
        fs.writeFileSync(fd, text);
        fs.fsyncSync(fd);
        checkIdentity();
      } catch {
        fs.closeSync(fd); finished = true;
        removeOwnFile();
        fail("The operation completed, but its evidence could not be saved. Review the printed result before retrying.");
      }
      fs.closeSync(fd); finished = true;
    },
    abort() {
      if (finished) return;
      fs.closeSync(fd); finished = true;
      removeOwnFile();
    },
  };
}

export function repairReceipt(result, { undo = false, at = new Date().toISOString() } = {}) {
  const outcome = undo ? "undone" : result.rolledBack ? "rolled-back" : "applied";
  return {
    format: "caelo-repair/v1",
    summary: { at, outcome, changedFiles: undo ? result.restored.length : result.evidence?.changedFiles ?? 0,
      remaining: undo ? null : result.remaining.length, manual: undo ? null : result.manual.length },
    caelo: VERSION,
    verification: undo ? null : result.evidence ?? null,
    scores: undo ? null : { before: result.before, after: result.after },
    skippedChanges: undo ? null : (result.skipped ?? []).length,
    recovered: result.recovered === true || result.interrupted === true,
    keptEdits: undo ? result.kept.length : 0,
    nextSteps: undo ? ["The restored files have their earlier contents and issues. Scan again before deployment."] : [
      "Review the local repair output for findings still open and manual steps.",
      "Revoke exposed credentials at their provider. A code edit does not revoke a credential.",
      "Run the project's own tests before deployment.",
      ...(result.rolledBack ? [] : ["Restore the prior files with caelo --fix <path> --undo. Use --keep-edits to preserve subsequent edits."]),
    ],
    limits: ["This local record reports known pattern checks. It is not a security certification.", "Only counts are exported. File paths, code, credential values and custom instructions are excluded."],
  };
}
