// One run at a time for each project. The lock holds the number of the process that made it, in the format
// Quick Fix reads. A leftover lock must never block for good: a number can belong to a newer program by now.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fail } from "./project.js";

const drop = (file) => fs.rmSync(file, { force: true });
const ageOf = (file) => { const st = fs.statSync(file, { throwIfNoEntry: false }); return st ? Date.now() - st.mtimeMs : 0; };

/** When a process started, in milliseconds, or null when the system does not say. */
function startedAt(pid) {
  if (pid === process.pid) return Date.now() - process.uptime() * 1000;
  try {
    if (process.platform === "linux") {
      const ticks = Number(fs.readFileSync(`/proc/${pid}/stat`, "utf8").replace(/^.*\)/s, "").trim().split(/\s+/)[19]);
      const boot = Number(/^btime (\d+)$/m.exec(fs.readFileSync("/proc/stat", "utf8"))[1]);
      return (boot + ticks / 100) * 1000 || null;
    }
    const windows = process.platform === "win32";
    const [program, args] = windows
      ? [path.join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
        ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", `(Get-CimInstance Win32_Process -Filter 'ProcessId=${pid}').CreationDate.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')`]]
      : ["/bin/ps", ["-o", "lstart=", "-p", String(pid)]];
    const r = spawnSync(program, args, { cwd: path.dirname(process.execPath), env: { ...process.env, LC_ALL: "C" }, encoding: "utf8", timeout: 10_000, windowsHide: true });
    return Date.parse(r.stdout.trim()) || null;
  } catch { return null; }
}

function isStale(lock) {
  const st = fs.statSync(lock);
  const pid = Number(fs.readFileSync(lock, "ascii"));
  // The number is written right after the file is made, so an old lock without one was left by a crash.
  if (!Number.isSafeInteger(pid) || pid < 1) return ageOf(lock) > 10_000;
  try { process.kill(pid, 0); } catch (error) { if (error.code === "ESRCH") return true; }
  // A wide margin: the two times can come from clocks that differ, and a live lock must never be taken.
  const started = startedAt(pid);
  return started !== null && started > st.mtimeMs + 30_000;
}

const busy = (file) => fail(`Another fix is running in this project. Retry after it finishes. If no Caelo is running on this computer, delete this file and retry: ${file}`);

function acquire(lock) {
  const create = () => {
    const fd = fs.openSync(lock, "wx", 0o600);
    try { fs.writeSync(fd, String(process.pid)); } finally { fs.closeSync(fd); }
  };
  try { create(); return; } catch (error) { if (error.code !== "EEXIST") throw error; }
  const guard = lock + ".recover"; // only one process at a time may judge and replace a lock
  if (ageOf(guard) > 60_000) drop(guard);
  try { fs.closeSync(fs.openSync(guard, "wx", 0o600)); } catch (error) { if (error.code === "EEXIST") busy(guard); throw error; }
  try {
    if (fs.existsSync(lock)) {
      if (!isStale(lock)) busy(lock);
      drop(lock);
    }
    create();
  } catch (error) {
    if (error.code === "EEXIST" || error.code === "ENOENT") busy(lock);
    throw error;
  } finally { drop(guard); }
}

export function withLock(lock, run) {
  acquire(lock);
  try { return run(); } finally { drop(lock); }
}
