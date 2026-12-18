// The sign-in token and the prompt setting, in the user's own config folder. Nothing here unlocks anything:
// the saved tier only decides whether an offer is worth showing. The server decides what an account can use.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { isInside, privateDir } from "./private-dir.js";

const TOKEN = /^caelo_cli_[A-Za-z0-9_-]{43}$/;
const fail = (message) => { throw new Error(message); };

export function configDir() {
  // The XDG rules say a relative path must be ignored. It would also land inside the project.
  const absolute = (value) => (value && path.isAbsolute(value) ? value : null);
  let base = process.platform === "win32"
    ? absolute(process.env.LOCALAPPDATA) || path.join(os.homedir(), "AppData", "Local")
    : absolute(process.env.XDG_CONFIG_HOME) || path.join(os.homedir(), ".config");
  // A linked home or .config folder is common and fine. The folder below it must be real and private.
  try { base = fs.realpathSync.native(base); } catch { /* Created on first use. */ }
  return path.join(base, "caelo", "account");
}

// The nearest repository around the working folder, or the folder itself. A home folder (or a parent of
// one) is not a project, even for people who keep their dotfiles in git.
function currentProject() {
  const cwd = fs.realpathSync.native(process.cwd());
  let root = cwd;
  for (let dir = cwd; ; dir = path.dirname(dir)) {
    if (fs.existsSync(path.join(dir, ".git"))) { root = dir; break; }
    if (dir === path.dirname(dir)) break;
  }
  let home = os.homedir();
  try { home = fs.realpathSync.native(home); } catch { /* A container may have no home folder. */ }
  return [root, cwd].find((dir) => !isInside(dir, home)) ?? null;
}

function read(name) {
  try {
    const file = path.join(configDir(), name);
    const st = fs.lstatSync(file);
    if (!st.isFile() || st.size > 8192) return null;
    if (process.platform !== "win32" && (st.uid !== process.getuid() || st.mode & 0o077)) return null;
    const value = JSON.parse(fs.readFileSync(file, "utf8"));
    return value && typeof value === "object" ? value : null;
  } catch { return null; }
}

/** Checks that the folder is usable and private. Called before sign-in starts, so a token is never left homeless. */
export function prepareStore() {
  const dir = configDir();
  privateDir(dir, currentProject(), "The Caelo sign-in folder", fail);
  return dir;
}

function write(name, value) {
  const dir = prepareStore();
  const temp = path.join(dir, name + "." + randomBytes(6).toString("hex") + ".tmp");
  try {
    fs.writeFileSync(temp, JSON.stringify(value), { flag: "wx", mode: 0o600 });
    fs.renameSync(temp, path.join(dir, name));
  } catch (error) {
    fs.rmSync(temp, { force: true });
    throw error;
  }
}

export function validSession(s) {
  return Boolean(s && typeof s.token === "string" && TOKEN.test(s.token) &&
    typeof s.username === "string" && /^[a-z0-9_-]{3,32}$/.test(s.username) &&
    Number.isSafeInteger(s.expiresAt) && s.expiresAt > Date.now() / 1000);
}

export function loadSession() {
  const s = read("session.json");
  if (!validSession(s)) return null;
  return { token: s.token, username: s.username, expiresAt: s.expiresAt, offerGuard: s.offerGuard === true };
}
export const saveSession = (session) => write("session.json", session);
export const clearSession = () => fs.rmSync(path.join(configDir(), "session.json"), { force: true });
export const promptsOff = () => read("settings.json")?.prompts === false;
export const setPrompts = (on) => write("settings.json", { prompts: on });
