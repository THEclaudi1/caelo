// Account requests and optional notifications. It is loaded by `login`, `logout`, `account`,
// `guard`, `guard ci` and a signed-in `--apply-fix` or `--fix --apply`, never by a scan, --json or --mcp.
import http from "node:http";
import https from "node:https";
import { ACCOUNT_ORIGIN } from "./account-release.js";
import { ALERT_PROTOCOLS } from "./guard-release.js";
import { clean } from "./rules.js";

const LIMIT = 64 * 1024;
const TIMEOUT = 20_000;

function apiError(message, status = 0, code = "unreachable") {
  return Object.assign(new Error(message), { status, code });
}
const unreachable = () => apiError("Could not reach caelo.sh.");

/** POSTs JSON to one terminal route. Redirects are not followed, so a token only ever goes to caelo.sh. */
export const callApi = (route, data = {}, token) => post(new URL("/api/fixes/cli/" + route, ACCOUNT_ORIGIN), data, token);

/** Asks caelo.sh whether Caelo Guard is on for this CI token and repository. */
export const callGuardCi = (data, token) => post(new URL("/api/fixes/guard/ci", ACCOUNT_ORIGIN), data, token);

/**
 * Sends a Guard alert to the subscriber's own Slack incoming webhook or HTTPS address. https only, no
 * redirects, and the answer is not read. Resolves to true when the receiver answered 2xx.
 */
export function sendAlert(target, data) {
  return new Promise((resolve) => {
    let url;
    try { url = new URL(target); } catch { return resolve(false); }
    if (!ALERT_PROTOCOLS.includes(url.protocol) || url.username || url.password) return resolve(false);
    const body = JSON.stringify(data);
    const req = (url.protocol === "https:" ? https : http).request(url, { method: "POST", headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body), "User-Agent": "caelo-guard" }, agent: false, rejectUnauthorized: true }, (res) => {
      res.resume();
      clearTimeout(timer);
      resolve(res.statusCode >= 200 && res.statusCode < 300);
    });
    const timer = setTimeout(() => req.destroy(new Error("timeout")), TIMEOUT);
    req.on("error", () => { clearTimeout(timer); resolve(false); });
    req.end(body);
  });
}

function post(url, data, token) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify(data);
    const headers = { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body), "User-Agent": "caelo-cli" };
    if (token) headers.Authorization = "Bearer " + token;
    const req = (url.protocol === "https:" ? https : http).request(url, { method: "POST", headers, agent: false, rejectUnauthorized: true }, (res) => {
      const chunks = [];
      let size = 0;
      res.on("data", (chunk) => {
        size += chunk.length;
        if (size > LIMIT) req.destroy(new Error("response too large"));
        else chunks.push(chunk);
      });
      res.on("error", () => reject(unreachable()));
      res.on("end", () => {
        clearTimeout(timer);
        let json;
        try { json = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { /* handled below */ }
        if (!json || typeof json !== "object") return reject(unreachable());
        if (res.statusCode === 200) return resolve(json);
        reject(apiError(clean(String(json.message || "caelo.sh could not complete the request."), 300), res.statusCode, String(json.error || "error")));
      });
    });
    const timer = setTimeout(() => req.destroy(new Error("timeout")), TIMEOUT);
    req.on("error", () => { clearTimeout(timer); reject(unreachable()); });
    req.end(body);
  });
}
