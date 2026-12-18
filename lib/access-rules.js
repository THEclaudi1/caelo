// Access rules (10 Dec 2026): two candidate rules for the most common serious issues found by a hand
// audit of 30 projects where every other rule stayed silent. Status: CANDIDATE, off by default.
//
// access.open-api                 A deployed Python API that checks no caller anywhere, with a route that
//                                 returns everyone's private records or runs an owner-only job.
// access.signing-secret-fallback  The secret that signs sessions or JWTs falls back to a string in the code.
//
// Both need the whole project (is there a check in another file? is the secret refused at startup?), so
// each file gives a few small facts and the decision is made once at the end. No file text is kept.
import { NOT_SERVED_RE, CODE_FILE_RE, lineCounter } from "./rules.js";

export const ACCESS_RULES = Object.freeze(["access.open-api", "access.signing-secret-fallback"]);

const MAX_LINE = 3000;
const SKIP_PATH_RE = /(?:^|\/)(?:scratch|tmp|temp|sandbox|experiments?|prototypes?|spikes?|labs?|ctf|vulnerable|tutorials?|lessons?|notebooks?|migrations?|seeds?|evals?|boilerplates?|(?:[\w.]+[-_])*(?:templates?|examples?|samples?))\/|(?:^|\/)(?:test[_-][^/]*|conftest|seed[^/]*|[^/]*[_-]test)\.[a-z]+$/i;
const CONFIG_RE = /(?:^|\/)(?:Dockerfile[^/]*|[^/]*\.Dockerfile|Procfile|[^/]*\.(?:ya?ml|toml|conf|nginx|sh|tf)|vercel\.json|railway\.json|Caddyfile|nixpacks\.toml)$/i;

/** Whole-line comments blanked, same length, so a warning in a comment is never read as a check. */
const noComments = (text) => text.replace(/^[ \t]*(?:#|\/\/|\*|\/\*)[^\n]*/gm, (s) => " ".repeat(s.length));

/** Strings, trailing comments and plain DEBUG / NODE_ENV settings removed: what is left is logic. */
const bareCode = (s) => s
  .replace(/(["'`])(?:(?!\1)[^\\\n])*\1/g, '""')
  .replace(/(?:\/\/|#)[^\n]*/g, "")
  .replace(/^[ \t]*(?:DEBUG|NODE_ENV)\s*[:=][^\n]*$/gm, "");

// ---- Signing secret with a fallback in the code ---------------------------------------------------
const SECRET_NAME_RE = /^(?:[A-Z0-9]+_)*?(?:JWT|SESSION|AUTH|TOKEN|COOKIE|SIGNING)(?:_[A-Z0-9]+)*?_(?:SECRET|SECRET_KEY|SIGNING_KEY)$|^(?:APP_|FLASK_|DJANGO_)?SECRET(?:_KEY)?$|^(?:JWT|SIGNING)_KEY$/;
// Another company's credential, not the key this app signs with.
const OTHER_SECRET_RE = /CLIENT|STRIPE|WEBHOOK|GOOGLE|GITHUB|AWS|TWILIO|CLERK|SLACK|TWITTER|FACEBOOK|OAUTH|API_/;
const signingName = (n) => SECRET_NAME_RE.test(n) && !OTHER_SECRET_RE.test(n);
const LIT = String.raw`(["'\x60])((?:(?!\LIT)[^\\\n$]){6,200})\LIT`;
const lit = (n) => LIT.replace(/\\LIT/g, `\\${n}`);
const JS_ENV = String.raw`(?:process\.env|import\.meta\.env|Bun\.env|\benv)(?:\.|\[\s*["'])([A-Z][A-Z0-9_]+)(?:["']\s*\])?`;
const JS_FORMS = [
  new RegExp(String.raw`${JS_ENV}(?:\?\.trim\(\)|\.trim\(\)|!| as string)?\s*\)?\s*(?:\|\||\?\?)\s*${lit(2)}`, "g"),
  new RegExp(String.raw`(?:Deno\.env\.get|\.get(?:<[^>\n]{1,30}>)?)\(\s*["']([A-Z][A-Z0-9_]+)["']\s*\)\s*(?:\|\||\?\?)\s*${lit(2)}`, "g"),
  new RegExp(String.raw`\.get(?:<[^>\n]{1,30}>)?\(\s*["']([A-Z][A-Z0-9_]+)["']\s*,\s*${lit(2)}\s*\)`, "g"),
  new RegExp(String.raw`\b([A-Z][A-Z0-9_]+)\s*:\s*z\s*\.\s*string\(\)[^\n;]{0,120}?\.default\(\s*${lit(2)}`, "g"),
  // Set to a placeholder or missing: use the string in the code.
  new RegExp(String.raw`${JS_ENV}\s*\)\s*\?\s*${lit(2)}\s*:\s*process\.env`, "g"),
  new RegExp(String.raw`${JS_ENV}\s*\?\s*process\.env[.\w]+\s*:\s*${lit(2)}`, "g"),
];
const PY_FORMS = [
  new RegExp(String.raw`(?:\bgetenv|\benviron\.get|\bconfig|\benv(?:\.str)?)\(\s*["']([A-Z][A-Z0-9_]+)["']\s*,\s*(?:default\s*=\s*)?${lit(2)}`, "g"),
  new RegExp(String.raw`(?:\bgetenv|\benviron\.get|\bconfig\.get)\(\s*["']([A-Z][A-Z0-9_]+)["']\s*\)\s*or\s+${lit(2)}`, "g"),
];
const PY_SETTING_RE = new RegExp(String.raw`^[ \t]+([A-Za-z][A-Za-z0-9_]*)\s*:\s*str\s*=\s*(?:Field\(\s*(?:default\s*=\s*)?)?${lit(2)}`, "gm");
// Code that refuses to start: the fallback never reaches a live server.
const REFUSE_RE = /\bthrow\s+new\s+\w*Error\s*\([^;]{0,240}|\bprocess\.exit\(|\bsys\.exit\(|\braise\s+(?:RuntimeError|ValueError|ImproperlyConfigured|SystemExit|EnvironmentError|\w*Config\w*(?:Error|Exception)?|Exception)\b[^\n]{0,240}(?:\n[^\n]{0,200}){0,2}/g;
// The same check in two steps: the problem is noted first and startup stops on the list.
const COLLECT_RE = /\baddIssue\(|\b(?:\w*errors?|criticals?|issues|problems|missing|failures|fatal)\.(?:append|push)\(/g;
const ABOUT_SETUP_RE = /secret|production|environment|\benv\b|must be set|not set|required|missing|insecure|default/i;
const DEV_ONLY_RE = /production|\bisProd|\bis_prod|development|\bisDev|\bis_dev|NODE_ENV|\bDEBUG\b|\bTESTING\b/;
// Not express-session or @fastify/session: they sign a random id and keep the user on the server, so the
// secret alone does not let anyone in as someone else.
const SERVER_SESSION_RE = /['"](?:express-session|@fastify\/session)['"]/;
const SIGNS_RE = /jsonwebtoken|\bjwt\.(?:sign|verify|encode|decode)\b|['"]jose['"]|from jose\b|SignJWT|jwtVerify|cookie-session|iron-session|@fastify\/(?:jwt|secure-session)|JwtModule|passport-jwt|createHmac|hono\/jwt|next-auth|SessionMiddleware|itsdangerous|URLSafe\w*Serializer|flask_login|flask_jwt|flask_wtf|\bsession\[\s*["']|\bsession\.get\(\s*["']|hmac\.new|INSTALLED_APPS/;
const USE_INLINE_RE = /\b(?:sign|verify|encode|decode|session|createHmac|cookieParser|register|secretOrKey|secret|TextEncoder|Serializer|add_middleware)\b/;
const canon = (s) => s.replace(/_/g, "").toLowerCase();
const IDENT_RE = /[A-Za-z_$][\w$]*/g;

function signingFacts(rel, text, code) {
  const python = /\.py$/i.test(rel);
  const lineOf = lineCounter(text);
  const defs = [];
  const add = (m, name, value) => {
    if (!signingName(name) || /^https?:|^\s*$/.test(value)) return;
    const ls = code.lastIndexOf("\n", m.index + (/^\s*/.exec(m[0])[0].length)) + 1;
    // The statement, and the line above when it opens a condition. Other settings next to it say nothing.
    const above = code.slice(code.lastIndexOf("\n", ls - 2) + 1, ls);
    const le = code.indexOf("\n", m.index + m[0].length);
    const near = (/\bif\b|\belse\b|[?:({]\s*$/.test(above) && DEV_ONLY_RE.test(above) && !/[,;]\s*$/.test(above) ? above : "") + code.slice(ls, le === -1 ? code.length : le);
    // A check for development on the statement itself. Text in strings and comments is not a check.
    if (DEV_ONLY_RE.test(bareCode(near))) return;
    const left = /([A-Za-z_$][\w$]*)\s*(?::\s*[\w<>| ]+)?\s*[:=]\s*[^=:,;]{0,60}$/.exec(code.slice(ls, m.index + 1));
    const alias = canon(left ? left[1] : name);
    // Used where it stands: sign(..., env || "x"), { secret: env || "x" }, return env || "x".
    const before = code.slice(Math.max(0, ls - 400), m.index);
    const inline = left ? /^(?:secret|secretorkey|key|signingkey|secrets)$/.test(alias) : USE_INLINE_RE.test(before) || /\breturn\s*\(?\s*$/.test(before);
    if (alias === "secret" && SERVER_SESSION_RE.test(code)) return;
    let own = 0;
    for (const n of code.slice(ls, m.index + m[0].length).matchAll(IDENT_RE)) if (canon(n[0]) === alias) own++;
    // Django and Flask read SECRET_KEY themselves: no other line has to name it.
    const framework = python && alias === "secretkey" && /\bflask\b|INSTALLED_APPS/i.test(code);
    defs.push({ name, line: lineOf(m.index + /^\s*/.exec(m[0])[0].length), alias, own, inline, framework });
  };
  for (const re of python ? PY_FORMS : JS_FORMS) for (const m of code.matchAll(re)) add(m, m[1], m[3]);
  if (python && /BaseSettings/.test(code)) for (const m of code.matchAll(PY_SETTING_RE)) add(m, m[1].toUpperCase(), m[3]);
  // Every secret-like name this file mentions, and the ones it refuses to start without.
  const names = new Map();
  for (const m of code.matchAll(IDENT_RE)) if (/secret|signing_?key|jwt_?key/i.test(m[0])) names.set(canon(m[0]), (names.get(canon(m[0])) || 0) + 1);
  const refused = new Set();
  const refuse = (s) => { for (const n of s.matchAll(IDENT_RE)) if (names.has(canon(n[0]))) refused.add(canon(n[0])); };
  if (names.size) for (const m of code.matchAll(COLLECT_RE)) {
    const line = code.slice(Math.max(0, m.index - 300), m.index).split("\n").filter((l) => /\bif\b/.test(l)).pop();
    if (line) refuse(line);
  }
  if (names.size) for (const m of code.matchAll(REFUSE_RE)) {
    // Named in the condition or the message, or listed as a required setting just above. A token check
    // that throws "Not authorized" after jwt.verify(token, SECRET) refuses the caller, not the setup.
    const before = code.slice(Math.max(0, m.index - 800), m.index);
    const cond = before.slice(Math.max(0, before.search(/\bif\b(?![\s\S]*\bif\b)/)));
    const said = (/\bif\b/.test(cond) && cond.length < 400 ? cond : "") + m[0];
    if (/exit/.test(m[0]) || ABOUT_SETUP_RE.test(m[0])) refuse(said);
    if (/\b(?:required|missing|weak|insecure)/i.test(before + m[0]) && ABOUT_SETUP_RE.test(said)) for (const n of before.matchAll(/["'](\w+)["']\s*[,\])]/g)) refuse(n[1]);
  }
  return { defs, names, refused, signs: SIGNS_RE.test(code) };
}

// ---- A deployed Python API with no caller check ---------------------------------------------------
const PY_WEB_RE = /\bfrom (?:fastapi|flask)\b|\bimport (?:fastapi|flask)\b/;
// Any check of an incoming caller. One is enough to leave the project alone: a missed check is a miss,
// a wrong alarm on a guarded API is worse.
const CALLER_CHECK_RE = /HTTPBearer|HTTPBasic|OAuth2\w*Bearer|APIKey(?:Header|Query|Cookie)|\bSecurity\(|login_required|jwt_required|token_required|auth_required|requires?_(?:auth|login|user|admin|role|api_key|token|scope)|current_user|get_(?:current|authenticated)\w*|(?:verify|check|validate|authenticate|authorize)_\w*(?:token|key|auth|user|secret|jwt|password|signature|request|session)|jwt\.decode|decode_(?:access_)?token|verify_id_token|compare_digest|AuthenticationMiddleware|AuthMiddleware|auth_middleware|auth\.get_user|fastapi_users|flask_login|flask_httpauth|request\.authorization|headers\.get\(\s*["'](?:authorization|x-[\w-]*(?:key|token|secret)[\w-]*)["']|headers\[\s*["'](?:authorization|x-[\w-]*(?:key|token|secret)[\w-]*)["']\s*\](?!\s*=[^=])|\b(?:authorization|x_\w*(?:key|token|secret))\s*:\s*[^=\n]{0,60}=\s*Header|Header\([^)\n]{0,80}alias\s*=\s*["'](?:authorization|x-)|status_code\s*=\s*(?:401|status\.HTTP_401)|abort\(\s*401|,\s*401\b|session\[\s*["']user|session\.get\(\s*["']user/i;
const EDGE_CHECK_RE = /auth_basic|basic_?auth|oauth2[-_]proxy|auth_request|forward_auth|forwardAuth|authelia|authentik|no-allow-unauthenticated|iap\.|cloudflared|tailscale|pomerium/i;
const DEPLOY_FILE_RE = /(?:^|\/)(?:vercel\.json|fly\.toml|render\.ya?ml|railway\.(?:json|toml)|Procfile|nixpacks\.toml|app\.ya?ml)$/i;
const STORE_RE = /sqlalchemy|sqlmodel|psycopg|asyncpg|pymongo|motor\.motor|sqlite3|aiosqlite|supabase|firestore|chromadb|langchain_(?:chroma|pinecone|qdrant|postgres)|pinecone|qdrant|weaviate|faiss|pymysql|mysql\.connector|boto3|tortoise|peewee/i;
const PRIVATE = String.raw`(?:chats?|conversations?|messages?|threads?|history|sessions?|documents?|docs|files|uploads?|invoices?|receipts?|users?|customers?|clients?|patients?|employees?|members?|candidates?|applicants?|resumes?|cvs?|orders?|bookings?|appointments?|reservations?|leads?|contacts?|tickets?|complaints?|claims?|payments?|transactions?|expenses?|transcripts?|recordings?|calls|meetings?|emails?|notes?|memories|memory|workflows?|reports?|submissions?)`;
const LIST_PATH_RE = new RegExp(String.raw`(?:^|[/_-])${PRIVATE}(?:[/_-](?:all|list|recent|export))?/?$`, "i");
// A total or a yes/no about the records, not the records.
const SUMMARY_PATH_RE = /(?:^|[/_-])(?:metrics?|stats?|statistics|analytics|summary|counts?|status|check|has|health|schema|types?)(?:[/_-]|$)/i;
const ONE_PATH_RE = new RegExp(String.raw`(?:^|[/_-])${PRIVATE}(?:/(?:\{[^}]*\}|<[^>]*>))?/?$`, "i");
const PERSON_PATH_RE = /[{<](?:\w+:)?(?:user_?id|customer_?id|client_?id|patient_?id|employee_?id|member_?id|username|email|phone(?:_?number)?)\}?>?/i;
const OWNER_JOB_RE = /(?:^|[/_-])(?:admin|reindex|re-index|rebuild|reset|purge|wipe|truncate|clear[-_]?(?:all|db|database|index|collection|documents)|delete[-_]?all|update[-_]knowledge|refresh[-_](?:index|knowledge|data)|reload[-_](?:index|data|documents))(?:[/_-]|$)/i;
const CALLER_PARAM_RE = /\b(?:user_?id|session_?id|client_?id|device_?id|owner_?id|thread_?id|conversation_?id|email|username|token|api_?key)\b/i;

function routeFacts(text, code) {
  const lineOf = lineCounter(text);
  const out = [];
  const re = /^[ \t]*@\w+\.(get|post|put|patch|delete|route)\(\s*(?:path\s*=\s*)?f?["']([^"'\n]{0,200})["']([^\n]*(?:\n(?![ \t]*(?:@|async def|def))[^\n]*){0,12})\n(?:[ \t]*@[^\n]*\n)*([ \t]*)(?:async\s+)?def\s+(\w+)\s*\(/gm;
  for (const m of code.matchAll(re)) {
    if (out.length >= 200) break;
    const index = m.index + /^\s*/.exec(m[0])[0].length;
    const methods = m[1] !== "route" ? [m[1].toUpperCase()] : (/methods\s*=\s*[[({]([^\])}]*)/.exec(m[3]) || ["", "GET"])[1].toUpperCase().match(/[A-Z]+/g) || ["GET"];
    const start = m.index + m[0].length;
    const rest = code.slice(start, start + 4000);
    const stop = new RegExp(String.raw`\n${m[4]}(?:@|def |async def |class |[A-Za-z_])`).exec(rest);
    out.push({ methods, path: m[2], fn: m[5], line: lineOf(index), body: stop ? rest.slice(0, stop.index) : rest });
  }
  return out;
}

/** Why this route matters when nobody checks the caller, or null. `prefix` is the router's own prefix. */
function openRoute(r, prefix, rel) {
  // A router file mounted elsewhere lists its records at "/": the file is named for them (api/orders.py).
  const own = (prefix + r.path).replace(/\/+$/, "");
  const full = own || (/(?:^|\/)(?:api|routes?|routers?|endpoints|v\d+)\//.test(rel) ? `/${rel.slice(rel.lastIndexOf("/") + 1).replace(/\.py$/, "")}` : "/");
  const writes = r.methods.some((x) => x !== "GET");
  if (writes && OWNER_JOB_RE.test(full)) return { rank: 2, what: "runs an owner-only job" };
  if (SUMMARY_PATH_RE.test(full)) return null;
  if (r.methods.length === 1 && r.methods[0] === "DELETE" && ONE_PATH_RE.test(full) && !CALLER_PARAM_RE.test(full + r.body)) return { rank: 2, what: "deletes stored records" };
  if (r.methods.includes("GET") && PERSON_PATH_RE.test(full)) return { rank: 1, what: "returns one person's records to whoever types their id" };
  if (r.methods.includes("GET") && !/[{<]/.test(full) && LIST_PATH_RE.test(full) && !CALLER_PARAM_RE.test(r.body)) return { rank: 3, what: "returns everyone's records" };
  return null;
}

// ---- Entry points ---------------------------------------------------------------------------------
/** Small facts about one file, or null when it says nothing. */
export function accessFile(rel, text, sel) {
  if (!sel || !ACCESS_RULES.some((r) => sel.has(r))) return null;
  if (CONFIG_RE.test(rel)) {
    const generated = [...text.matchAll(/key\s*:\s*([A-Z][A-Z0-9_]+)\s*\n\s*generateValue\s*:\s*true|\$\{([A-Z][A-Z0-9_]+):?\?/g)].map((m) => canon(m[1] || m[2]));
    const docker = /Dockerfile/i.test(rel) && /0\.0\.0\.0|gunicorn|uvicorn|fastapi run|flask run/.test(text);
    const deploy = !NOT_SERVED_RE.test(rel) && (DEPLOY_FILE_RE.test(rel) || docker);
    // Compose publishes every port on this machine only: nobody else can reach the API.
    const ports = /compose[^/]*\.ya?ml$/i.test(rel) ? [...text.matchAll(/^[ \t]*-[ \t]*["']?((?:[\d.]+:|localhost:)?(?:\d+|\$\{[^}]*\}):\d+)["']?[ \t]*$/gm)].map((m) => m[1]) : [];
    const edge = EDGE_CHECK_RE.test(text) || (ports.length > 0 && ports.every((p) => /^(?:127\.0\.0\.1|localhost):/.test(p)));
    return generated.length || deploy || edge ? { file: rel, generated, deploy, edge } : null;
  }
  if (!CODE_FILE_RE.test(rel) || NOT_SERVED_RE.test(rel) || SKIP_PATH_RE.test(rel)) return null;
  if (text.split("\n").some((l) => l.length > MAX_LINE)) return null;
  const python = /\.py$/i.test(rel);
  const code = noComments(text);
  const out = { file: rel };
  if (sel.has("access.signing-secret-fallback")) out.signing = signingFacts(rel, text, code);
  if (python && sel.has("access.open-api")) {
    out.check = CALLER_CHECK_RE.test(code);
    out.store = STORE_RE.test(code);
    if (PY_WEB_RE.test(code)) {
      const prefix = (/(?:APIRouter|Blueprint)\([^)]{0,300}?(?:url_)?prefix\s*=\s*["']([^"']*)["']/.exec(code) || ["", ""])[1];
      const routes = routeFacts(text, code);
      out.routes = routes.length;
      out.open = routes.map((r) => ({ r, o: openRoute(r, prefix, rel) })).filter((x) => x.o).map(({ r, o }) => ({ line: r.line, call: `${r.methods[0]} ${prefix}${r.path}`, ...o }));
    }
  }
  return out;
}

/** The findings, once every file has been read. */
export function accessProject(facts, sel) {
  const findings = [];
  if (!sel) return findings;
  const files = facts.filter(Boolean).sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
  const base = { confidence: "needs_review", candidate: true };
  if (sel.has("access.signing-secret-fallback") && files.some((f) => f.signing && f.signing.signs)) {
    const refused = new Set(files.flatMap((f) => [...(f.signing ? f.signing.refused : []), ...(f.generated || [])]));
    const total = new Map();
    for (const f of files) if (f.signing) for (const [n, c] of f.signing.names) total.set(n, (total.get(n) || 0) + c);
    // The secret has to be named where something is signed. A settings page that only shows it, or code
    // that encrypts with it, is a different matter, so a file that signs is also the one reported first.
    const signers = files.filter((f) => f.signing && f.signing.signs);
    const signing = (f, d) => f.signing.signs || signers.some((s) => s.signing.names.has(d.alias));
    const seen = new Set();
    for (const f of [...files].sort((a, b) => Number(!!b.signing?.signs) - Number(!!a.signing?.signs))) for (const d of f.signing ? f.signing.defs : []) {
      if (!signing(f, d)) continue;
      const key = canon(d.name);
      if (seen.has(key) || refused.has(key) || refused.has(d.alias)) continue;
      // Set and never read again: nothing is signed with it.
      if (!d.inline && !d.framework && (total.get(d.alias) || 0) <= d.own) continue;
      seen.add(key);
      findings.push({ ...base, ruleId: "access.signing-secret-fallback", file: f.file, line: d.line, title: "The secret that signs logins falls back to a string in the code", severity: "high",
        value: `${d.name} has a default in the code`,
        why: `Risk: when ${d.name} is not set on the server, the app starts anyway and signs sessions or tokens with a string anyone who sees this code knows. They can then sign a token for any user, including an admin, and the app accepts it. Nothing looks broken, so a missed setting in one deployment goes unnoticed.`,
        fix: `Fix: remove the default and stop at startup when ${d.name} is missing or short. If the default was ever live, set a new random value, which signs everyone out once. Prove it: start the app with ${d.name} unset and check that it refuses to start, and check that a token signed with the old default gets a 401; re-run Caelo and this finding is gone.` });
    }
  }
  if (sel.has("access.open-api")) {
    const open = files.flatMap((f) => (f.open || []).map((o) => ({ file: f.file, ...o }))).sort((a, b) => b.rank - a.rank);
    const routes = files.reduce((n, f) => n + (f.routes || 0), 0);
    if (open.length && files.some((f) => f.deploy) && files.some((f) => f.store) && !files.some((f) => f.check || f.edge)) {
      const o = open[0];
      findings.push({ ...base, ruleId: "access.open-api", file: o.file, line: o.line, title: "The API never checks who is calling", severity: "high",
        value: `${o.call} ${o.what}; no caller check found in any of the project's ${routes} Python routes`,
        why: `Risk: this API is set up to run on a server, and no route checks a login, token or key. ${o.call} ${o.what}, so anyone who finds the address can do the same with one request. A login screen in the front end does not help, because the API can be called directly.`,
        fix: "Fix: require a verified user on every route that is not meant to be public (in FastAPI, a dependency on the router; in Flask, a before_request check), and filter each query by that user. Keep owner-only jobs behind an admin check. Prove it: call this route with no credentials and expect a 401, then as a second user and expect none of the first user's rows; re-run Caelo and this finding is gone." });
    }
  }
  return findings;
}
