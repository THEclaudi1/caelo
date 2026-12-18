// ai-spend.no-rate-limit and ai-spend.no-prompt-cache.
import { assignments, isObject, items, jsImports, kwargs, lineAt, memo, parse, parsed, props, pyImports, uses } from "./code-text.js";

const manual = (title, why, steps) => ({ tier: "manual", title, why, edits: [], secrets: [], manual: steps });

// ---- Rate limits ------------------------------------------------------------------------------------
// The only edit is to repeat what the project already does: the same limiter call that its other AI routes
// make first, when that limiter keeps its count where every server can see it. A counter in memory starts
// again on every serverless instance, so it would look like a limit and not be one.
const LIMIT_TITLE = "Limit how often a caller can use the AI route";
const NEXT_ROUTE = /^(|.*?\/)(?:src\/)?app\/(?:.*\/)?route\.[jt]s$/; // 1: the folder of the app
const METHOD = /\bexport\s+async\s+function\s+(?:GET|POST|PUT|PATCH|DELETE)\s*\(/g;
const ANY_EXPORT = /\bexport\s+(?:(?:async\s+)?function\s*\*?\s*|(?:const|let|var)\s+)(?:GET|POST|PUT|PATCH|DELETE)\b|\bexport\s*(?:\{|\*)/g;
const MODEL_CALL = /\.\s*(?:completions|responses|messages|chat|models|images|embeddings|agents)\s*\.\s*(?:create|parse|stream|complete|generate|generateContent\w*)\s*\(|\.\s*generateContent\w*\s*\(|(?<![\w$.])(?:(?:generate|stream)(?:Text|Object)|fetch)\s*\(/g;
const AI_MARK = /openai|anthropic|@google\/gen|generateText|streamText|generateObject|streamObject|chat\/completions/i;
const SHARED_STORE = /redis|upstash|\bkv\s*\.|ratelimit\s*\.\s*limit\s*\(|\.collection\s*[(<]|prisma\s*\.|\.rpc\s*\(|\bsql`|\bdb\s*\.\s*(?:execute|insert|query|transaction|update)/i;
const COUNTS = /\bincr(?:by)?\b|\$inc\b|\bincrement\b|\bzadd\b|\.rpc\s*\(|limit\w{0,20}\s*\.\s*limit\s*\(|\bon\s+conflict\b/i;
// Who is calling: an address, which every request has. A user, session or key may be missing on another
// route, and then the limiter counts everyone together or nobody.
const BY_ADDRESS = /x-forwarded-for|x-real-ip|cf-connecting-ip|\bipAddress\s*\(|\.ip\b/i;
const BY_USER = /\b(?:auth|clerk|session|getSession|getServerSession|getToken|currentUser|getUser|cookies?|jwt|jwtVerify|user|userId|user_id|uid|authorization)\b|x-user|x-api-key|x-tenant/i;
const SIGN_IN = /log_?in|sign_?(?:in|up)|otp|password|auth|register|contact/i;

/** Exported handlers of a Next.js route file: { param, type, body, end } (param: the request's plain name, or null). */
function handlers(c) {
  // A route file has at most one handler for each method.
  return [...c.mask.matchAll(METHOD)].slice(0, 5).flatMap((m) => {
    const open = m.index + m[0].length - 1;
    // Only a plain signature: a return type with braces would be read as the body.
    const head = /^\s*(?::\s*(?:Promise<)?[\w.]+>?\s*)?\{/.exec(c.mask.slice(c.close.get(open) + 1, c.close.get(open) + 200));
    if (!head) return [];
    const body = c.close.get(open) + head[0].length;
    const first = items(c, open)[0];
    const param = first && /^([\w$]+)\s*:\s*((?:Next)?Request)$/.exec(c.mask.slice(first.start, first.end));
    return [{ param: param ? param[1] : null, type: param ? param[2] : "", body, end: c.close.get(body) }];
  });
}
/** True when `h` is the file's only handler, or every model call that the file shows is inside it. */
function coversCalls(c, h) {
  const exported = [...c.mask.matchAll(ANY_EXPORT)];
  if (exported.length === 1) return true;
  const calls = [...c.mask.matchAll(MODEL_CALL)];
  return calls.length > 0 && calls.every((m) => h.body < m.index && m.index < h.end);
}
const runtime = (c) => /\bruntime\s*=\s*['"]([\w-]+)['"]/.exec(c.plain)?.[1] || "nodejs";

/** The limiter call a handler starts with: `const v = await limit(req, "ai", 60); if (v) return v;` */
function guardOf(c, h) {
  if (!h.param) return null;
  const at = h.body + 1;
  const m = /^\s*const\s+([\w$]+)\s*=\s*(await\s+)?([\w$]+)\s*\(/.exec(c.mask.slice(at, at + 300));
  if (!m) return null;
  const open = at + m[0].length - 1;
  const close = c.close.get(open);
  const args = items(c, open).map((a) => c.text.slice(a.start, a.end));
  // Everything after the request has to be fixed: a number, a sum of numbers or a plain string.
  if (args.shift() !== h.param || !args.every((a) => /^(?:[\d_\s*]+|"[^"\\]*"|'[^'\\]*')$/.test(a))) return null;
  const after = /^\s*;?\s*if\s*\(\s*([\w$]+)\s*\)\s*(?:return\s+([\w$]+)\s*;?|\{\s*return\s+([\w$]+)\s*;?\s*\})/.exec(c.mask.slice(close + 1, close + 200));
  if (!after || after[1] !== m[1] || (after[2] || after[3]) !== m[1]) return null;
  return { name: m[1], limiter: m[3], args, text: (param) => `const ${m[1]} = ${m[2] ? "await " : ""}${m[3]}(${[param, ...args].join(", ")})`, rest: c.text.slice(close + 1, close + 1 + after[0].length) };
}

/** The one file of the app in folder `root` that an aliased import ("@/lib/x") can mean, or null. */
function aliasedFile(ctx, root, spec) {
  if (!/^[@~]\//.test(spec)) return null;
  const hits = ["src/", ""].flatMap((src) => [".ts", ".js", "/index.ts", "/index.js"].map((end) => root + src + spec.slice(2) + end)).filter((f) => ctx.exists(f));
  return hits.length === 1 ? hits[0] : null;
}

/** Edits that repeat the project's own limiter in this route, or a sentence saying why not, or null. */
function reuseLimiter(ctx, finding) {
  const { file } = finding;
  const root = NEXT_ROUTE.exec(file)?.[1];
  if (root === undefined) return null;
  const found = new Map();
  for (const rel of ctx.files()) {
    if (rel === file || NEXT_ROUTE.exec(rel)?.[1] !== root) continue;
    const t = ctx.read(rel) || "";
    const c = AI_MARK.test(t) ? parse(t, false) : null;
    if (!c || !AI_MARK.test(c.plain)) continue;
    const imports = jsImports(c);
    for (const h of handlers(c)) {
      const g = guardOf(c, h);
      const from = g && imports.get(g.limiter);
      if (!from || from.type || from.imported !== g.limiter || !coversCalls(c, h)) continue;
      const key = JSON.stringify([g.limiter, from.module, g.args]);
      const line = new RegExp(`^import\\s*\\{[^}]{0,3000}\\}\\s*from\\s*(['"])${from.module.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\1(;?)`, "m").exec(t);
      if (line) found.set(key, { ...g, module: from.module, quote: line[1], semi: line[2], routes: [...new Set([...(found.get(key)?.routes || []), rel])], runtimes: [...(found.get(key)?.runtimes || []), runtime(c)] });
    }
  }
  const [best, next] = [...found.values()].sort((a, b) => b.routes.length - a.routes.length);
  if (!best) return null;
  const where = aliasedFile(ctx, root, best.module);
  const lib = where && parse(ctx.read(where), false);
  const def = lib && new RegExp(`\\bexport\\s+(?:async\\s+)?function\\s+${best.limiter.replace(/\$/g, "\\$")}\\s*\\(`).exec(lib.mask);
  if (!def) return null;
  const params = def.index + def[0].length - 1;
  const bodyEnd = /\n\}/.exec(lib.mask.slice(params)); // a top-level function ends at the first unindented brace
  const body = lib.plain.slice(params, bodyEnd ? params + bodyEnd.index : undefined);
  const has = `Your project already has ${best.limiter}() in ${where}`;
  if (SHARED_STORE.test(body) && !COUNTS.test(body)) return `${has}, but Caelo cannot see that its count is in a store all your servers share. A count in memory would not hold.`;
  if (!SHARED_STORE.test(body)) return `Your other routes use ${best.limiter}() from ${where}, but it counts in memory, so every server or serverless instance keeps its own count and the limit does not hold.`;
  if (!/\b429\b/.test(lib.plain)) return null;
  if (!BY_ADDRESS.test(lib.plain) || BY_USER.test(lib.plain)) return `${has}, but Caelo cannot see how it would know who is calling on this route. If that is missing, it could count everyone together, or nobody.`;
  // The body can be read only once, and a check on the address was written for other routes.
  const requests = [...lib.mask.matchAll(/(?<![\w$])([\w$]{1,40})\s*\??\s*:\s*(?:Next)?Request\b/g)].slice(0, 20).map((m) => m[1].replace(/\$/g, "\\$"));
  if (!requests.length || new RegExp(`(?<![\\w$])(?:${requests.join("|")})\\s*\\.\\s*(?:json|text|formData|blob|arrayBuffer|bytes|body|clone|url|nextUrl|method)\\b|\\bpathname\\b`).test(lib.mask)) return `${has}, but it uses the body or address of the request, so it may not work the same way on this route.`;
  if (best.routes.length < 2 || (next && next.routes.length === best.routes.length)) return `${has}, but its routes do not agree on one limit to copy.`;
  if (SIGN_IN.test([best.limiter, ...best.args].join(" "))) return null;
  if (!/^1 AI route\b/.test(finding.value || "")) return `${has}; more than one route needs it.`;
  const c = parsed(ctx, file);
  const h = c && handlers(c).find((x) => lineAt(c, x.body) <= finding.line && finding.line <= lineAt(c, x.end));
  if (!h?.param) return `${has}, but this route does not start the way your other routes do.`;
  if (!coversCalls(c, h)) return `${has}, but this file has more than one handler, and a check in one of them may leave a model call in another open.`;
  if (best.runtimes.some((r) => r !== runtime(c))) return `${has}, but this route and your other routes do not use the same runtime setting, and the limiter's database client may not work in both.`;
  if (h.type !== "NextRequest" && /\bNextRequest\b/.test(lib.mask.slice(params, lib.close.get(params)))) return `${has}, but it needs a NextRequest and this route declares a plain Request.`;
  if (new RegExp(`(?<![\\w$])(?:${[best.name, best.limiter].map((n) => n.replace(/\$/g, "\\$")).join("|")})(?![\\w$])`).test(c.mask)) return null;
  const lead = /^[ \t]*\r?\n([ \t]+)\S/.exec(c.text.slice(h.body + 1));
  const importAt = /^import\s[^\n]*\n/m.exec(c.text);
  if (!lead || !importAt || c.mask[importAt.index] !== "i") return null;
  const indent = lead[1];
  const { quote: q } = best;
  return {
    tier: "review",
    title: `Use your own limiter, ${best.limiter}(), on this AI route`,
    why: `Nothing limits how often a caller can run up your AI bill here, while ${best.routes.length} of your other AI routes already start with this same check.`,
    secrets: [],
    edits: [
      { file, start: importAt.index, end: importAt.index, text: `import { ${best.limiter} } from ${q}${best.module}${q}${best.semi}${c.eol}` },
      { file, start: h.body + 1, end: h.body + 1, text: `${c.eol}${indent}${best.text(h.param)}${best.rest.replace(/\r?\n[ \t]*/g, c.eol + indent)}` },
    ],
    manual: [
      `Check that the limit copied from ${best.routes[0]} (${best.args.join(", ") || "its default"}) suits this route; calls here now count toward the same limit.`,
      "Send more requests than the limit allows and confirm the extra ones get status 429 and never reach the AI provider.",
    ],
  };
}

const UPSTASH = "Create a shared counter: add @upstash/ratelimit and @upstash/redis, then in one file export new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(20, \"1 m\") }).";
const FRAMEWORKS = [
  [(f) => /(?:^|\/)supabase\/functions\//.test(f), [
    "Create a Postgres function that adds 1 to a per-user counter row for the current minute and returns the new count, so all function instances share it.",
    "Call it with supabase.rpc() right after you check the user, and return status 429 when the count is over your limit.",
  ]],
  [(f, t) => /(?:^|\/)app\/(?:.*\/)?route\.[jt]sx?$|(?:^|\/)pages\/api\//.test(f) || /^['"]use server['"]/m.test(t) || /from ['"]next\//.test(t), [
    UPSTASH, "At the top of the handler, before the model call, run const { success } = await ratelimit.limit(userId) and return status 429 when success is false.",
  ]],
  [(f, t) => /from ['"]hono|\bonRequest(?:Post)?\b|\bExecutionContext\b/.test(t), [
    "On Cloudflare Workers, add a rate limiting binding to your Wrangler config and call await env.YOUR_LIMITER.limit({ key: userId }) before the model call.",
    "Return status 429 when success is false. Elsewhere, use a counter in Redis or your database in the same place.",
  ]],
  [(f, t) => /require\(\s*['"]express['"]|from ['"]express['"]/.test(t), [
    "Add the express-rate-limit package and put rateLimit({ windowMs: 60000, limit: 20 }) on the AI route, before its handler.",
    "Its count is kept in memory by default. If you run more than one server, or run serverless, give it a shared store such as rate-limit-redis.",
    "Behind a proxy or load balancer, add app.set(\"trust proxy\", 1), where 1 is the number of proxies in front of your app, or all visitors share one address and one limit.",
  ]],
  [(f, t) => /fastify/i.test(t), ["Register @fastify/rate-limit with its redis option, and set config: { rateLimit: { max: 20, timeWindow: \"1 minute\" } } on the AI route."]],
  [(f, t) => /\bfastapi\b/.test(t), [
    "Add the slowapi package, create Limiter(key_func=get_remote_address, storage_uri=\"redis://...\") and set it as app.state.limiter with its error handler.",
    "Put @limiter.limit(\"20/minute\") under the route decorator and add request: Request to the function's arguments, which slowapi needs.",
    "Behind a proxy or load balancer, start uvicorn with --proxy-headers and --forwarded-allow-ips set to the proxy's address, or all visitors share one address and one limit.",
  ]],
  [(f, t) => /\bflask\b/i.test(t), ["Add the Flask-Limiter package, create Limiter(get_remote_address, app=app, storage_uri=\"redis://...\"), and put @limiter.limit(\"20 per minute\") under the route decorator."]],
  [(f, t) => /\bdjango\b/.test(t), ["Add the django-ratelimit package with a shared cache such as Redis, and put @ratelimit(key=\"user_or_ip\", rate=\"20/m\") on the AI view."]],
  [(f) => /(?:^|\/)netlify\/functions\/|^api\//.test(f), [
    UPSTASH, "At the top of the function, before the model call, run const { success } = await ratelimit.limit(userId) and return status 429 when success is false.",
  ]],
];

export function proposeRateLimit(ctx, finding) {
  const text = ctx.read(finding.file);
  if (text === null) return null;
  const reuse = reuseLimiter(ctx, finding);
  if (reuse && typeof reuse === "object") return reuse;
  const steps = FRAMEWORKS.find(([is]) => is(finding.file, text))?.[1] || ["Count each caller's requests per minute in Redis or your database, and return status 429 before the model call when the count is over your limit."];
  const many = Number(/^(\d+) AI routes/.exec(finding.value || "")?.[1] || 1);
  return manual(LIMIT_TITLE, reuse || "Nothing limits how often a caller can run up your AI bill, and a limit only works with a counter that all your servers share, which Caelo cannot create for you.", [
    ...steps,
    ...(many > 1 ? [`Do this for all ${many} AI routes, not only ${finding.file}.`] : []),
    "Count by signed-in user where you can, and by IP address only for visitors who are not signed in.",
    "Send more requests than the limit allows and confirm the extra ones get status 429 and never reach the AI provider.",
  ]);
}

// ---- Prompt caching ---------------------------------------------------------------------------------
// platform.claude.com/docs/en/build-with-claude/prompt-caching, read 10 Dec 2026. The cached prefix is
// tools, then system, then messages, up to the block that carries cache_control; it has to be identical
// between calls and at least this many tokens long, or it is silently not cached.
const CACHE_MIN = [
  [/(?:opus-5|sonnet-5-5|haiku-5-5|(?:fable|mythos)-5)(?![\d])/, 512],
  [/(?:opus-4-8|sonnet-5|sonnet-4-6|opus-4-1|(?:opus|sonnet)-4(?:-0)?)(?:-\d{8})?$/, 1024],
  [/opus-4-7(?:-\d{8})?$/, 2048],
  [/(?:opus-4-6|opus-4-5|haiku-4-5)(?:-\d{8})?$/, 4096],
];
// English runs at about 4 characters a token. 6 keeps a prompt near the minimum from being called long enough.
const CHARS_PER_TOKEN = 6;
const CACHE_TITLE = "Cache the fixed part of the Anthropic prompt";

/** The one fixed value a module-level name holds: { start, end }, or null when it can change. */
function fixedValue(c, name) {
  const all = assignments(c, name);
  if (all.length !== 1 || (!c.python && all[0].word !== "const")) return null;
  const lineFrom = c.text.lastIndexOf("\n", all[0].at - 1) + 1;
  return /^(?:export\s+)?$/.test(c.mask.slice(lineFrom, all[0].at)) ? all[0] : null;
}
/** True when the name stands only where it is set and where the call uses it: nothing else can change or hide it. */
const usedOnce = (c, name) => uses(c, name).length === 2;
const isName = (s) => /^[A-Za-z_$][\w$]{0,80}$/.test(s);
/** True when a list holds only written-out values: no names, calls, spreads or filled-in text. */
const literalList = (c, r) => c.mask[r.start] === "[" && c.close.get(r.start) === r.end - 1 && !/[A-Za-z_$(]|\.\.\./.test(c.mask.slice(r.start, r.end).replace(c.python ? /(?<!\w)(?:True|False|None)(?!\w)/g : /(?<![\w$])(?:true|false|null)(?![\w$])|(?<![\w$])[A-Za-z_$][\w$]*(?=\s*:)/g, ""));
/** The contents of a plain string literal, or null (interpolation, joins, calls). */
function plainString(c, r) {
  const mask = c.mask.slice(r.start, r.end);
  const body = /^(?:"""([\s\S]*)"""|'''([\s\S]*)'''|"([\s\S]*)"|'([\s\S]*)'|`([\s\S]*)`)$/.exec(c.text.slice(r.start, r.end));
  return body && /^"+$/.test(mask) ? body.slice(1).find((s) => s !== undefined) : null;
}

function cacheEdit(ctx, finding) {
  const { file } = finding;
  const python = /\.py$/i.test(file);
  const c = parsed(ctx, file);
  if (!c) return "Caelo could not read the structure of this file with certainty.";
  const calls = [...c.mask.matchAll(/(?<![\w$])([\w$]+)\s*\.\s*messages\s*\.\s*(?:create|stream)\s*\(/g)].map((m) => ({ client: m[1], at: m.index, open: m.index + m[0].length - 1 }));
  const call = calls.length === 1 && lineAt(c, calls[0].at) <= finding.line && finding.line <= lineAt(c, c.close.get(calls[0].open)) ? calls[0] : null;
  if (!call) return "This file does not have one clear Anthropic call to change.";
  // The official client, talking to Anthropic itself.
  const made = assignments(c, call.client);
  const ctor = made.length === 1 && /^(?:new\s+)?(?:anthropic\s*\.\s*)?((?:Async)?Anthropic)\s*\(/.exec(c.mask.slice(made[0].start, made[0].end));
  const imports = (python ? pyImports : jsImports)(c);
  const from = ctor && (imports.get(ctor[1]) || imports.get("anthropic"));
  if (!from || !/^(?:@anthropic-ai\/sdk|anthropic)$/.test(from.module)) return "The Anthropic client is created somewhere else, so Caelo cannot tell which service it talks to.";
  // Apart from where it is made, the client is only called: it is not a parameter that hides the one above.
  if (uses(c, call.client).filter((i) => !/^\s*\??\./.test(c.mask.slice(i + call.client.length, i + call.client.length + 40))).length !== 1) return "The name of the Anthropic client is used for something else in this file, so Caelo cannot tell which service this call reaches.";
  if (/base_?url/i.test(c.mask.slice(made[0].start, made[0].end))) return "The client uses its own baseURL, and not every gateway accepts cache_control.";
  let fields;
  if (python) fields = kwargs(c, call.open);
  else {
    const args = items(c, call.open);
    if (!args.length || !isObject(c, args[0])) return "The request is built outside the call.";
    fields = props(c, args[0].start);
  }
  if (fields.some((f) => /^(?:\.\.\.|\[|\*\*|)$/.test(f.key))) return "Part of the request comes from a variable, which may change the prompt between calls.";
  if (new Set(fields.map((f) => f.key)).size !== fields.length) return "The request sets the same field twice.";
  const field = (key) => fields.find((f) => f.key === key);
  const system = field("system")?.value;
  const name = system && c.text.slice(system.start, system.end);
  const value = name && isName(name) && usedOnce(c, name) ? fixedValue(c, name) : null;
  const prompt = value && plainString(c, value);
  if (!prompt) return "The system prompt is not one fixed text in this file, so it may change between calls.";
  const tools = field("tools");
  if (tools) {
    // Tools come before the system prompt in the cached part, so they have to be fixed as well.
    const t = tools.value || { start: tools.start, end: tools.end };
    const id = c.mask.slice(t.start, t.end);
    const list = isName(id) ? usedOnce(c, id) && fixedValue(c, id) : t;
    if (!list || !literalList(c, list)) return "The tools come before the system prompt in the cached part, and this file does not show that they stay the same between calls.";
  }
  const model = field("model")?.value;
  const modelName = model && c.mask[model.start] !== '"' ? isName(c.mask.slice(model.start, model.end)) && fixedValue(c, c.mask.slice(model.start, model.end)) : model;
  const id = modelName && plainString(c, modelName);
  const min = id && CACHE_MIN.find(([re]) => re.test(id))?.[1];
  if (!min) return "Caelo cannot tell which model this call uses, or Anthropic lists no minimum prompt size for it.";
  if (prompt.replace(/(?:\\[nrt]|\s)+/g, " ").length / CHARS_PER_TOKEN < min) return `The system prompt may not be long enough: ${id} caches nothing shorter than ${min} tokens.`;
  // input_tokens leaves out cached tokens, so a meter that reads only that number would start to under-count.
  const elsewhere = memo(ctx, "cache blockers", () => {
    for (const rel of ctx.files()) {
      const code = /\.(?:[cm]?[jt]sx?|py)$/i.test(rel);
      if (!code && !/(?:^|\/)\.env|\.(?:ya?ml|toml|json)$/i.test(rel)) continue;
      const t = ctx.read(rel) || "";
      if (/\bANTHROPIC_BASE_URL\b/.test(t)) return `${rel} sets ANTHROPIC_BASE_URL, so calls may go through a gateway, and not every gateway accepts cache_control.`;
      if (code && /\binput_tokens\b/.test(t) && !/cache_(?:creation|read)/.test(t)) return `${rel} reads input_tokens, which leaves out cached tokens, so your usage numbers would become too low.`;
    }
    return null;
  });
  if (elsewhere) return elsewhere;
  return {
    tier: "review",
    title: CACHE_TITLE,
    why: `This call sends the same long system prompt again at full price on every step; marking it lets Anthropic reuse it for calls less than 5 minutes apart.`,
    secrets: [],
    edits: [{ file, start: system.start, end: system.end, text: python ? `[{"type": "text", "text": ${name}, "cache_control": {"type": "ephemeral"}}]` : `[{ type: "text", text: ${name}, cache_control: { type: "ephemeral" } }]` }],
    manual: [
      "Make two calls within a minute and check that usage.cache_read_input_tokens is above 0 on the second one.",
      "Writing to the cache costs 1.25 times the normal input price, so this pays off only when calls follow each other within 5 minutes.",
    ],
  };
}

export function proposeCache(ctx, finding) {
  if (ctx.read(finding.file) === null) return null;
  const edit = cacheEdit(ctx, finding);
  if (typeof edit === "object") return edit;
  return manual(CACHE_TITLE, edit, [
    "Put everything that stays the same first (tools, then the system prompt) and everything that changes, such as dates, names and the question, in the messages.",
    "Add cache_control: { type: \"ephemeral\" } to the last block that stays the same, and check in Anthropic's prompt caching guide that the part before it is long enough for your model.",
    "If you work out cost from usage, add cache_creation_input_tokens and cache_read_input_tokens, because input_tokens leaves them out.",
    "Make two calls within a minute and check that usage.cache_read_input_tokens is above 0 on the second one.",
  ]);
}
