// Caelo rules. Every check here is a deterministic pattern match over file text and file names:
// provider key formats, secrets behind browser-public variable names, open Firebase rules,
// permissive or missing Postgres row-level security in Supabase migrations, and env files that git
// tracks. Nothing here executes project code, calls a network service, or uses a model.
//
// Scope is deliberate: these are the widely known, pattern-detectable leaks. Logic bugs (broken
// auth, tenancy, data flow, billing) need a human or a deeper tool, and Caelo does not claim them.
// The AI spend checks are the exception that proves it: they only report what a file plainly shows
// (an AI route with no sign-in check, no rate limiter or usage cap anywhere), always as needs_review.
//
// Safety: secret VALUES are redacted at the point of detection. Nothing here ever returns a raw
// secret; callers receive only the masked form.
import path from "node:path";

/**
 * Text that came from the scanned folder (a file path, a matched line, a name), made safe to print:
 * control, bidirectional and zero-width characters become a visible \uXXXX escape, and the length is
 * bounded. A path or value can then never add a line to the report, send an escape sequence to the
 * terminal, or hide text from a reader. Applied to every finding in scanDir (lib/scan.js).
 */
export function clean(value, max = 400) {
  const t = String(value).replace(
    /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
  return t.length > max ? t.slice(0, max) + "…" : t;
}

/** Report a secret's length without retaining any secret-derived characters. */
export function redact(secret) {
  return `[redacted] (${String(secret).length} chars)`;
}

// Provider secret patterns. `B` stops a match from starting in the middle of a longer token
// (so "task-…" or a base64 blob does not look like a key).
const B = "(?<![A-Za-z0-9_-])";
export const SECRET_PATTERNS = [
  { id: "stripe-secret", title: "Stripe live secret key", sev: "critical", re: new RegExp(B + "sk_live_[0-9a-zA-Z]{20,}", "g") },
  { id: "stripe-restricted", title: "Stripe live restricted key", sev: "critical", re: new RegExp(B + "rk_live_[0-9a-zA-Z]{20,}", "g") },
  // Legacy keys are one long alphanumeric run; project, service-account and admin keys also use "-" and "_".
  { id: "openai", title: "OpenAI API key", sev: "critical", re: new RegExp(B + "sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|[A-Za-z0-9]{40,})", "g") },
  { id: "anthropic", title: "Anthropic API key", sev: "critical", re: new RegExp(B + "sk-ant-[A-Za-z0-9_-]{30,}", "g") },
  { id: "aws-akia", title: "AWS access key id", sev: "critical", re: new RegExp(B + "AKIA[0-9A-Z]{16}(?![0-9A-Za-z])", "g") },
  { id: "github-pat", title: "GitHub personal access token", sev: "critical", re: new RegExp(B + "(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})", "g") },
  { id: "github-oauth", title: "GitHub OAuth token", sev: "high", re: new RegExp(B + "gho_[A-Za-z0-9]{36}", "g") },
  { id: "sendgrid", title: "SendGrid API key", sev: "critical", re: new RegExp(B + "SG\\.[A-Za-z0-9_-]{20,}\\.[A-Za-z0-9_-]{30,}", "g") },
  { id: "slack", title: "Slack token", sev: "high", re: new RegExp(B + "xox[baprs]-[A-Za-z0-9-]{10,}", "g") },
  { id: "google-api", title: "Google API key", sev: "high", re: new RegExp(B + "AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])", "g") },
  // Require key material after the header, so code that merely strips a PEM header is not flagged.
  { id: "private-key", title: "Private key block", sev: "critical", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:\\r|\\n|[\s"'`+])*[A-Za-z0-9+/=]{40,}/g },
  { id: "supabase-secret", title: "Supabase secret key (sb_secret_)", sev: "critical", re: new RegExp(B + "sb_secret_[A-Za-z0-9_-]{20,}", "g") },
];

// Documentation placeholders ("sk_live_xxxxxxxx", "sb_secret_your_key_here", AWS's ...EXAMPLE key)
// have the right shape but are not secrets. A value with almost no variety is also a placeholder.
const PLACEHOLDER_RE = /your|example|placeholder|change_?me|replace|dummy|redacted|sample|insert|x{4,}|\*{3,}|\.{3}|here$/i;
export function looksPlaceholder(value) {
  const v = String(value);
  return PLACEHOLDER_RE.test(v) || new Set(v.slice(-24)).size < 6;
}

// ---- Secret context (precision gate of 8 Dec 2026) -------------------------------------------------
// On 500 public AI repos almost every provider-key hit was test data: fixtures, planted leak-test
// datasets, redaction tests and format examples (ops/reports/caelo-precision-gate-2026-12-08.md). A key
// is reported as a finding only where it can reach a running app. The same value in a test or example
// becomes a low "secret-shaped value in test data" note, which is off by default.

/** Folders and file names that hold tests, fixtures, examples, docs or datasets, never served code. */
export const TEST_PATH_RE =
  /(?:^|\/)(?:tests?|__tests__|tests?[-_][^/]*|[^/]*[-_]tests?|e2e|specs?|fixtures?|__fixtures__|testdata|test_?data|testing|examples?|docs?|samples?|mocks?|__mocks__|__snapshots__|snapshots?|datasets?|corpus|corpora|benchmarks?|evals?)\/|\.(?:test|spec|e2e|stories)\.[a-z0-9]+$|(?:^|\/)(?:test_[^/]*\.py|[^/]*_test\.(?:py|go|rb)|conftest\.py)$|\.snap$/i;
// Course and book material: a top-level numbered section folder ("3.2/") or a chapter, lesson, week or
// day folder ("chapter-4/", "lesson03/"). Teaching demos are not a deployed app.
export const TEACHING_PATH_RE = /^\d+\.\d+(?:\.\d+)*[^/]*\/|(?:^|\/)(?:chapter|chap|ch|lesson|lecture|week|day)[-_ ]?\d+[^/]*\//i;
// A file whose own name says it is test material for a scanner or a redactor.
const TEST_NAME_RE = /leak|canary|planted|honeypot|redact|sanitiz|scrub|fake|dummy|secret[-_]?scan/i;
// A code file that is test code wherever it lives: it imports or drives a test framework.
const TEST_FRAMEWORK_RE =
  /from\s+['"](?:vitest|@jest\/globals|node:test|mocha|chai|bun:test|@playwright\/test)['"]|require\(\s*['"](?:node:test|mocha|chai)['"]\s*\)|^[^\S\n]*import\s+(?:pytest|unittest)\b|^[^\S\n]*from\s+unittest\b|\b(?:describe|it|test)\s*\(\s*['"`][^\n]{0,200}\n[\s\S]{0,400}?\b(?:expect|assert)\b/m;
const ENV_FILE_RE = /(?:^|\/)\.env(?:\.[A-Za-z0-9_-]+)*$/;
const PROSE_RE = /\.(?:md|mdx|markdown|txt|rst)$/i;

/**
 * Why a file is test or example material, or null when it may be runtime code or config.
 * `corpus` is set by the caller when one file holds keys of many providers (a scanner's test corpus).
 */
export function secretFileContext(relPath, text, corpus = false) {
  if (TEST_PATH_RE.test(relPath)) return "test or example path";
  const base = relPath.split("/").pop();
  if (TEST_NAME_RE.test(base)) return "secret-scanner or redaction test file";
  if (ENV_FILE_RE.test(relPath)) return /\.env\.(?:test|ci)$/i.test(base) ? "test env file" : null;
  if (corpus) return "secret-scanner test corpus (keys of many providers in one file)";
  if (CODE_FILE_RE.test(relPath) && TEST_FRAMEWORK_RE.test(text)) return "test code";
  return null;
}

const SEQUENCES = ["0123456789", "abcdefghijklmnopqrstuvwxyz"];
/** Shannon entropy of a string, in bits per character. */
function entropy(s) {
  const n = new Map();
  for (const c of s) n.set(c, (n.get(c) || 0) + 1);
  let h = 0;
  for (const k of n.values()) h -= (k / s.length) * Math.log2(k / s.length);
  return h;
}
/** A value that is obviously synthetic: a marker word, a long run, a counting sequence or low entropy. */
export function looksSynthetic(value) {
  const v = String(value);
  if (looksPlaceholder(v) || /fake|dummy|test|mock|example|sample|sentinel|canary|invalid|bogus|not[-_]?real/i.test(v)) return true;
  if (/(.)\1{4,}/.test(v)) return true;
  // The same chunk typed twice or more ("some44charsome44char") is a hand-made filler, not a key.
  if (/^(.{4,})\1+$/.test(v)) return true;
  const low = v.toLowerCase();
  for (const seq of SEQUENCES) for (let i = 0; i + 6 <= seq.length; i++) if (low.includes(seq.slice(i, i + 6))) return true;
  const body = v.replace(/^[A-Za-z]{2,4}[_-](?:[a-z]+[_-])?/, "");
  return body.length >= 16 && entropy(body) < 3.3;
}

/** Words just above a value that introduce a format example, not a key in use. */
const EXAMPLE_LEAD_RE = /looks? like|for example|e\.g\.|such as|format|example:|sample:|will (?:look|be) (?:like|something)/i;
function exampleAbove(text, index) {
  let from = text.lastIndexOf("\n", index - 1);
  for (let k = 0; k < 3 && from > 0; k++) from = text.lastIndexOf("\n", from - 1);
  return EXAMPLE_LEAD_RE.test(text.slice(Math.max(0, from), index));
}

// Google keys that are public by design: Firebase web and mobile config, Maps JavaScript keys and
// other browser keys. They identify a project; the protection is an HTTP referrer and API restriction.
const GOOGLE_PUBLIC_FILE_RE = /(?:^|\/)(?:google-services\.json|GoogleService-Info\.plist|firebase[^/]*\.(?:json|js|ts))$/i;
// A key passed as a JSX prop (<APIProvider apiKey="...">, <LoadScript googleMapsApiKey=...>) is in the
// browser bundle by construction; Google's browser components take only browser keys.
const GOOGLE_PUBLIC_LINE_RE = /firebase|maps\.googleapis|maps\/api|libraries=places|google\.maps|recaptcha|PUBLIC|BROWSER|youtube|api_key"\s*:\s*\[|current_key|<\w[\w.]*\s[^<>]*\b(?:apiKey|googleMapsApiKey)=|APIProvider|LoadScript|useJsApiLoader/i;
const GOOGLE_PRIVATE_LINE_RE = /gemini|genai|generativelanguage|GOOGLE_API_KEY|customsearch|tenor|vertex/i;
// A key sent with Google's own APIs Explorer as referer is the Explorer's public browser key, borrowed:
// it belongs to Google, not to the project, and bills nobody the project pays for.
const GOOGLE_EXPLORER_RE = /explorer\.apis\.google\.com/i;
// A Firebase web config object in code: its apiKey is a public project identifier.
const FIREBASE_CONFIG_CODE_RE = /authDomain|firebaseapp\.com|messagingSenderId|\bfirebaseConfig\b|from\s+['"]firebase\/app['"]/;
// A contributing guide is written for the project's developers; a key-shaped value in it is a format
// example for fixtures or tooling, not a credential any app reads.
const CONTRIBUTOR_GUIDE_RE = /(?:^|\/)CONTRIBUTING(?:\.[a-z]+)?$/i;

/**
 * Line numbers for one text: `lineOf(index)` is the 1-based line that holds the character at `index`.
 * The newline positions are collected once, on first use, and each lookup is a binary search.
 * Counting from the top of the file for every finding made a file with tens of thousands of findings
 * quadratic, which let a scanned repository stall the scan.
 */
export function lineCounter(text) {
  let breaks = null;
  return (index) => {
    if (!breaks) {
      breaks = [];
      for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", i + 1)) breaks.push(i);
    }
    let lo = 0, hi = breaks.length; // the number of newlines before `index`
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (breaks[mid] < index) lo = mid + 1;
      else hi = mid;
    }
    return lo + 1;
  };
}

function lineAt(text, index) {
  const start = text.lastIndexOf("\n", index - 1) + 1;
  const end = text.indexOf("\n", index);
  return text.slice(start, end === -1 ? text.length : end);
}

/**
 * Characters of key material in the PEM block that starts at `index`, up to its END line (escaped
 * newlines and quotes in source strings are skipped). A real key has hundreds; a format example a few.
 */
function privateKeyLength(text, index) {
  const header = text.indexOf("-----", text.indexOf("PRIVATE KEY", index)) + 5;
  const end = text.indexOf("-----END", header);
  const body = text.slice(header, end === -1 ? Math.min(text.length, header + 8000) : Math.min(end, header + 8000));
  return body.replace(/\\[rn]|[^A-Za-z0-9+/=]/g, "").length;
}

/** Decode a JWT payload without verifying. Returns the parsed object or null. */
export function decodeJwtPayload(jwt) {
  try {
    const part = jwt.split(".")[1];
    const json = Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
    return JSON.parse(json);
  } catch {
    return null;
  }
}

// A match starts only at a token boundary and every segment is bounded, so scanning stays linear.
// Without the boundary, a file of repeated "eyJ" made every occurrence a fresh start (quadratic time).
export const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,2000}\.[A-Za-z0-9_-]{30,6000}\.[A-Za-z0-9_-]{10,2000}/g;

// ---- Browser-public variable names ---------------------------------------------------------------
// Frameworks inline any variable with these prefixes into the JavaScript every visitor downloads.
const PUBLIC_VAR_RE = /\b(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_|PUBLIC_)[A-Z0-9_]+/g;
// Names that say "secret" outright, as a whole word (VITE_SECRETARY_MODE is not a secret).
const SECRET_WORD_RE = /SERVICE_ROLE|(?:^|_)(?:SECRET|PRIVATE)(?:_|$)|PASSWORD$|PASSWD$/;
// Values made for local development, demos or tests (an App Check debug token, a demo password).
const NOT_LIVE_NAME_RE = /(?:^|_)(?:DEBUG|DEMO|TEST|TESTING|MOCK|DUMMY|FAKE|SAMPLE|EXAMPLE|PLACEHOLDER|DEV)(?:_|$)/;
// "KEY" in the sense of a lookup key, not a credential.
const NOT_A_CREDENTIAL_RE = /(?:STORAGE|CACHE|QUERY|SORT|PRIMARY|FOREIGN|PARTITION|IDEMPOTENCY)_KEY$/;
// A name that opens with a verb is a switch (VITE_ALLOW_PASSWORD=1 shows the password form), not a credential.
const SWITCH_NAME_RE = /^(?:ALLOW|ENABLE|ENABLED|DISABLE|DISABLED|SHOW|HIDE|REQUIRE|SKIP|HAS|IS|USE)_/;
// Free keys for read-only public catalogues (films, games, stock photos). They bill nothing and write nothing.
const CATALOGUE_KEY_RE = /(?:^|_)(?:TMDB|OMDB|RAWG|PEXELS|PIXABAY)_/;
const PUBLIC_PREFIX_RE = /^(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC|GATSBY|PUBLIC)_/;
// Keys that are designed to ship to the browser. Flagging these would be noise on almost every app.
const PUBLIC_BY_DESIGN_RE =
  /ANON|PUBLISHABLE|PUBLIC_KEY|PUBLIC_API_KEY|SITE_?KEY|CLIENT_ID|CLIENT_KEY|VAPID|FIREBASE|POSTHOG|SENTRY|MAPBOX|MAPS|RECAPTCHA|TURNSTILE|HCAPTCHA|PUSHER|ALGOLIA_SEARCH|MIXPANEL|AMPLITUDE|SEGMENT|ONESIGNAL|REVENUECAT|RAZORPAY_KEY_ID|LOGO_DEV|CRISP|INTERCOM|GTM|ANALYTICS|MEASUREMENT/;
// Client keys made for the browser: Stream chat and video keys, Paddle client tokens, TinyMCE, Google
// browser keys (restricted by referrer), log ingest source tokens. Only for names behind a public
// prefix: a server-side GOOGLE_API_KEY is usually a Gemini key.
const BROWSER_KEY_RE = /STREAM(?:_CHAT|_VIDEO|_IO)?_(?:API_)?KEY|PADDLE|TINYMCE|CLIENT_TOKEN|SOURCE_TOKEN|GOOGLE_(?:API|PICKER|PLACES|BROWSER)_?KEY|GIPHY|TENOR|ANKR|ALCHEMY|INFURA|QUICKNODE|WALLETCONNECT|(?:^|_)RPC(?:_|$)/;
// (Blockchain RPC keys, ANKR to RPC above, are embedded by dApp frontends by design and protected by an
// origin allowlist, not by secrecy.)
// Files that never reach a browser bundle: API routes, server modules and folders, scripts, and
// languages that do not run in a browser.
const SERVER_FILE_RE =
  /(?:^|\/)(?:pages|app|src\/app|src\/pages)\/api\/|(?:^|\/)route\.[cm]?[jt]sx?$|(?:^|\/)(?:server|servers|backend|scripts?|functions|workers?|cron|jobs|lambdas?|agent-worker)\/|(?:^|\/)server\.[cm]?[jt]sx?$|\.server\.[cm]?[jt]sx?$|(?:^|\/)middleware\.[jt]s$|\.(?:py|go|rb|java|rs|php|cs)$/i;
// Providers whose API keys are server-only; there is no browser-safe variant.
const SERVER_ONLY_RE =
  /(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|GROQ|MISTRAL|COHERE|REPLICATE|ELEVENLABS|DEEPSEEK|OPENROUTER|PERPLEXITY|HUGGINGFACE|HUGGING_FACE|TOGETHER|FIREWORKS|FEATHERLESS|CHUTES|ZHIPU|DASHSCOPE|MOONSHOT|DEEPGRAM|ASSEMBLYAI|VOYAGE|PINECONE|TAVILY|SERPAPI|FIRECRAWL|N8N|RESEND|SENDGRID|MAILGUN|POSTMARK|TWILIO|BREVO|BEEHIIV|AWS|GITHUB|SLACK|TELEGRAM|NOTION|AIRTABLE|(?:^|_)(?:XAI|ZAI|GLM|HF|GROK)_)[A-Z0-9_]*(?:KEY|TOKEN|KEY_ID)$/;
const GENERIC_KEY_RE = /(?:_KEY|APIKEY|_TOKEN)$/;

/** Classify a browser-public variable name: "secret" | "server-only" | "unclear" | null (fine). */
export function classifyPublicVar(name) {
  const bare = name.replace(PUBLIC_PREFIX_RE, "");
  if (NOT_LIVE_NAME_RE.test(bare) || SWITCH_NAME_RE.test(bare)) return null;
  if (SECRET_WORD_RE.test(name)) return "secret";
  if (PUBLIC_BY_DESIGN_RE.test(name) || BROWSER_KEY_RE.test(name) || NOT_A_CREDENTIAL_RE.test(name) || CATALOGUE_KEY_RE.test(name)) return null;
  if (SERVER_ONLY_RE.test(name)) return "server-only";
  if (GENERIC_KEY_RE.test(name)) return "unclear";
  return null;
}

// Modules that cannot run in a browser: a file that imports them is server code wherever it sits.
const SERVER_IMPORT_RE =
  /(?:from\s+|require\(\s*|import\s+)['"](?:firebase-admin[\w/]*|server-only|node:[a-z_/]+|fs|fs\/promises|child_process|nodemailer|@prisma\/client|pg|mysql2?|mongoose|express)['"]|^[^\S\n]*['"]use server['"]/m;
// A read of a server-side variable (no public prefix): such a value is empty in a browser bundle, so
// code that depends on it runs on the server (an upload helper that signs with CLOUDINARY_API_SECRET).
const SERVER_ENV_READ_RE =
  /process\.env\.(?!(?:NEXT_PUBLIC_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_|VITE_|PUBLIC_))[A-Z][A-Z0-9_]*(?:SECRET|PRIVATE|PASSWORD|SERVICE_ROLE|DATABASE_URL|API_KEY|TOKEN)[A-Z0-9_]*\b/;
// Code that only sends the value when the app runs in development.
const DEV_ONLY_RE = /import\.meta\.env\.DEV\b|\bisDev(?:elopment)?\b|__DEV__|NODE_ENV\s*[!=]==?\s*['"]development['"]|!\s*isProd(?:uction)?\b|isProd(?:uction)?\s*\?\s*(?:''|""|null|undefined)/;
// The author says the value is public on purpose.
const SAID_PUBLIC_RE = /publishable|safe\s+(?:for|in|to\s+(?:use|expose|ship)\s+in)\s+(?:the\s+)?(?:browser|client|frontend)|public\s+by\s+design|not\s+a\s+secret|is\s+public\b/i;
// The value goes out as a credential: an auth header, an API key header or an API key query parameter.
const CREDENTIAL_SINK_RE =
  /authorization|bearer|['"`]x-[\w-]*(?:key|token|auth)[\w-]*['"`]|['"`]api-?key['"`]|[?&](?:api_?key|app_?key|apikey|key|token|access_token)=|searchParams\.(?:set|append)\(\s*['"](?:api_?key|app_?key|apikey|key|token|access_token)['"]|dangerouslyAllowBrowser|\bapi_?key\s*:\s*[\w.]+\s*(?:[,}]|$)/i;

/** Whether `index` sits in a comment. Looks back a bounded distance; `image/*` in a string opens no comment. */
function inComment(text, index) {
  const from = Math.max(0, index - 4000);
  const before = text.slice(from, index);
  const line = before.slice(before.lastIndexOf("\n") + 1);
  if (/(?:^|[\s;,)])\/\//.test(line)) return true;
  const open = before.lastIndexOf("/*");
  return open > before.lastIndexOf("*/") && (open === 0 ? from === 0 : /[\s{(,;]/.test(before[open - 1]));
}

/** Text with whole-line comments and comment blocks blanked in place, so an apostrophe in one opens no string. */
function withoutComments(text) {
  let block = false;
  return text.split("\n").map((line) => {
    const starts = !block && /^\s*\{?\/\*/.test(line);
    const comment = block || starts || /^\s*\/\//.test(line);
    if (starts) block = true;
    if (block && line.includes("*/")) block = false;
    return comment ? " ".repeat(line.length) : line;
  }).join("\n");
}

/**
 * The value of a condition in a production build: true, false, or null when the code does not settle it.
 * Reads the build flags (import.meta.env.DEV and PROD, __DEV__), a comparison of NODE_ENV, MODE or
 * VERCEL_ENV with a stage name, and constants of this file built from them.
 */
function inProduction(expr, text, depth = 0) {
  let e = expr.trim();
  if (!e || e.length > 600 || depth > 6) return null;
  while (e[0] === "(" && spanLength(e, 0) === e.length) e = e.slice(1, -1).trim();
  for (const [op, decides] of [["||", true], ["&&", false]]) {
    const parts = splitTop(e, op);
    if (parts.length < 2) continue;
    const values = parts.map((x) => inProduction(x, text, depth + 1));
    if (values.includes(decides)) return decides;
    return values.includes(null) ? null : !decides;
  }
  if (/^!(?!=)/.test(e)) {
    const v = inProduction(e.slice(1), text, depth + 1);
    return v === null ? null : !v;
  }
  if (/^import\.meta\.env\??\.PROD$/.test(e)) return true;
  if (/^(?:import\.meta\.env\??\.DEV|__DEV__)$/.test(e)) return false;
  const cmp = /^(?:[\w.?]*(?:NODE_ENV|VERCEL_ENV|[vV]ercelEnv)|import\.meta\.env\??\.MODE)\s*([!=])==?\s*['"](production|development|preview|staging|local|test)['"]$/.exec(e);
  if (cmp) return (cmp[2] === "production") === (cmp[1] === "=");
  if (!/^[A-Za-z_$][\w$]*$/.test(e)) return null;
  const def = new RegExp(String.raw`\bconst\s+${e.replace(/\$/g, "\\$")}\s*(?::\s*boolean\s*)?=\s*((?:(?:\|\||&&)\s*\n|\n\s*(?:\|\||&&)|[^;\n]){1,500})`).exec(text);
  return def ? inProduction(def[1], text, depth + 1) : null;
}
/** An expression split at an operator outside brackets and strings. */
export function splitTop(e, op) {
  const out = [];
  let start = 0;
  for (let i = 0; i < e.length; i++) {
    if (/[([{'"`]/.test(e[i])) {
      if (/['"`]/.test(e[i])) { const q = e[i]; for (i++; i < e.length && e[i] !== q; i++) if (e[i] === "\\") i++; }
      else i += Math.max(0, spanLength(e, i) - 1);
    } else if (e.startsWith(op, i)) { out.push(e.slice(start, i)); i += op.length - 1; start = i + 1; }
  }
  out.push(e.slice(start));
  return out;
}

/**
 * Where the first `if` directly inside text.slice(from, to) (not in a nested block) sits that a production
 * build always takes and that leaves the function, or -1. Nothing after it runs in production.
 */
function productionExit(text, from, to) {
  for (let i = from; i < to; i++) {
    const c = text[i];
    if (c === "{" || c === "(" || c === "[") { i += spanLength(text.slice(i, to), 0) - 1; continue; }
    if (c !== "i" || !/^if\s*\(/.test(text.slice(i, i + 12)) || /[\w$.]/.test(text[i - 1] || "")) continue;
    const open = text.indexOf("(", i);
    const close = open + spanLength(text.slice(open, to), 0);
    const body = close + /^\s*/.exec(text.slice(close, close + 200))[0].length;
    const end = text[body] === "{" ? body + spanLength(text.slice(body, to), 0) : body;
    const leaves = end > body ? /(?:^|[;{}\n])\s*(?:return|throw)\b[^{}]*(?:\{[^{}]*\}[^{}]*)*\}$/.test(text.slice(body, end)) : /^(?:return|throw)\b/.test(text.slice(body, body + 8));
    if (leaves && inProduction(text.slice(open + 1, close - 1), text) === true) return i;
    i = Math.max(i, end - 1);
  }
  return -1;
}

/**
 * Whether the code at `index` runs only outside production: inside an `if` a production build never
 * takes, or before or after an exit it always takes. Vite and Next.js drop that code from the published
 * bundle. A helper whose callers are all development-only is not followed.
 */
function developmentOnly(text, index) {
  const floor = Math.max(0, index - 8000);
  let depth = 0;
  let inner = true;
  let levels = 0;
  for (let i = index - 1; i >= floor && levels < 12; i--) {
    if (text[i] === "}") depth++;
    else if (text[i] === "{" && depth) depth--;
    else if (text[i] === "{") {
      levels++;
      // The condition of the block that opens here, and the exits above the read in the same block.
      const head = text.slice(Math.max(floor, i - 400), i);
      const at = [...head.matchAll(/\bif\s*\(/g)].pop();
      const cond = at && /^if\s*(\([\s\S]*\))\s*$/.exec(head.slice(at.index));
      if (cond && spanLength(cond[1], 0) === cond[1].length && inProduction(cond[1], text) === false) return true;
      if (productionExit(text, i + 1, index) >= 0) return true;
      // The value read first and the exit right after it: nothing but a presence check may come between.
      if (inner) {
        const end = i + spanLength(text.slice(i, i + 6000), 0);
        const held = /(?:const|let|var)\s+(\w+)[^=\n]*=[^\n;]*$/.exec(text.slice(text.lastIndexOf("\n", index) + 1, index));
        const after = text.indexOf("\n", index);
        if (held && after > 0 && after < end) {
          const exit = productionExit(text, after, end);
          const between = exit >= 0 && text.slice(after, exit).replace(/\bif\s*\([^(){}\n]*\)\s*return(?:\s+(?:null|undefined|false|''|""))?\s*;?/g, "");
          if (exit >= 0 && !new RegExp(String.raw`\b${held[1]}\b`).test(between)) return true;
        }
      }
      inner = false;
    }
  }
  return false;
}

/**
 * True when a read of a browser-public variable in client code ships a live secret: not a guard that
 * only checks the name is unset, not a development-only value, not a key the author documents as
 * publishable, and, for a name Caelo cannot classify ("unclear"), a value that is sent as a credential.
 */
function liveBrowserRead(text, index, name, kind) {
  // Every window is bounded, so a file of thousands of reads on one line stays linear.
  const from = Math.max(0, index - 300);
  const before = text.slice(from, index); // this line and the ones just above it
  const after = text.slice(index, index + 300);
  const lineStart = from + before.lastIndexOf("\n") + 1;
  const line = text.slice(lineStart, index) + after.split("\n")[0];
  // A presence check that reports an error: `if (process.env.NEXT_PUBLIC_X) errors.push(...)`.
  if (/\bif\s*\(\s*!?\s*$|!!\s*$|Boolean\(\s*$/.test(text.slice(lineStart, index).replace(/(?:process\.env|import\.meta\.env|\benv)\s*\??\.?\s*\[?\s*['"`]?$/, "")) &&
    /throw\b|error|warn|should not|must not|never/i.test(text.slice(index, index + 200))) return false;
  if (DEV_ONLY_RE.test(before.slice(-160)) || DEV_ONLY_RE.test(line)) return false;
  // A feature flag: the value is only compared with "true" or "false", so it is a switch, not a credential.
  if (/^[\w$.?\]'"`]*\s*[!=]==?\s*['"`](?:true|false|1|0|yes|no|on|off|enabled|disabled)['"`]/i.test(text.slice(index + name.length, index + name.length + 60))) return false;
  if (SAID_PUBLIC_RE.test(before) || SAID_PUBLIC_RE.test(line)) return false;
  // The apiKey of a Firebase web config (it sits beside authDomain) identifies the project, whatever the
  // variable is called.
  if (/\bapiKey\s*:[^,\n]*$/.test(text.slice(lineStart, index)) && /^[^{}]*\b(?:authDomain|messagingSenderId)\s*:/.test(after)) return false;
  // A bundler `define` that maps a name to itself runs in Node and ships nothing by itself. Client code
  // that names the variable is reported where it reads it.
  if (line.includes("JSON.stringify") && new RegExp(String.raw`['"](?:process\.env|import\.meta\.env)\.${name}['"]\s*:\s*JSON\.stringify\([^)\n]*\b${name}\b`).test(line)) return false;
  if (kind !== "unclear") return true;
  // Follow the value one step: the name it is stored under (const appKey = ..., apiKey: ...).
  const held = /(?:(?:const|let|var)\s+(\w+)\s*(?::[^=\n]*)?=|(\w+)\s*:)\s*[^\n]*$/.exec(text.slice(lineStart, index));
  const names = [name, held && (held[1] || held[2])].filter(Boolean);
  for (const n of names) {
    const re = new RegExp(String.raw`[^\n]*\b${n}\b[^\n]*`, "g");
    for (const m of text.slice(Math.max(0, index - 6000), index + 6000).matchAll(re)) if (m[0].length < 400 && CREDENTIAL_SINK_RE.test(m[0]) && !/^\s*(?:\/\/|\*|#)/.test(m[0])) return true;
  }
  return false;
}

// ---- Firebase ------------------------------------------------------------------------------------
// `allow <ops>: if true;` and the bare `allow <ops>;` both mean "no condition".
// Firebase's "test mode" default, `if request.time < timestamp.date(...)`, is also no condition until
// that date: anyone can read and write while it is in force.
const FIREBASE_ALLOW_RE =
  /\ballow\s+((?:read|write|get|list|create|update|delete)(?:\s*,\s*(?:read|write|get|list|create|update|delete))*)\s*(?::\s*if\s+(?:true|request\.time\s*<\s*timestamp\.date\s*\([\d\s,]*\))\s*)?(?=;|\}|$)/gm;
// Rules files that no deployed app uses: CI and editor tooling in hidden folders (.github, .claude),
// tests, emulator fixtures, examples and docs.
const FIREBASE_NOT_DEPLOYED_RE = /(?:^|\/)\.[^/]+\//;
const RTDB_OPEN_RE = /"\.(read|write)"\s*:\s*(?:true|"true")/g;
// Open reads that are public on purpose (precision round 2, 9 Dec 2026: 23 of 26 held-out hits were
// public dashboards and leaderboards). A collection named for public content, or one whose rules
// mention no per-user field, is published data. Names and fields of private data keep the finding.
// Published listings and what people post about them (reviews, ratings, a restaurant or product catalog)
// are public content too (round 3, 9 Dec 2026).
const FIREBASE_PUBLIC_NAME_RE = /^public|public$|leaderboard|rank|scores?$|stats?$|statistic|feeds?$|alerts?$|reports?$|^(?:reviews?|ratings?|restaurants?|venues?|places?|listings?|products?|catalog|categor(?:y|ies)|menus?)$/i;
const FIREBASE_PRIVATE_NAME_RE =
  /user|profile|account|member|customer|client|message|chat|conversation|inbox|payment|billing|invoice|order|transaction|wallet|subscription|private|secret|token|credential|setting|session|notification|contact|address|email|phone|health|medical|patient|booking|reservation|appointment|upload|file|attachment|note|draft|journal|diar(?:y|ies)/i;
const FIREBASE_PUBLIC_MEDIA_RE = /^(?:avatars?|profile[-_]?(?:pics?|pictures?|images?|photos?))$/i;
// A path wildcard or a document field that ties a document to one person, or marks it private.
const FIREBASE_OWNER_FIELD_RE =
  /^(?:user|owner|creator|author|uid|reporter|sender|recipient|receiver|member|customer|account|createdBy|created_by|participant|sharedWith|shared_with)s?(?:_?id|_?uid|_?ids)?$|^(?:is_?)?(?:public|private)$|^visibility$/i;

/**
 * Whether an unconditional read is public on purpose. `path` is the innermost `match` path, `block`
 * its body. A read over the whole database (`/{document=**}`) is never treated as intended.
 */
function firebaseReadIntended(path, block, helpers) {
  const segments = path.split("/").filter(Boolean);
  const literals = segments.filter((s) => !/[{}$]/.test(s) && !/^(?:databases|documents|b|o)$/.test(s));
  if (!literals.length) return false;
  // A user's avatar or profile picture is shown to other visitors by design, even under /users/{uid}/.
  if (FIREBASE_PUBLIC_MEDIA_RE.test(literals[literals.length - 1]) && !segments.some((s) => /=\*\*\}/.test(s))) return true;
  if (!segments.some((s) => /=\*\*\}/.test(s)) && firebasePublished(literals[literals.length - 1], block, helpers)) return true;
  if (segments.some((s) => /^\{([^}=]+)/.test(s) && FIREBASE_OWNER_FIELD_RE.test(/^\{([^}=]+)/.exec(s)[1]))) return false;
  const name = literals[literals.length - 1];
  if (FIREBASE_PUBLIC_NAME_RE.test(name)) return true;
  if (FIREBASE_PRIVATE_NAME_RE.test(name)) return false;
  // Only fields of stored documents count. `request.resource.data.authorUid == request.auth.uid` stamps
  // the author on a write; it says who may post (a public review), not who may read.
  for (const m of block.matchAll(/(?<!request\.)\bresource\.data\.(\w+)/g)) if (FIREBASE_OWNER_FIELD_RE.test(m[1])) return false;
  return true;
}

// Content people publish for others to see, and the folders that hold its pictures (post_images, item-photos).
const FIREBASE_PUBLISHED_NAME_RE =
  /(?:^|[_-])(?:posts?|stor(?:y|ies)|articles?|blogs?|news|recommendations?|recipes?|business(?:es)?|shops?|stores?|vendors?|venues?|restaurants?|galler(?:y|ies)|portfolios?|(?:post|stor(?:y|ies)|article|blog|item|product|listing|business|shop|store|restaurant|recipe|gallery|event|cover|banner)s?[_-]?(?:images?|photos?|pictures?|media|videos?|thumbnails?))$/i;
/**
 * Whether one collection or folder is published by its owners: it is named for published content, and
 * every write is refused or tied to the signed-in owner, so the author decided who may do what here and
 * left reading open. A write open to any signed-in user shows no such decision. A public profile counts
 * only when the rules list the fields it may hold. `helpers` maps each function of the file to its body.
 */
function firebasePublished(name, block, helpers) {
  const profile = /^profiles?$/i.test(name);
  if (block.length > 20_000 || (!profile && (!FIREBASE_PUBLISHED_NAME_RE.test(name) || FIREBASE_PRIVATE_NAME_RE.test(name)))) return false;
  // Only this block's own rules; a nested `match` is judged by itself.
  const own = firebaseBlocks(block).reduce((t, b) => t.slice(0, b.at) + " ".repeat(b.close - b.at) + t.slice(b.close), block);
  if (profile && !/\.keys\(\)\.hasOnly\(\s*\[/.test(own)) return false;
  if (/\bresource\.data\.(?:is_?)?(?:public|private|visibility)\b/i.test(own)) return false;
  let writes = 0;
  for (const m of own.matchAll(/\ballow\s+([a-z, \t]+?)\s*(?::\s*if\s+([^;]*))?;/g)) {
    if (!/write|create|update|delete/.test(m[1])) continue;
    if (++writes > 50) return false;
    const cond = (m[2] || "true").trim();
    if (cond === "false") continue;
    // A helper such as isOwner(userId) counts by what its own body checks.
    const called = [...cond.matchAll(/(?<![.\w])(\w+)\(/g)].map((c) => helpers.get(c[1]) || "");
    if (![cond, ...called].some((t) => /request\.auth\.uid\s*==|==\s*request\.auth\.uid\b/.test(t))) return false;
  }
  return writes > 0;
}

/** The Firebase product a rules file is for: "firestore", "storage" or null. */
export function firebaseService(text) {
  const m = /\bservice\s+(cloud\.firestore|firebase\.storage)\b/.exec(text);
  return m && (m[1] === "cloud.firestore" ? "firestore" : "storage");
}
/** Rules files a firebase.json deploys, as paths from the scan root. */
export function firebaseDeploys(relPath, text) {
  const dir = path.posix.dirname(relPath);
  return { dir: dir === "." ? "" : dir + "/", rules: [...text.matchAll(/"rules"\s*:\s*"([^"\n]{1,300})"/g)].map((m) => path.posix.join(dir, m[1])) };
}
/**
 * Whether a rules file is a stray copy: a firebase.json at or above its folder deploys another file of
 * this project for the same product, and no firebase.json names this one. `services` maps each rules
 * file to its product.
 */
export function firebaseStrayCopy(relPath, configs, services) {
  const service = services.get(relPath);
  if (!service || configs.some((c) => c.rules.includes(relPath))) return false;
  return configs.some((c) => relPath.startsWith(c.dir) && c.rules.some((r) => services.get(r) === service));
}

/** Every `match` block of a rules file as { at, open, close, path }, in file order. */
function firebaseBlocks(code) {
  const blocks = [];
  const stack = [];
  let pending = null;
  for (let i = 0; i < code.length; i++) {
    const c = code[i];
    if (c === "m" && code.startsWith("match ", i) && (i === 0 || /\W/.test(code[i - 1]))) {
      const head = /^match\s+(\S+)/.exec(code.slice(i, i + 300));
      pending = { at: i, path: head ? head[1] : "", body: i + (head ? head[0].length : 6) };
      i = pending.body - 1; // braces inside the path (`{userId}`) are not blocks
    } else if (c === "{") {
      if (pending) {
        const b = { at: pending.at, path: pending.path, open: i, close: code.length };
        blocks.push(b);
        stack.push(b);
        pending = null;
      } else stack.push(null);
    } else if (c === "}") {
      const b = stack.pop();
      if (b) b.close = i;
    }
  }
  return blocks;
}

/** Blank out comments but keep every character offset and newline, so line numbers stay right. */
const spaces = (m) => m.replace(/[^\n]/g, " ");
function blank(text, re) {
  return text.replace(re, spaces);
}

/**
 * Blank out block comments, keeping offsets and newlines as blank() does. A comment that is never closed is
 * left as it is. This is a plain scan, not a regex: a lazy pattern re-read the rest of the file from
 * every unclosed opener, so a file of them took minutes.
 */
function blankBlockComments(text) {
  let out = "";
  let pos = 0;
  for (;;) {
    const open = text.indexOf("/*", pos);
    const close = open === -1 ? -1 : text.indexOf("*/", open + 2);
    if (close === -1) return out + text.slice(pos);
    out += text.slice(pos, open) + spaces(text.slice(open, close + 2));
    pos = close + 2;
  }
}

// ---- SQL (Postgres row-level security, as used by Supabase) ---------------------------------------
export const sqlCode = (text) => blank(blankBlockComments(text), /--[^\n]*/g);
export const sqlName = (raw) => raw.replace(/"/g, "").replace(/^public\./i, "").toLowerCase();

// A lone carriage return and two Unicode separators also end a line for `^`, while most patterns here stop at \n only. A
// long run of them made each pattern read the rest of the file from every position. A reported line counts \n only,
// so each becomes a space: offsets and line numbers stay the same.
export const ODD_BREAK_RE = /\r(?!\n)|[\u2028\u2029]/g;
/** The text with \n or \r\n as its only line endings. Offsets and line numbers stay the same. */
export const plainBreaks = (text) => text.replace(ODD_BREAK_RE, " ");

/** Scan one file's text. Returns findings (already redacted). */
export function scanContent(relPath, text, opts = {}) {
  const findings = [];
  const add = (f) => findings.push({ file: relPath, ...f });
  const lineOf = lineCounter(text);

  if (!opts.skipSecrets) {
    // Every key-shaped match first, so the file can be judged as a whole: a file with keys of many
    // providers is a scanner's test corpus, not an app's config.
    const hits = [];
    for (const p of SECRET_PATTERNS) {
      p.re.lastIndex = 0;
      let m;
      const seen = new Set();
      while ((m = p.re.exec(text)) !== null) {
        const val = m[0];
        if (seen.has(val)) continue;
        seen.add(val);
        if (p.id !== "private-key" && looksPlaceholder(val)) continue;
        // The access key id inside a pre-signed S3 URL: the URL carries the id by design (anyone given
        // the link sees it), the signature expires, and the secret key is not there.
        if (p.id === "aws-akia" && /X-Amz-Credential=$/i.test(text.slice(Math.max(0, m.index - 20), m.index))) continue;
        hits.push({ p, val, index: m.index });
      }
    }
    JWT_RE.lastIndex = 0;
    let j;
    const seenJwt = new Set();
    while ((j = JWT_RE.exec(text)) !== null) {
      if (seenJwt.has(j[0])) continue;
      seenJwt.add(j[0]);
      const payload = decodeJwtPayload(j[0]);
      // iss "supabase-demo" is the fixed key every local `supabase start` uses; it is not a secret.
      if (payload && payload.role === "service_role" && payload.iss !== "supabase-demo") hits.push({ jwt: payload, val: j[0], index: j.index });
    }
    const providers = new Set(hits.map((h) => (h.p ? h.p.id : "jwt")));
    const corpus = !ENV_FILE_RE.test(relPath) && (providers.size >= 4 || (providers.size >= 3 && hits.length >= 6));
    const fileContext = hits.length ? secretFileContext(relPath, text, corpus) : null;
    const firebaseConfigFile = FIREBASE_CONFIG_CODE_RE.test(text) || GOOGLE_PUBLIC_FILE_RE.test(relPath);

    for (const h of hits) {
      const line = lineOf(h.index);
      const title = h.p ? h.p.title : "Supabase service-role key";
      // Why this value is test or example material, if it is.
      let note = fileContext;
      if (!note && h.p?.id === "private-key" && privateKeyLength(text, h.index) < 200) note = "truncated key in a format example";
      if (!note && h.p && h.p.id !== "private-key" && looksSynthetic(h.val)) note = "synthetic value (marker word, repeated or counting characters, or low entropy)";
      if (!note && exampleAbove(text, h.index)) note = "format example in prose";
      if (!note && CONTRIBUTOR_GUIDE_RE.test(relPath)) note = "a contributing guide (a format example for developers)";
      if (note) {
        add({
          ruleId: "secrets.test-data",
          title: `Secret-shaped value in test data (${title})`,
          severity: "low",
          line,
          value: h.p?.id === "private-key" ? "(private key material)" : redact(h.val),
          why: `Matches the ${title} format, but sits in ${note}, so no running app reads it. Most such values are fixtures or planted test keys.`,
          fix: "If this is a real key that was pasted into a test or an example, revoke it and replace it with an obviously fake value. Otherwise nothing to do.",
          confidence: "needs_review",
          provider: h.p ? h.p.id : "supabase-service-role",
        });
        continue;
      }
      // A real-looking key in prose (a README, a setup or status note) is not read by any running app
      // (labelling bar of 9 Dec 2026: docs are not runtime). It is still in the repository for anyone
      // to copy, so it stays as an informational "remove it from the docs" item, not a leak finding.
      const lineText = lineAt(text, h.index);
      const googlePublic = h.p?.id === "google-api" && (GOOGLE_EXPLORER_RE.test(text.slice(h.index, h.index + 400)) ||
        (!GOOGLE_PRIVATE_LINE_RE.test(lineText) && (firebaseConfigFile || GOOGLE_PUBLIC_LINE_RE.test(lineText))));
      if (PROSE_RE.test(relPath) && !googlePublic) {
        add({
          ruleId: "secrets.in-docs",
          title: `Key-shaped value in documentation (${title})`,
          severity: "info",
          line,
          value: h.p?.id === "private-key" ? "(private key material)" : redact(h.val),
          why: `Matches the ${title} format in a documentation file. No running app reads it from here, but anyone with the repository can copy it.`,
          fix: "Replace it in the docs with a placeholder such as YOUR_KEY_HERE. If it was ever a real key, revoke it and purge it from git history.",
          confidence: "needs_review",
          provider: h.p ? h.p.id : "supabase-service-role",
        });
        continue;
      }
      if (h.jwt) {
        add({
          ruleId: "secrets.supabase-service-role",
          title: "Supabase service-role key in source",
          severity: "critical",
          line,
          // `ref` comes from inside the token, so the scanned repository controls it: print it only
          // when it looks like a Supabase project ref.
          value: `service_role JWT (ref ${typeof h.jwt.ref === "string" && /^[a-z0-9]{1,40}$/.test(h.jwt.ref) ? h.jwt.ref : "?"})`,
          why: "A JWT with role=service_role bypasses row-level security. The anon key is fine; this one is not.",
          fix: "Roll the service-role key in Supabase, remove it from client-reachable code, and use it only in server-side code (API route, server action, edge function).",
          confidence: "confirmed",
        });
        continue;
      }
      // Google keys that are public by design (Firebase config, Maps and other browser keys) are an
      // informational note, off by default. A key next to Gemini or another billed server API is not.
      if (googlePublic) {
        add({
          ruleId: "secrets.public-key",
          title: "Google API key that looks public by design (Firebase or browser key)",
          severity: "low",
          line,
          value: redact(h.val),
          why: "Firebase config keys and browser Maps keys ship to every visitor by design. They identify the project; on their own they do not grant access to data.",
          fix: "Make sure the key is restricted by HTTP referrer (or app id) and by API in Google Cloud, so it cannot call Gemini or other billed APIs.",
          confidence: "needs_review",
        });
        continue;
      }
      add({
        ruleId: `secrets.${h.p.id}`,
        title: `${h.p.title} in source`,
        severity: h.p.sev,
        line,
        value: h.p.id === "private-key" ? "(private key material)" : redact(h.val),
        why: `Matches the ${h.p.title} format, in a file that a running app or its config can read (not a test, fixture, example or dataset).`,
        fix: "Revoke this key in the provider dashboard now (assume it is compromised), issue a new one, keep it only in server-side environment variables, and purge it from git history.",
        confidence: "confirmed",
      });
    }
  }

  // Secret-sounding name behind a browser-public prefix. Only where the value can reach a bundle: an
  // env file, or client code that reads the variable. Prose, tests, server-only files (API routes,
  // server modules, scripts, Python) and type declarations do not ship it to anyone, and a name that
  // only sits in a string (a list of names to warn about) is not a read.
  PUBLIC_VAR_RE.lastIndex = 0;
  let b;
  const seenBrowser = new Set();
  let uncommented = null;
  let gateChecks = 0; // the development-only check reads whole functions, so a file gets a fixed number
  // A .cjs file is a CommonJS script that Node runs (a config, a one-off script); browser bundles are
  // ES modules. A file named test-* or *-test is a test script wherever it sits.
  const skipBrowser = PROSE_RE.test(relPath) || TEST_PATH_RE.test(relPath) || SERVER_FILE_RE.test(relPath) || /\.d\.ts$/i.test(relPath) ||
    /\.cjs$/i.test(relPath) || /(?:^|\/)tests?[-_][^/]*$|[-_]tests?\.[a-z]+$/i.test(relPath) ||
    (CODE_FILE_RE.test(relPath) && TEST_FRAMEWORK_RE.test(text));
  const envFile = ENV_FILE_RE.test(relPath) || /(?:^|\/)\.env\.[A-Za-z0-9_.-]+$/.test(relPath);
  const codeFile = CODE_FILE_RE.test(relPath) || /\.(?:html?|dart)$/i.test(relPath);
  const svelteEnv = /\$env\/(?:static|dynamic)\/public/.test(text);
  // Only a read in code that runs in the browser ships the value. A name declared in an env file,
  // Dockerfile or shell script that no client code reads reaches no bundle, and when client code does
  // read it, that read is reported. A module that imports server-only code never runs in a browser.
  const browserCode = codeFile && !envFile && !SERVER_IMPORT_RE.test(text) && !SERVER_ENV_READ_RE.test(text);
  while (!skipBrowser && browserCode && (b = PUBLIC_VAR_RE.exec(text)) !== null) {
    const name = b[0];
    if (seenBrowser.has(name)) continue;
    const before = text.slice(Math.max(0, b.index - 24), b.index);
    const read = /(?:process\.env|import\.meta\.env|\benv)\s*(?:\??\.\s*|\[\s*['"`])$|(?:getenv|env\.get|Deno\.env\.get|environ\.get)\(\s*['"]$|environ\[\s*['"]$/.test(before) || (svelteEnv && !/['"`]$/.test(before));
    if (!read || inComment(text, b.index)) continue;
    const kind = classifyPublicVar(name);
    if (!kind) { seenBrowser.add(name); continue; }
    if (!liveBrowserRead(text, b.index, name, kind)) continue;
    if (gateChecks++ < 50 && developmentOnly((uncommented ??= withoutComments(text)), b.index)) continue;
    seenBrowser.add(name);
    const why = {
      secret: `${name} has a browser-public prefix and a secret-sounding name. Anything behind that prefix is bundled into the JavaScript every visitor downloads.`,
      "server-only": `${name} has a browser-public prefix, so its value is bundled into the JavaScript every visitor downloads. This provider's keys are server-only; there is no browser-safe version.`,
      unclear: `${name} has a browser-public prefix, so its value is bundled into the JavaScript every visitor downloads. That is fine for a publishable key and a leak for a secret one. Caelo cannot tell which from the name.`,
    }[kind];
    add({
      ruleId: "browser.public-secret-name",
      title: { secret: "Secret-named value exposed to the browser", "server-only": "Server-only key exposed to the browser", unclear: "Key exposed to the browser (check that it is a public one)" }[kind],
      severity: kind === "unclear" ? "medium" : "high",
      line: lineOf(b.index),
      value: name,
      why,
      fix: "Keep only publishable or anon keys behind a public prefix. Move secret work to server-only code (API route, server action, edge function), rename the variable without the prefix, then roll the key.",
      confidence: "needs_review",
    });
  }

  // next.config `env`: Next.js inlines every entry into client code at build time, with or without a
  // public prefix. A secret-named or server-only entry there is shipped to the browser like NEXT_PUBLIC_.
  if (/(?:^|\/)next\.config\.[cm]?[jt]s$/i.test(relPath) && !PROSE_RE.test(relPath) && !TEST_PATH_RE.test(relPath)) {
    const code = withoutComments(text);
    const envAt = /(?:^|[\s,{])env\s*:\s*\{/m.exec(code);
    if (envAt) {
      let depth = 0, end = envAt.index + envAt[0].length - 1;
      for (; end < code.length && end < envAt.index + 20000; end++) {
        if (code[end] === "{") depth++;
        else if (code[end] === "}" && --depth === 0) break;
      }
      const body = code.slice(envAt.index + envAt[0].length, end);
      const seen = new Set();
      for (const m of body.matchAll(/(?:^|[\s,{])['"]?([A-Za-z_][A-Za-z0-9_]{0,80})['"]?\s*:\s*([^,\n}]{0,200})/g)) {
        const key = m[1], from = /process\.env\.([A-Z][A-Z0-9_]{0,80})/.exec(m[2])?.[1];
        const kinds = [key, from].filter(Boolean).map((n) => classifyPublicVar("NEXT_PUBLIC_" + n.replace(PUBLIC_PREFIX_RE, "")));
        const kind = kinds.includes("secret") ? "secret" : kinds.includes("server-only") ? "server-only" : null;
        if (!kind || seen.has(key)) continue;
        seen.add(key);
        add({
          ruleId: "browser.next-config-env",
          title: kind === "secret" ? "Secret-named value in next.config env, which ships to the browser" : "Server-only key in next.config env, which ships to the browser",
          severity: "high",
          line: lineOf(envAt.index + envAt[0].length + m.index + m[0].indexOf(key)),
          value: key,
          why: `next.config env inlines ${key} into client code at build time, prefix or not. Any client file that reads process.env.${key} puts the value in the JavaScript every visitor downloads.`,
          fix: `Remove ${key} from the env block in next.config. Read it with process.env in server-only code (a Route Handler or Server Action), then roll the key if a build ever shipped it.`,
          confidence: "needs_review",
        });
      }
    }
  }

  // Open Firestore / Storage security rules. Rules quoted in prose (a README, a skill guide) and rules for
  // CI, test or example projects are not what the app deploys.
  const firebaseDeployed = !PROSE_RE.test(relPath) && !TEST_PATH_RE.test(relPath) && !FIREBASE_NOT_DEPLOYED_RE.test(relPath);
  if (firebaseDeployed && (/\.rules$/.test(relPath) || /service\s+(?:cloud\.firestore|firebase\.storage)|rules_version/.test(text))) {
    const code = blank(text, /\/\/[^\n]*/g);
    FIREBASE_ALLOW_RE.lastIndex = 0;
    let fr;
    // The nearest `match ` above each rule. Rules come in file order, so this only moves forward;
    // searching backwards from every rule was quadratic in a file with one match and many rules.
    let mi = -1;
    let next = code.indexOf("match ");
    let everything = false;
    // The innermost `match` block around each rule, kept as a stack that also only moves forward.
    const blocks = firebaseBlocks(code);
    const helpers = new Map([...code.matchAll(/\bfunction\s+(\w{1,80})\s*\([^(){}]{0,200}\)\s*\{([^{}]{0,2000})\}/g)].map((m) => [m[1], m[2]]));
    const around = [];
    let bi = 0;
    while ((fr = FIREBASE_ALLOW_RE.exec(code)) !== null) {
      const ops = fr[1].split(",").map((s) => s.trim());
      const writes = ops.some((o) => ["write", "create", "update", "delete"].includes(o));
      // `get` alone reads one document whose id the caller already holds (a share link, an invite);
      // nobody can list the collection to find others. That is the standard pattern for public pages.
      if (ops.every((o) => o === "get")) continue;
      while (bi < blocks.length && blocks[bi].open < fr.index) around.push(blocks[bi++]);
      while (around.length && around[around.length - 1].close < fr.index) around.pop();
      // A read with no condition on a collection of public content (a leaderboard, a public dashboard
      // feed) whose rules tie no document to a user is published on purpose. The test-mode date rule
      // is never intended.
      const inner = around[around.length - 1];
      if (!writes && !/request\.time/.test(fr[0]) && inner && (inner.intended ??= firebaseReadIntended(inner.path, code.slice(inner.open, inner.close), helpers))) continue;
      // A test-mode rule whose date has passed denies every request: Firebase has already closed it.
      const until = /timestamp\.date\s*\(\s*(\d{4})\s*,\s*(\d{1,2})\s*,\s*(\d{1,2})\s*\)/.exec(fr[0]);
      if (until && Date.UTC(+until[1], +until[2] - 1, +until[3]) < Date.now()) continue;
      // Listing explicitly denied: get and delete then reach only a document whose id the caller already
      // holds (an unguessable id such as a hash or a share token); nobody can enumerate the collection.
      if (inner && ops.every((o) => o === "get" || o === "delete") && /\ballow\s+list\s*:\s*if\s+false\b/.test(code.slice(inner.open, inner.close))) continue;
      // A recursive wildcard such as `match /{document=**}` opens the whole database, not one collection.
      if (next !== -1 && next <= fr.index) {
        while (next !== -1 && next <= fr.index) {
          mi = next;
          next = code.indexOf("match ", mi + 1);
        }
        everything = /=\*\*\}/.test(lineAt(code, mi));
      }
      add({
        ruleId: "firebase.open-rule",
        title: writes ? "Firebase rule lets anyone write" : "Firebase rule lets anyone read",
        severity: writes ? "critical" : everything ? "high" : "medium",
        line: lineOf(fr.index), // comments are blanked in place, so offsets in `code` and `text` agree
        value: fr[0].replace(/\s+/g, " ").trim(),
        why: (/request\.time/.test(fr[0]) ? "This is Firebase's test-mode rule: until that date there is no condition, so " : "There is no condition, so ") +
          (writes
            ? "any visitor can write this data without signing in."
            : "any visitor can read this data without signing in. That is right for public content and a leak for anything private."),
        fix: "Replace the open rule with a real condition (request.auth != null plus an ownership check).",
        confidence: writes ? "confirmed" : "needs_review",
      });
    }
  }

  // Open Realtime Database rules (database.rules.json).
  if (firebaseDeployed && /\.json$/.test(relPath) && /"rules"\s*:/.test(text)) {
    RTDB_OPEN_RE.lastIndex = 0;
    let rt;
    while ((rt = RTDB_OPEN_RE.exec(text)) !== null) {
      const writes = rt[1] === "write";
      add({
        ruleId: "firebase.open-rule",
        title: writes ? "Firebase rule lets anyone write" : "Firebase rule lets anyone read",
        severity: writes ? "critical" : "high",
        line: lineOf(rt.index),
        value: rt[0].replace(/\s+/g, " "),
        why: writes
          ? "`.write: true` lets any visitor change or delete this data without signing in."
          : "`.read: true` lets any visitor read this data without signing in. That is right for public content and a leak for anything private.",
        fix: 'Replace `true` with a real condition such as "auth != null" plus an ownership check.',
        confidence: writes ? "confirmed" : "needs_review",
      });
    }
  }


  return findings;
}

// ---- AI spend ------------------------------------------------------------------------------------
// Apps that call OpenAI, Anthropic or Gemini from their own server pay for every call. These checks
// find the request handlers that make such calls, then ask what bounds the spend: who may call
// (auth), how often (rate limit), and how much per user (a cap). The study behind them, with the
// hand-checked precision of each check, is ops/reports/ai-spend-leak-study-2026-12-07.md.
//
// Not shipped (rerun of 8 Dec 2026, same report, section 9), for lack of evidence, not for noise:
// - Usage or credits trusted from the client (a browser calls a "consume credit" function with its
//   own amount, or a route adds credits taken from the request body with no payment check).
// - Credit deducted without a transaction, lock or conditional update (read the balance, write
//   balance minus cost).
// Tightened versions were hand-checked over all 1,247 study repos: 2 of 2 and 1 of 1 hits true.
// That is 3 real cases in 1,247 repos. The 95% lower bounds (34% and 21%) are far under the 70%
// bar, and every repo had been read while tuning, so no held-out set was left to confirm them.
// Ship them only after a fresh corpus gives a held-out precision of 70% or more.
export const AI_PROVIDERS = [
  ["OpenAI", /\bnew OpenAI\(|from ['"]openai['"]|require\(['"]openai['"]\)|api\.openai\.com\/v1|from openai import|^import openai\b|@ai-sdk\/openai|createOpenAI\(|AzureOpenAI/m],
  ["Anthropic", /\bnew Anthropic\(|@anthropic-ai\/sdk|api\.anthropic\.com|from anthropic import|^import anthropic\b|@ai-sdk\/anthropic|createAnthropic\(/m],
  ["Gemini", /GoogleGenerativeAI|@google\/genai|GoogleGenAI|generativelanguage\.googleapis\.com|getGenerativeModel|@ai-sdk\/google|google\.generativeai|from google import genai/],
];
export const AI_CALL_RE =
  /chat\.completions\.create|responses\.create|messages\.create|messages\.stream|generateContent(?:Stream)?\(|sendMessage(?:Stream)?\(|streamText\(|generateText\(|generateObject\(|streamObject\(|api\.openai\.com\/v1\/|api\.anthropic\.com\/v1\/|generativelanguage\.googleapis\.com\/v1|models\.generate_content|ChatCompletion\.create/;
// The app's own key, read on the server. A key passed in by the caller (bring your own key) is the
// caller's bill, not the app's. The SDKs also read their key from the environment when given none.
const AI_SERVER_KEY_RE =
  /(?:process\.env|Deno\.env\.get|os\.getenv|os\.environ|getenv|\benv)\W{0,4}(?:\w*?)(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_(?:AI|GENAI|GENERATIVE)\w*|GENAI|AI_INTEGRATIONS)\w*|\bnew (?:OpenAI|Anthropic)\(\s*\)|(?:^|[=\s(])(?:OpenAI|Anthropic|AsyncOpenAI|AsyncAnthropic)\(\s*\)/m;
// A place a request from the internet arrives: route files by convention, or a handler in the text.
// A Next.js route.ts is served only inside an app/ directory, and in app/ only route files are served:
// a helper next to them (app/api/chat/handlers.ts) or a route.ts outside any app/ is never a URL.
const ENTRY_PATH_RE = /(?:^|\/)app\/(?:[^/]+\/)*route\.[cm]?[jt]sx?$|(?:^|\/)pages\/api\/(?!(?:[^/]+\/)*_)|(?:^|\/)supabase\/functions\/[^/_][^/]*\/index\.[jt]sx?$|(?:^|\/)netlify\/functions\/|^api\/[^.]+\.[cm]?[jt]s$/;
const NEXT_UNSERVED_RE = /(?:^|\/)app\/(?:[^/]+\/)*(?!route\.)[^/]+\.[cm]?[jt]sx?$|(?:^|\/)route\.[cm]?[jt]sx?$/;
// Files a framework serves by their path. Any other request handler is served only if the server
// that listens imports it (or it is that server).
const FRAMEWORK_ROUTE_RE = /(?:^|\/)app\/(?:[^/]+\/)*route\.[cm]?[jt]sx?$|(?:^|\/)pages\/api\/|(?:^|\/)supabase\/functions\/|(?:^|\/)netlify\/functions\/|^api\/|(?:^|\/)functions\/|(?:^|\/)routes\/(?:[^/]+\/)*\+?(?:server|page\.server|\+server)\.[jt]s$|(?:^|\/)src\/routes\/|(?:^|\/)app\/routes\/|(?:^|\/)pages\/|(?:^|\/)convex\//;
// A file that starts the server itself: it is served whether or not anything imports it.
const SERVER_START_RE = /\bexpress\(\)|\bFlask\(|\bFastAPI\(|\bnew\s+Hono\b|\bFastify\(|\bfastify\(|\bKoa\(|\.listen\(|\bcreateServer\(|Deno\.serve\(|\bserve\(\s*(?:\{|async|app|handler)|uvicorn\.run\(|\bapp\.run\(|\bweb\.run_app\(|export\s+default\s+(?:app|\{\s*fetch)|\bhandler\s*=\s*Mangum\(|onRequest(?:Post)?\b|httpAction\(|createServerFn\(|functions\.https\b/;
const ENTRY_TEXT_RE =
  /\b(?:app|router|server)\.(?:post|get|all|put)\(|@(?:app|router|bp|blueprint)\.(?:post|route|get|put)\(|export (?:async )?function (?:POST|GET|PUT)\b|export default (?:async )?function handler|module\.exports\s*=\s*(?:async )?function handler|Deno\.serve\(|\bserve\(async|\bonRequest(?:Post)?\b|httpAction\(|createServerFn\(/;
const AUTH_RE =
  /getUser\(|getSession\(|getServerSession|getServerUser|\bauth\s*\(|currentUser|verify(?:Id)?Token|jwtVerify|jwt\.verify|\bjwt\b|authorization|clerk|require\w*Auth|requireUser|requireAdmin|requireMasterKey|isAuthenticated|withAuth|authenticate|bearer|getAuth\(|ctx\.auth|auth\.uid|req\.user|request\.user|Depends\(|login_required|session\.user|validateRequest|getToken\(|x-[a-z-]*secret|secret[_-]?token|webhook[_-]?secret|CRON_SECRET|api[_-]?key\s*!==|timingSafeEqual|\bauthed\(|\bwith(?:User|Session|Auth\w*)\(|protectedProcedure|require(?:Session|Login|Auth)\b|ensure(?:Auth|LoggedIn)\w*|check(?:Auth|Session)\w*\(|verify(?:Auth|Session)\w*\(|current_user\.is_authenticated|['"]user_?id['"]\s+(?:not\s+)?in\s+session|session\[['"]user|session\.get\(['"]user|(?:===?|!==?)\s*(?:process\.env\.|Deno\.env\.get\(\s*['"]|os\.environ(?:\.get\()?\[?\s*['"]|os\.getenv\(\s*['"]|\benv\.)(?!\w*(?:OPENAI|ANTHROPIC|GEMINI|GOOGLE|CLAUDE|GROQ|MISTRAL))\w*(?:SECRET|TOKEN|PASSWORD|PASSCODE|AUTH_CODE|ACCESS_CODE|ADMIN_KEY|API_KEY)\w*|(?:process\.env\.|os\.environ\[\s*['"])(?!\w*(?:OPENAI|ANTHROPIC|GEMINI|GOOGLE|CLAUDE|GROQ|MISTRAL))\w*(?:SECRET|TOKEN|PASSWORD|PASSCODE|AUTH_CODE|ACCESS_CODE|ADMIN_KEY|API_KEY)\w*['"\]]*\s*(?:===?|!==?)\s*(?!undefined|null|['"]['"])\w/i;
const RATE_LIMIT_RE = /rate.?limit|ratelimit|throttl|slowapi|limiter|\b429\b|too many requests|\b\w*limit\w*\(\s*(?:req|request|ip|clientIp|client_ip)\b/i;
const USAGE_CAP_RE =
  /credit|quota|usage_?limit|daily_?limit|monthly_?limit|max_?(?:requests|generations|messages|calls)|remaining_?(?:requests|generations|messages|credits|tokens|uses)|tokens?_?(?:used|remaining|balance|limit|left)|spend(?:ing)?_?limit|budget|allowance|free_?tier|plan_?limit|generations?_?(?:left|remaining|used|count)|usage_?count|requests?_?(?:left|remaining|used)|subscription_?limits?|plan_?enforcement|enforce\w*?(?:limits?|quota|usage)|check\w*?(?:usage|quota)\w*\(|(?:conversation|message|question|query)s?_?(?:limit|quota|cap)\b/i;
// Files that never serve traffic: tests, fixtures, demos, examples, docs and prose.
export const NOT_SERVED_RE =
  /(?:^|\/)(?:tests?|__tests__|e2e|spec|examples?|docs?|scripts?|benchmarks?|samples?|fixtures?|mocks?|demos?|playground)\/|(?:^|\/)(?:demo|sample|mock)s?\.[a-z]+$|\.(?:test|spec|stories)\.|\.(?:md|mdx|markdown|txt|rst)$/i;
export const CODE_FILE_RE = /\.(?:[cm]?[jt]sx?|py|vue|svelte|astro)$/i;

/**
 * What one file says about AI spend: whether it is a request handler that calls OpenAI, Anthropic or
 * Gemini with the app's own key (and if so, whether it checks a user), and whether it mentions a rate
 * limit or a usage cap anywhere. scanDir collects these per file and scanProject judges the project.
 */
export function aiSpendFacts(relPath, text) {
  const facts = fileSpendFacts(relPath, text);
  // Where a server listens: only on this machine (127.0.0.1), or on every interface.
  if (CODE_FILE_RE.test(relPath) && !NOT_SERVED_RE.test(relPath)) {
    const bind = PUBLIC_BIND_RE.test(text) ? "public" : LOCAL_BIND_RE.test(text) ? "local" : null;
    if (bind && facts.entry) facts.entry.bind = bind;
    else if (bind) facts.entry = { kind: "bind", bind };
  }
  return facts;
}
// A server that listens only on this machine cannot be reached by anyone else. Flask and uvicorn
// default to 127.0.0.1; Express's listen(port) with no host listens on every interface.
const LOCAL_BIND_RE = /\.run\([^)\n]*host\s*=\s*['"](?:127\.0\.0\.1|localhost)['"]|\.listen\(\s*[\w.]+\s*,\s*['"](?:127\.0\.0\.1|localhost)['"]/;
const PUBLIC_BIND_RE = /host\s*=\s*['"]0\.0\.0\.0['"]|--host[ =]0\.0\.0\.0|\.listen\(\s*[\w.]+\s*,\s*['"]0\.0\.0\.0['"]|\b(?:app|server)\.listen\(\s*[\w.]+\s*(?:\)|,\s*(?:\(|function\b|async\b))/;
// Files that put the app on a host: containers, platform configs, process files.
const DEPLOY_CONFIG_RE = /(?:^|\/)(?:Dockerfile[^/]*|docker-compose[^/]*\.ya?ml|compose\.ya?ml|Procfile|vercel\.json|netlify\.toml|fly\.toml|render\.ya?ml|app\.ya?ml|railway\.json|serverless\.ya?ml|wrangler\.toml)$/i;

function fileSpendFacts(relPath, text) {
  const facts = { entry: null, rateLimit: false, cap: false, cache: promptCacheFacts(relPath, text) };
  if (NOT_SERVED_RE.test(relPath)) return facts;
  const code = CODE_FILE_RE.test(relPath);
  // A usage table in SQL or config counts as a cap somewhere in the project.
  if (!code) {
    if (/\.sql$|\.toml$|\.ya?ml$/i.test(relPath)) facts.cap = USAGE_CAP_RE.test(text);
    if (DEPLOY_CONFIG_RE.test(relPath)) facts.entry = { kind: "deploy" };
    return facts;
  }
  // rateLimit now means a limiter that covers every route (Next.js middleware, app.use, slowapi
  // middleware). A limiter named only in package.json or on the login route does not bound AI spend.
  facts.rateLimit = GLOBAL_LIMIT_RE.test(text) || (NEXT_MIDDLEWARE_RE.test(relPath) && RATE_LIMIT_RE.test(text));
  facts.cap = USAGE_CAP_RE.test(text) || PAID_GATE_RE.test(text);
  const python = /\.py$/i.test(relPath);
  const live = blankComments(text, python);
  let isEntry = (!python && ENTRY_PATH_RE.test(relPath)) || ENTRY_TEXT_RE.test(live);
  // A file next to Next.js route files, or a route.ts outside any app/ directory, is not a URL just
  // because it exports POST; only a handler of another framework in it would be.
  if (isEntry && !python && !ENTRY_PATH_RE.test(relPath) && NEXT_UNSERVED_RE.test(relPath) && !ENTRY_TEXT_RE.test(live.replace(/export\s+(?:async\s+)?function\s+(?:POST|GET|PUT)\b/g, ""))) isEntry = false;
  // Local modules this file imports, so a handler module nothing imports can be told from a served one.
  facts.importKeys = importKeysOf(localImports(live, python, relPath));
  facts.authedMounts = authedMounts(live, python, relPath);
  if (NEXT_MIDDLEWARE_RE.test(relPath)) facts.middleware = middlewareFacts(relPath, live);
  // Served: a framework serves it by its path, or it starts the server itself. Otherwise only if an
  // imported module (checked in scanAiSpend).
  const served = FRAMEWORK_ROUTE_RE.test(relPath) || SERVER_START_RE.test(live);
  const bounds = { authenticated: AUTH_RE.test(inboundAuthText(live)), rateLimited: RATE_LIMIT_RE.test(text), capped: USAGE_CAP_RE.test(text) || PAID_GATE_RE.test(text), signed: SIGNED_WEBHOOK_RE.test(text) };
  // A shared secret only the operator holds (service role, cron or update key, a static access token
  // from the environment) lets no user in: the route is signed in, and its volume is the operator's.
  const secretGate = SHARED_SECRET_GATE_RE.test(live) || namedSecretGate(live);
  if (secretGate) bounds.authenticated = true;
  // The module answers 401 to strangers and hands the request on (a dispatcher), see dispatchedBehindGate.
  if (!python && /\b401\b/.test(live) && !ROUTE_TABLE_RE.test(live) && (refusesStrangers(live) || AUTH_RE.test(inboundAuthText(live)))) facts.gate = moduleKey(relPath);
  bounds.operator = bounds.authenticated && (secretGate || OPERATOR_ONLY_RE.test(live) || /(?:^|\/)admin\//.test(relPath));
  const provider = AI_PROVIDERS.find(([, re]) => re.test(text));
  let call = provider && aiCallOutsideStrings(live);
  // A router file with admin routes behind a sign-in and public routes: judge the first model call
  // that is not inside an admin route, or call the whole file operator-only when every call is.
  if (call && !bounds.operator && bounds.authenticated) {
    const open = firstNonAdminCall(live);
    if (open === null) bounds.operator = true;
    else if (open) call = open;
  }
  if (!python && !bounds.authenticated && isEntry && oneHandlerRefuses(live, call ? call.index : -1)) bounds.authenticated = true;
  // Served by no path of its own: only a module that imports this handler can call it.
  bounds.dispatched = !python && !ENTRY_PATH_RE.test(relPath) && DEFAULT_HANDLER_RE.test(live) && !ENTRY_TEXT_RE.test(live.replace(DEFAULT_HANDLER_RE, ""));
  // A call that runs once per stored record: the handler returns early ("already processed") before
  // it, so repeating the request cannot keep spending.
  if (call) bounds.idempotent = ALREADY_DONE_RE.test(live.slice(0, call.index));
  const lineOf = lineCounter(text);
  const key = serverKey(text);
  // What a request handler imports and calls: helpers that reach the model, and guards that check the
  // user or limit the rate for it.
  const calledImports = () => {
    const imports = localImports(live, python, relPath);
    // The line where each imported name is first called, so a finding points at the call.
    for (const imp of imports) {
      imp.lines = {};
      for (const n of imp.names) {
        if (!/^\w+$/.test(n)) continue;
        const use = new RegExp(String.raw`\b${n}\s*(?:\.\s*\w+\s*){0,4}\(`, "g");
        for (let m; (m = use.exec(live)) !== null; ) {
          if (/^\s*(?:import|from)\b/.test(live.slice(live.lastIndexOf("\n", m.index) + 1, m.index))) continue;
          imp.lines[n] = lineOf(m.index);
          break;
        }
      }
    }
    return imports;
  };
  if (call && key) {
    // A request handler that calls the model itself.
    if (isEntry) facts.entry = { provider: provider[0], line: lineOf(call.index), ...bounds, imports: calledImports(), module: moduleKey(relPath), served };
    // A helper that calls the model for routes elsewhere: kept so a route that imports it counts.
    else facts.entry = { kind: "helper", module: moduleKey(relPath), exports: [...new Set([...exportedNames(text, python), ...clientExports(live, python)])], provider: provider[0], line: lineOf(call.index), ...guardExports(live, python) };
    return facts;
  }
  // A module that only builds the client with the app's key and exports it: a route that imports the
  // client and calls it spends the app's key.
  if (!isEntry && key && provider) {
    const exports = clientExports(live, python);
    if (exports.length) facts.entry = { kind: "helper", module: moduleKey(relPath), exports, provider: provider[0], line: 1 };
    return facts;
  }
  // A request handler with no model call (or no key) of its own: what it imports, to join with helpers.
  if (isEntry && !(call && key)) {
    const imports = calledImports();
    const handler = ENTRY_TEXT_RE.exec(live);
    // The same once-per-record early return, before the first call of an imported helper.
    // aiRoutes compares its line with the line of the helper call that reaches the model.
    const done = ALREADY_DONE_RE.exec(live);
    if (imports.length) facts.entry = { kind: "importer", imports, line: handler ? lineOf(handler.index) : 1, ...bounds, alreadyDone: done ? lineOf(done.index) : 0, module: moduleKey(relPath), served };
    return facts;
  }
  // A shared guard (requireUser(), guardPaidRoute()) that checks the session or limits the rate: a
  // route that calls it is signed in or limited even though its own text shows neither.
  if (!isEntry) {
    const guards = guardExports(live, python);
    if (guards.auth.length || guards.limit.length) facts.entry = { kind: "guard", module: moduleKey(relPath), ...guards };
  }
  return facts;
}

const DEFAULT_HANDLER_RE = /export default (?:async )?function handler/;
// Routes registered by path in code (Express, Hono): one file, many URLs, each with its own checks.
const ROUTE_TABLE_RE = /\.(?:get|post|put|patch|delete|all|use|route)\(\s*['"`]\//;
const IDENTITY_CHECK_RE = /^(?:\w*(?:authori[sz]e|authenticat)\w*|(?:verify|validate|check|require|decode|has|is)\w*(?:user|session|auth|token|caller|login|logged_?in|signed_?in)|get_?(?:current_?user|session))$/i;
/**
 * Where the code turns away a caller whose identity check failed: `if (!user)` with a 401, where user
 * came from verifyFirebaseUser(idToken), or `if (!(await hasValidSession(request)))`. A value that is
 * merely present in the request (`if (!userId)`) or a missing API key proves nothing about the caller.
 */
function refusals(text) {
  const out = [];
  const checks = new Map(); // names bound to the result of a call
  for (const m of text.matchAll(/\b(?:const|let|var)\s+(?:(\w+)|\{([^{}=]{1,200})\})\s*(?::[^=\n]{1,80})?=\s*(?:await\s+)?(?:\w+\.)*(\w+)\(/g))
    for (const n of m[1] ? [m[1]] : m[2].split(",").map((x) => x.split(":").pop().trim())) checks.set(n, m[3]);
  for (const m of text.matchAll(/\bif\s*\(\s*!\s*(?:\(\s*)?(?:await\s+)?((?:\w+\??\.)*)(\w+)(\()?/g)) {
    const fn = m[3] ? m[2] : checks.get(/^\w+/.exec(m[1] + m[2])[0]);
    if (!fn || !IDENTITY_CHECK_RE.test(fn)) continue;
    const open = text.indexOf("(", m.index);
    const near = text.slice(open, open + 600);
    if (/&&/.test(near.slice(0, spanLength(near, 0)))) continue; // refused only in some cases
    const then = near.slice(spanLength(near, 0)).trimStart();
    const body = then[0] === "{" ? then.slice(0, spanLength(then, 0)) : then.split(/;|\n\s*\n/)[0];
    if (/\b401\b/.test(body) && /\b(?:return|throw)\b/.test(body)) out.push(m.index);
  }
  return out;
}
const refusesStrangers = (text) => /\b401\b/.test(text) && refusals(text).length > 0;
/**
 * The same check for a file that is one URL. With several exported methods (GET and POST in a route.ts),
 * the refusal has to be in the method that makes the model call.
 */
function oneHandlerRefuses(text, callAt) {
  if (!/\b401\b/.test(text) || ROUTE_TABLE_RE.test(text)) return false;
  const at = refusals(text);
  if (!at.length) return false;
  const methods = [...text.matchAll(/^export\s+(?:async\s+function|function|const)\s+(?:GET|POST|PUT|PATCH|DELETE)\b/gm)].map((m) => m.index);
  if (methods.length < 2) return true;
  const methodOf = (i) => methods.filter((x) => x <= i).length;
  return callAt >= methods[0] && at.some((i) => i < callAt && methodOf(i) === methodOf(callAt));
}
/**
 * Whether every way to a handler that no framework serves leads through a module that answers 401 to
 * strangers: api/fn.ts calls a dispatcher that checks the session, then picks the handler from an index.
 */
function dispatchedBehindGate(key, ai, seen = new Set()) {
  if (seen.has(key) || seen.size > 200) return true;
  seen.add(key);
  const importers = importersOf(key, ai.importers).filter((e) => !TEST_PATH_RE.test(e.rel));
  return importers.length > 0 && importers.every((e) => ai.gates.has(moduleKey(e.rel)) || dispatchedBehindGate(moduleKey(e.rel), ai, seen));
}

/** Import keys a file names: each module, and each module/name (Python `from app.routes import chat`). */
function importKeysOf(imports) {
  const out = [];
  for (const i of imports) {
    out.push(i.key);
    for (const n of i.names) if (/^\w+$/.test(n) && n !== "default") out.push(`${i.key}/${n}`);
  }
  return out.slice(0, 300);
}

// Middleware that checks a user before passing the request on.
const AUTH_MW_RE = /\b(?:auth\w*|\w*Auth(?:enticate\w*|Middleware|Guard|Required)?|requireUser|requireLogin|requireSession|isAuthenticated|ensure\w*Auth\w*|ensureLoggedIn|verify\w*Token\w*|verifyJwt|validateJwt|checkJwt|jwtCheck|expressjwt|jwtAuth|protect(?:Route)?|passport\.authenticate|clerkMiddleware|ClerkExpressRequireAuth|requireAuth)\b/;
/**
 * Modules an Express-style server mounts behind a sign-in check: app.use(requireAuth) before
 * app.use("/api/chat", chatRouter), or app.use("/api/chat", requireAuth, chatRouter). FastAPI
 * include_router(chat.router, dependencies=[Depends(current_user)]) counts the same way.
 */
function authedMounts(text, python, relPath) {
  const out = [];
  if (!/\.use\(|include_router\(/.test(text)) return out;
  // Local names bound to a local module: import chat from "./routes/chat", const chat = require(...),
  // from app.routes import chat.
  const bound = new Map();
  for (const i of localImports(text, python, relPath)) for (const n of i.names) if (/^\w+$/.test(n)) bound.set(n, python ? [`${i.key}/${n}`, i.key] : [i.key]);
  if (!python) {
    for (const m of text.matchAll(/import\s+(\w+)\s*(?:,\s*\{[^}]*\})?\s+from\s+['"]([^'"]+)['"]|(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)/g)) {
      const keys = importKeysOf(localImports(`import x from "${m[2] || m[4]}"`, false, relPath));
      if (keys.length) bound.set(m[1] || m[3], keys.slice(0, 1));
    }
  }
  const keyOf = (name) => bound.get(name) || [];
  const noStrings = (s) => s.replace(/(['"`])(?:\\.|(?!\1)[^\\])*\1/g, "''");
  if (python) {
    for (const m of text.matchAll(/include_router\(\s*([\w.]+)[^)\n]*dependencies\s*=\s*\[[^\]]*Depends\(\s*(\w+)/g)) {
      if (!AUTH_MW_RE.test(m[2]) && !/user|token|session|key/i.test(m[2])) continue;
      out.push(...keyOf(m[1].split(".")[0]));
    }
    return out.slice(0, 100);
  }
  // Global auth: app.use(requireAuth) or app.use("/api", requireAuth) with no router after it.
  const uses = [...text.matchAll(/\b(\w+)\.use\(\s*((?:['"`][^'"`]*['"`]\s*,\s*)?)([^;\n]*)\)/g)];
  let authFrom = Infinity;
  let authPrefix = null;
  for (const m of uses) {
    const args = noStrings(m[3]);
    const names = args.split(",").map((a) => a.trim());
    const routerArg = names[names.length - 1];
    const authArg = names.some((a, k) => AUTH_MW_RE.test(a) && !/^(?:cors|express|helmet|json|morgan)\b/i.test(a) && (k < names.length - 1 || names.length === 1));
    const path = /['"`]([^'"`]*)['"`]/.exec(m[2]);
    if (authArg && names.length === 1) {
      if (m.index < authFrom) { authFrom = m.index; authPrefix = path ? path[1] : ""; }
      continue;
    }
    const req = /require\(\s*['"`]([^'"`]+)['"`]\s*\)/.exec(m[3]);
    const targets = req ? importKeysOf(localImports(`const x = require("${req[1]}")`, false, relPath)) : keyOf(routerArg);
    const prefixed = authPrefix !== null && (!authPrefix || (path && (path[1] + "/").startsWith(authPrefix.replace(/\/?$/, "/"))));
    if (authArg || (m.index > authFrom && prefixed)) out.push(...targets);
  }
  return out.slice(0, 100);
}

/**
 * What a Next.js middleware (middleware.ts, or proxy.ts from Next 16) enforces: the paths it runs on
 * (config.matcher), whether it blocks a request without a user (auth.protect(), a 401 or a redirect to
 * sign in after a session check), and the path lists it treats as public or protected.
 */
function middlewareFacts(relPath, text) {
  const unescape = (s) => s.replace(/\\\\/g, "\\");
  const strings = (src) => [...src.matchAll(/(['"`])((?:\\.|(?!\1)[^\\\n])*)\1/g)].map((m) => unescape(m[2])).filter((x) => x.startsWith("/"));
  // The matcher array, read up to its closing bracket outside strings (patterns hold brackets).
  let matchers = [];
  const at = /\bmatcher\s*:\s*/.exec(text);
  if (at) {
    const start = at.index + at[0].length;
    let end = text.indexOf("\n", start);
    if (text[start] === "[") {
      let quote = null;
      for (end = start + 1; end < text.length && end < start + 5000; end++) {
        const ch = text[end];
        if (quote) {
          if (ch === "\\") end++;
          else if (ch === quote) quote = null;
        } else if (ch === '"' || ch === "'" || ch === "`") quote = ch;
        else if (ch === "]") break;
      }
    }
    matchers = strings(blankComments(text.slice(start, end + 1), false));
  }
  const nextAuthDefault = /export\s*\{\s*default\s*\}\s*from\s*['"]next-auth\/middleware['"]|export\s+default\s+withAuth\b|export\s+default\s+auth\b|export\s*\{\s*auth\s+as\s+(?:middleware|proxy)\s*\}/.test(text);
  const enforces =
    nextAuthDefault ||
    /\.protect\(|redirectToSignIn|authMiddleware\(/.test(text) ||
    (AUTH_RE.test(inboundAuthText(text)) && /\bstatus\s*:\s*401\b|\b401\b|NextResponse\.redirect\(|Response\.redirect\(|redirect\(\s*new\s+URL\(\s*['"`][^'"`]*(?:login|sign-?in|auth)/i.test(text));
  const publicPaths = [];
  const protectedPaths = [];
  const PUBLIC_NAME = /public|ignored?|unprotected|unauth|open|exclud|allow|whitelist|bypass|skip|anonymous|guest/i;
  const PROTECTED_NAME = /protected|private|secure|authed|authenticated|requires?Auth|guarded|members/i;
  // Named arrays, route matchers and predicate functions that list paths.
  const named = [
    ...text.matchAll(/\b(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:new\s+Set\(\s*)?(?:createRouteMatcher\(\s*)?(\[[\s\S]*?\])/g),
    ...text.matchAll(/\bfunction\s+(\w+)\s*\([^)]*\)\s*(?::[^{]+)?(\{[\s\S]*?\n\})/g),
    // A boolean built from path tests: const isPublicApiRoute = path === "/a" || path.startsWith("/b").
    // The expression ends at a semicolon or at the next statement (code written without semicolons).
    ...text.matchAll(/\b(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*((?:(?!\n\s*(?:const|let|var|if|return|export)\b)[^;[{]){0,600}?(?:\.startsWith\(|\.includes\(|===?\s*['"`])(?:(?!\n\s*(?:const|let|var|if|return|export)\b)[^;]){0,600})/g),
  ];
  for (const m of named) {
    const name = m[1];
    const list = strings(m[2]);
    if (!list.length) continue;
    if (PROTECTED_NAME.test(name) && !/unprotected/i.test(name)) protectedPaths.push(...list);
    else if (PUBLIC_NAME.test(name)) publicPaths.push(...list);
  }
  // createRouteMatcher(PublicRoutes): the matcher takes the name of the list it was built from.
  for (const m of text.matchAll(/\b(?:const|let|var)\s+(\w+)\s*=\s*createRouteMatcher\(\s*(\w+)\s*\)/g)) {
    const src = new RegExp(String.raw`\b(?:const|let|var)\s+${m[2]}\s*(?::[^=\n]+)?=\s*(\[[\s\S]*?\])`).exec(text);
    if (!src) continue;
    if (PROTECTED_NAME.test(m[1])) protectedPaths.push(...strings(src[1]));
    else if (PUBLIC_NAME.test(m[1])) publicPaths.push(...strings(src[1]));
  }
  return { dir: relPath.replace(/(?:src\/)?[^/]+$/, ""), matchers: matchers.slice(0, 50), enforces, publicPaths: publicPaths.slice(0, 200), protectedPaths: protectedPaths.slice(0, 200) };
}

/** A Next.js path pattern (matcher, createRouteMatcher entry) as a RegExp, or null if it cannot be read. */
function pathPattern(p) {
  if (!/[(:*[?+\\]/.test(p)) return null;
  try {
    const src = p
      .replace(/\/:\w+\*/g, "(?:/.*)?")
      .replace(/\/:\w+\+/g, "/.+")
      .replace(/\/:\w+\?/g, "(?:/[^/]+)?")
      .replace(/:\w+/g, "[^/]+");
    return new RegExp(`^${src}$`);
  } catch {
    return null;
  }
}
const pathMatches = (pattern, path) => {
  const re = pathPattern(pattern);
  if (re) return re.test(path);
  if (/[(:*[?+\\]/.test(pattern)) return true; // unreadable: assume it matches
  // A plain path in a list is checked as a prefix (pathname.startsWith), except "/", the home page.
  if (pattern === "/") return path === "/";
  return path === pattern || path.startsWith(pattern.endsWith("/") ? pattern : pattern + "/");
};

/** The URL path a Next.js route file serves, or null for other files. */
function nextRoutePath(rel) {
  const app = /^(.*?)(?:src\/)?app\/((?:[^/]+\/)*)route\.[cm]?[jt]sx?$/.exec(rel);
  if (app) return { root: app[1], path: "/" + app[2].split("/").filter((s) => s && !/^\(.*\)$/.test(s) && !s.startsWith("@")).join("/") };
  const pages = /^(.*?)(?:src\/)?pages\/(api\/.*?)(?:\/index)?\.[cm]?[jt]sx?$/.exec(rel);
  if (pages) return { root: pages[1], path: "/" + pages[2] };
  return null;
}

/** True when a Next.js middleware of the same app blocks requests without a user on this route. */
function middlewareGuards(middlewares, rel) {
  const route = nextRoutePath(rel);
  if (!route) return false;
  return middlewares.some((mw) => {
    if (mw.dir !== route.root || !mw.enforces) return false;
    if (mw.matchers.length && !mw.matchers.some((p) => pathMatches(p, route.path))) return false;
    if (mw.protectedPaths.some((p) => pathMatches(p, route.path))) return true;
    if (mw.publicPaths.some((p) => pathMatches(p, route.path))) return false;
    return !mw.protectedPaths.length;
  });
}

/** Text with comments replaced by spaces (positions kept), so an example in a comment is not code. */
function blankComments(text, python) {
  const blank = (s) => s.replace(/[^\n]/g, " ");
  if (python) return text.replace(/(^|[ \t])#[^\n]*/gm, (m, lead) => lead + blank(m.slice(lead.length)));
  return text.replace(/\/\*[\s\S]*?\*\/|(^|[^:\\'"`/])\/\/[^\n]*/g, (m, lead) => (lead === undefined ? blank(m) : lead + blank(m.slice(lead.length))));
}
/**
 * Text to look for a sign-in check in, minus the places where "authorization" names something else:
 * the header this server sends to the provider (Authorization: Bearer ${OPENAI_API_KEY}) and the
 * CORS list of headers a browser may send.
 */
function inboundAuthText(text) {
  return text
    .replace(/['"]?authorization['"]?\s*[:=]\s*f?[`'"]\s*bearer\b[^\n]*/gi, "")
    .replace(/access-control-allow-headers['"]?\s*[:,]\s*[^\n]*/gi, "")
    .replace(/allow_headers\s*=\s*\[[^\]]*\]/gi, "");
}

// A model call made with the app's own key. The SDKs read their key from the environment when the
// options name none, so new OpenAI({ timeout: 30_000 }) and Anthropic(max_retries=2) spend the app's key
// just like new OpenAI(). A key the caller passes in (bring your own key) is the caller's bill.
const SDK_CLIENT_RE = /\bnew\s+(?:OpenAI|Anthropic|AzureOpenAI|GoogleGenAI|GoogleGenerativeAI)\s*\(|(?:^|[=\s(])(?:OpenAI|Anthropic|AsyncOpenAI|AsyncAnthropic|AzureOpenAI|AsyncAzureOpenAI)\s*\(/gm;
// The Vercel AI SDK's default provider instances (openai("gpt-4o")) read the key from the environment.
const AI_SDK_DEFAULT_RE = /import\s*\{[^{}]{0,2000}\b(?:openai|anthropic|google|azure|mistral|groq|xai|deepseek)\b[^{}]{0,2000}\}\s*from\s*['"]@ai-sdk\//;
const CALLER_KEY_RE = /\b(?:req|request|body|params|query|headers|ctx|c\.req|args|input|user|settings|config\.user|userKey|user_key|userApiKey|user_api_key|byok|clientKey|client_key|customKey)\b|\bapi_?[kK]ey\b(?=\s*[,)}])/;
function serverKey(text) {
  if (AI_SERVER_KEY_RE.test(text) || AI_SDK_DEFAULT_RE.test(text)) return true;
  SDK_CLIENT_RE.lastIndex = 0;
  for (let m; (m = SDK_CLIENT_RE.exec(text)) !== null; ) {
    const open = text.indexOf("(", m.index + m[0].length - 1);
    let args = text.slice(open + 1, open + 1 + Math.max(0, spanLength(text, open) - 2));
    // Options built first and passed whole (OpenAI(**client_kwargs), new OpenAI(config)): read the
    // literal that name is bound to in this file, so a key taken from the request is seen as the
    // caller's. A name bound to no literal here keeps the default below.
    const whole = /^\s*(?:\*\*|\.\.\.)?([A-Za-z_]\w*)\s*$/.exec(args);
    if (whole) {
      const lit = new RegExp(String.raw`\b${whole[1]}\s*(?::[^=\n]{1,60})?=\s*\{`).exec(text);
      if (lit) {
        const brace = lit.index + lit[0].length - 1;
        args = text.slice(brace + 1, brace + 1 + Math.max(0, spanLength(text, brace) - 2));
      }
    }
    const key = /(?:^|[^\w'"])['"]?api_?[kK]ey['"]?\s*[:=]\s*([^,}\n)]+)/.exec(args);
    if (!key && /\bapi_?[kK]ey\b/.test(args)) continue; // { apiKey } from a variable: its source decides, above
    if (!key) return true; // no key named: the SDK reads the app's own key from the environment
    if (!CALLER_KEY_RE.test(key[1]) && /env|getenv|environ|secret|settings\.|config\.|[A-Z_]{6,}/.test(key[1])) return true;
  }
  return false;
}

// Call sites, minus listing endpoints (GET /v1/models spends nothing), and minus text inside a string
// literal (a code template an app writes into generated projects is not a call this app makes).
// Listing models and reading usage reports (the admin APIs) spend nothing.
const AI_SPEND_CALL_RE = new RegExp(
  AI_CALL_RE.source
    .replace(String.raw`api\.openai\.com\/v1\/|api\.anthropic\.com\/v1\/`, String.raw`api\.openai\.com\/v1\/(?!models|organization|usage|dashboard)|api\.anthropic\.com\/v1\/(?!models|organizations)`)
    .replace(String.raw`generativelanguage\.googleapis\.com\/v1`, String.raw`generativelanguage\.googleapis\.com\/v1(?!\w*\/models\s*[?'"\x60])`),
  "g",
);
function aiCallOutsideStrings(text) {
  AI_SPEND_CALL_RE.lastIndex = 0;
  let tries = 0;
  // A provider URL inside a template string is a fetch call; a method name there is generated text.
  for (let m; (m = AI_SPEND_CALL_RE.exec(text)) !== null && tries++ < 50; ) if (/\.com\//.test(m[0]) || !insideTemplateText(text, m.index)) return m;
  return null;
}
/** True when `index` sits in the literal text of a template string (not inside one of its ${...}). */
function insideTemplateText(text, index) {
  let inTpl = false, depth = 0;
  const stack = [];
  for (let i = 0; i < index; i++) {
    const c = text[i];
    if (c === "\\") { i++; continue; }
    if (inTpl) {
      if (c === "`") inTpl = false;
      else if (c === "$" && text[i + 1] === "{") { stack.push(depth); depth = 0; inTpl = false; i++; }
    } else if (c === "`") inTpl = true;
    else if (stack.length && c === "{") depth++;
    else if (stack.length && c === "}") { if (depth === 0) { depth = stack.pop(); inTpl = true; } else depth--; }
  }
  return inTpl;
}

// Spend bounds. A signed provider webhook cannot be driven by callers. A paid plan check means the
// user pays for what they use. A global limiter covers every route.
// A route only an operator can reach: a scheduled job behind CRON_SECRET, or an admin route behind a
// sign-in. Its volume is the operator's choice, so a per-user limit is not what bounds it.
const OPERATOR_ONLY_RE = /CRON_SECRET|x-vercel-cron|isVercelCron|requireAdmin|isAdmin\b|is_admin\b|role\s*[!=]==?\s*['"](?:admin|owner)['"]/;
// A gate only the operator passes: a service-role, internal, cron or admin key check by name; an
// admin session check by name; a request header compared with an environment value (not a password handed out to users, not
// the AI key); the service role key compared with the caller's token; or an auth helper handed a
// static token list from the environment.
const NOT_USER_ENV = String.raw`(?!\w*(?:PASSWORD|PASSCODE|ACCESS_CODE|AUTH_CODE|OPENAI|ANTHROPIC|GEMINI|GOOGLE|CLAUDE))`;
const ENV_READ = String.raw`(?:process\.env\.|process\.env\[\s*['"]|Deno\.env\.get\(\s*['"]|\benv\.|os\.environ(?:\.get\(\s*|\[\s*)['"]|os\.getenv\(\s*['"])`;
const HEADER_READ = String.raw`headers(?:\.get\(\s*['"][\w-]+['"]\s*\)|\[\s*['"][\w-]+['"]\s*\])`;
const SHARED_SECRET_GATE_RE = new RegExp(
  [
    String.raw`\b(?:require|verify|check|assert|ensure|validate|is)_?(?:service_?(?:role|key)|internal_?(?:key|secret|token|request|call)|cron_?(?:secret|auth|request)|admin_?(?:key|token|secret))\w*\s*\(`,
    String.raw`\b(?:require|verify|check|ensure|assert|validate)_?admin(?:_?(?:session|user|auth|access|token|role))?\s*\(`,
    String.raw`${HEADER_READ}\s*(?:!==?|===?|!=|==)\s*${ENV_READ}${NOT_USER_ENV}\w+`,
    String.raw`${ENV_READ}${NOT_USER_ENV}\w+['"\])]*\s*(?:!==?|===?|!=|==)\s*(?:req|request)\.${HEADER_READ}`,
    String.raw`(?:!==?|===?)\s*\x60?(?:Bearer \$\{)?\s*\w{0,80}service_?role|service_?role_?key\}?\x60?\s*(?:!==?|===?)`,
    String.raw`\b\w{0,80}(?:auth|gate|verify|check)\w{0,80}\(\s*[^;{}]{0,200}?${ENV_READ}\w*(?:ACCESS_TOKENS?|_TOKENS|ADMIN_\w*|INTERNAL_\w*|SERVICE_ROLE\w*)\b`,
  ].join("|"),
  "i",
);
// The same header-against-environment gate written in two steps: the secret read into a name first
// (const secret = process.env.BOT_API_SECRET; if (req.headers["x-bot-secret"] !== secret)), or the
// header read into a name first (provided = request.headers.get("X-API-Key"); if provided != API_KEY).
// Only names bound to a secret, token or key from the environment count, never a password or the AI key.
const ENV_SECRET_BIND_RE = new RegExp(String.raw`\b(\w+)\s*(?::[^=\n]{1,40})?=\s*${ENV_READ}${NOT_USER_ENV}\w*(?:SECRET|TOKEN|KEY)\w*`, "gi");
const ANY_HEADER_READ = String.raw`headers(?:\.get\(\s*['"][\w-]+['"]\s*\)|\[\s*['"][\w-]+['"]\s*\]|\.(?!get\b)[a-z][\w]*\b)`;
const HEADER_BIND_RE = new RegExp(String.raw`\b(\w+)\s*(?::[^=\n]{1,40})?=\s*(?:req|request|c\.req|event)\.${ANY_HEADER_READ}`, "gi");
function namedSecretGate(text) {
  const names = (re) => {
    re.lastIndex = 0;
    return [...new Set([...text.matchAll(re)].map((m) => m[1]).filter((n) => !/^(?:const|let|var|if|return)$/.test(n)))];
  };
  const env = names(ENV_SECRET_BIND_RE);
  if (!env.length) return false;
  const header = [ANY_HEADER_READ, ...names(HEADER_BIND_RE).map((n) => String.raw`\b${n}\b`)].join("|");
  const secret = String.raw`\b(?:${env.join("|")})\b`;
  const cmp = String.raw`\s*(?:!==?|===?|!=|==)\s*`;
  return new RegExp(String.raw`(?:${header})${cmp}${secret}|${secret}${cmp}(?:(?:req|request)\.)?(?:${header})`).test(text);
}
// An early return that says the work for this record is already done.
const ALREADY_DONE_RE = /\breturn\b[^;\n]{0,120}\balready[ _-]?(?:executed|processed|mined|generated|analy[sz]ed|done|completed|exists?|ran|run|summari[sz]ed|transcribed|scored|enriched|handled|sent)\b/i;
// Express/FastAPI style route registrations with their path.
const ROUTE_REG_RE = /\b(?:app|router|server|api|bp|blueprint)\.(?:get|post|put|patch|delete|all|route)\(\s*['"`]([^'"`\n]+)['"`]/g;
/**
 * In a file that registers several routes, the first model call outside an admin route that checks a
 * sign-in. Returns undefined when the file has no admin routes (nothing to change), null when every
 * call sits inside one.
 */
function firstNonAdminCall(text) {
  const regs = [...text.matchAll(ROUTE_REG_RE)];
  if (regs.length < 2) return undefined;
  const admin = (k) => {
    if (!/(?:^|\/)admin(?:\/|$)/i.test(regs[k][1])) return false;
    const body = text.slice(regs[k].index, k + 1 < regs.length ? regs[k + 1].index : text.length);
    return AUTH_RE.test(inboundAuthText(body));
  };
  let anyAdmin = false;
  AI_SPEND_CALL_RE.lastIndex = 0;
  let tries = 0;
  for (let m; (m = AI_SPEND_CALL_RE.exec(text)) !== null && tries++ < 50; ) {
    if (!/\.com\//.test(m[0]) && insideTemplateText(text, m.index)) continue;
    let k = -1;
    while (k + 1 < regs.length && regs[k + 1].index < m.index) k++;
    if (k >= 0 && admin(k)) { anyAdmin = true; continue; }
    return anyAdmin ? m : undefined;
  }
  return anyAdmin ? null : undefined;
}
const SIGNED_WEBHOOK_RE = /constructEvent\(|webhooks\.unwrap\(|verifySignature|verify_signature|verifyWebhook|validateWebhook|svix|stripe-signature|x-hub-signature|x-signature|webhook\.verify\(|Webhook\([^)]*\)\.verify/i;
const PAID_GATE_RE = /\bisPremium\b|\bis_premium\b|\bisSubscribed\b|\bis_subscribed\b|hasActiveSubscription|has_active_subscription|subscription(?:Status|_status|\.status)\b|requirePro\b|requirePlan\b|\bisPro\b/;
const GLOBAL_LIMIT_RE = /\.use\(\s*[^)\n]*(?:limit|throttl)|SlowAPIMiddleware|default_limits\s*=|ThrottlerGuard|APP_GUARD[^\n]*Throttl|add_middleware\(\s*\w*(?:RateLimit|Throttl|Limiter)/i;
const NEXT_MIDDLEWARE_RE = /(?:^|\/)(?:src\/)?(?:middleware|proxy)\.[jt]s$/;

/** Path without extension (and without a trailing /index), the key an import resolves to. */
export function moduleKey(relPath) {
  return relPath.replace(/\.[^./]+$/, "").replace(/\/(?:index|__init__)$/, "");
}
/**
 * Names a helper module exports that reach a model call: a top-level function or class whose body
 * holds the call, or calls a function of this module whose body holds it (one hop). Exports that only
 * read config or list providers are left out, so a route that imports them is not an AI route.
 */
function exportedNames(source, python) {
  const text = blankComments(source, python);
  const defs = [];
  const exported = new Set();
  // Top-level definitions. Functions and classes can hold a call; a value (a client instance, a
  // provider table) reaches the model only through a function it names.
  const defRe = python
    ? /^(?:async[ \t]+)?(def|class)[ \t]+(\w+)|^()(\w+)[ \t]*(?::[^=\n]+)?=(?!=)/gm
    : /^(?:export[ \t]+(?:default[ \t]+)?)?(?:async[ \t]+)?(function[ \t]*\*?[ \t]*|class[ \t]+|const[ \t]+|let[ \t]+|var[ \t]+)(\w+)/gm;
  for (const m of text.matchAll(defRe)) {
    const name = m[2] || m[4];
    const head = text.slice(m.index + m[0].length, m.index + m[0].length + 80);
    const callable = python ? Boolean(m[1]) : /^(?:function|class)/.test(m[1]) || /^(?:\s*:[^=\n]+)?\s*=\s*(?:async\s*)?(?:\(|function\b|\w+\s*=>)/.test(head);
    defs.push({ name, index: m.index, callable });
    if (python ? !name.startsWith("_") : /^export\b/.test(m[0])) exported.add(name);
  }
  if (!python) {
    for (const m of text.matchAll(/\bexport\s*\{([^}]*)\}|module\.exports\s*=\s*\{([^}]*)\}|exports\.(\w+)\s*=\s*(\w+)?/g)) {
      if (m[3]) exported.add(m[4] || m[3]);
      for (const part of (m[1] || m[2] || "").split(",")) {
        const n = part.trim().split(/\s+as\s+|\s*:\s*/)[0].trim();
        if (/^\w+$/.test(n)) exported.add(n);
      }
    }
    const def = /\bexport\s+default\s+(?:async\s+)?(?:function\s*\*?\s*|class\s+)?(\w+)?|module\.exports\s*=\s*(\w+)/.exec(text);
    if (def && (def[1] || def[2])) exported.add("default:" + (def[1] || def[2]));
  }
  const bodyOf = (k) => text.slice(defs[k].index, k + 1 < defs.length ? defs[k + 1].index : text.length);
  const calls = [];
  AI_SPEND_CALL_RE.lastIndex = 0;
  for (let m; (m = AI_SPEND_CALL_RE.exec(text)) !== null && calls.length < 50; ) calls.push(m.index);
  const direct = new Set(defs.filter((d, k) => d.callable && calls.some((c) => c >= d.index && c < d.index + bodyOf(k).length)).map((d) => d.name));
  // A module-level client used by name (const client = new OpenAI(); export const ask = (q) => client...)
  // counts as the call only through the functions that use it, so the hop below covers it.
  const reaching = new Set(direct);
  defs.forEach((d, k) => {
    if (reaching.has(d.name)) return;
    const body = bodyOf(k);
    for (const n of direct) if (n !== d.name && new RegExp(String.raw`\b${n}\b`).test(body.slice(d.name.length))) { reaching.add(d.name); break; }
  });
  const out = [];
  for (const e of exported) {
    if (e.startsWith("default:")) { if (reaching.has(e.slice(8))) out.push("default"); }
    else if (reaching.has(e)) out.push(e);
  }
  return out.slice(0, 200);
}
/** Exported names bound to an SDK client built with the app's key (export const openai = new OpenAI()). */
function clientExports(text, python) {
  const out = [];
  const ctor = String.raw`(?:new\s+)?(?:OpenAI|Anthropic|AzureOpenAI|AsyncOpenAI|AsyncAnthropic|AsyncAzureOpenAI|GoogleGenAI|GoogleGenerativeAI|Groq|Mistral|createOpenAI|createAnthropic|createGoogleGenerativeAI)\s*\(`;
  const re = python ? new RegExp(String.raw`^(\w+)[ \t]*(?::[^=\n]+)?=[ \t]*${ctor}`, "gm") : new RegExp(String.raw`^export[ \t]+(?:const|let|var)[ \t]+(\w+)[ \t]*(?::[^=\n]+)?=[ \t]*${ctor}|^export[ \t]+default[ \t]+()${ctor}`, "gm");
  for (const m of text.matchAll(re)) out.push(m[1] || "default");
  return out;
}
/** Exported top-level functions whose own body checks the user (auth) or limits the rate (limit). */
function guardExports(text, python) {
  const out = { auth: [], limit: [] };
  const defRe = python
    ? /^(?:async[ \t]+)?def[ \t]+(\w+)|^(?:async[ \t]+)?(?:class|\w+[ \t]*=)/gm
    : /^(export[ \t]+(?:default[ \t]+)?)?(?:async[ \t]+)?(?:function[ \t]*\*?[ \t]*(\w+)|(?:const|let|var)[ \t]+(\w+)[ \t]*(?::[^=\n]+)?=[ \t]*(?:async[ \t]*)?(?:\([^)]*\)|\w+)[ \t]*(?::[^=\n]+)?=>|class[ \t]+\w+|(?:const|let|var)[ \t]+\w+)/gm;
  const defs = [...text.matchAll(defRe)];
  defs.forEach((m, k) => {
    const name = python ? m[1] : m[2] || m[3];
    if (!name || (python ? name.startsWith("_") : !m[1])) return;
    const body = text.slice(m.index, k + 1 < defs.length ? defs[k + 1].index : text.length);
    if (AUTH_RE.test(inboundAuthText(body)) || (!python && refusesStrangers(body))) out.auth.push(name);
    if (RATE_LIMIT_RE.test(body) || USAGE_CAP_RE.test(body)) out.limit.push(name);
  });
  return { auth: out.auth.slice(0, 100), limit: out.limit.slice(0, 100) };
}
/** Local modules a route imports, as path suffixes to match against helper module keys. */
function localImports(text, python, relPath) {
  const out = [];
  const dir = relPath.includes("/") ? relPath.slice(0, relPath.lastIndexOf("/")) : "";
  const norm = (spec) => {
    if (spec.startsWith(".")) {
      const parts = (dir ? dir.split("/") : []);
      for (const seg of spec.split("/")) { if (seg === "..") parts.pop(); else if (seg !== "." && seg) parts.push(seg); }
      return parts.join("/");
    }
    const alias = /^(?:@\/|~\/|@@\/|\$lib\/|#\/|src\/)/.exec(spec);
    return alias ? spec.slice(alias[0].length).replace(/^/, "") : null;
  };
  if (python) {
    for (const m of text.matchAll(/^from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(?:\(([\w\s,]+)\)|([\w \t,]+))/gm)) {
      m[2] = m[2] || m[3];
      // from .agents.chat import router: the leading dots climb packages, the rest are path segments.
      const dots = /^\.*/.exec(m[1])[0].length;
      const spec = ((dots > 1 ? "../".repeat(dots - 1) : dots ? "./" : "") + m[1].slice(dots).replace(/\./g, "/")).replace(/\/+$/, "");
      const key = m[1].startsWith(".") ? norm(spec || ".") : spec;
      if (key !== null) out.push({ key: key.replace(/\/(?:index|__init__)$/, ""), names: m[2].split(",").map((n) => n.trim().split(/\s+as\s+/)[0]).filter(Boolean) });
    }
  } else {
    for (const m of text.matchAll(/\bimport\s+(?:type\s+)?([\w*{$][\w*\s{},$]{0,400}?)\s+from\s+['"]([^'"\n]+)['"]|\b(?:const|let|var)\s+([\w{][\w{}\s,:]{0,400}?)\s*=\s*require\(\s*['"]([^'"\n]+)['"]\s*\)/g)) {
      const clause = m[1] || m[3];
      const key = norm(m[2] || m[4]);
      if (key === null || /^type\s/.test(clause)) continue;
      const names = [];
      const braces = /\{([^}]*)\}/.exec(clause);
      if (braces) for (const part of braces[1].split(",")) { const n = part.trim().split(/\s+as\s+|\s*:\s*/)[0].trim(); if (n) names.push(n); }
      const head = clause.replace(/\{[^}]*\}/, "").replace(/,/g, " ").trim();
      if (/^\*\s+as\s+\w+/.test(head)) names.push("*");
      else if (/^\w+$/.test(head)) names.push(m[3] && !braces ? "*" : "default");
      out.push({ key: key.replace(/\.[cm]?[jt]sx?$/, "").replace(/\/index$/, ""), names });
    }
  }
  return out.slice(0, 100);
}

// ---- Prompt caching ------------------------------------------------------------------------------
// Anthropic bills a cached prompt prefix at a tenth of the input price (or less), but only where the
// request marks it with cache_control. A conversation or tool loop resends its whole history every
// call, and a long fixed system prompt or tool list is resent on every call, so without caching both
// are paid in full each time. The study behind this check, with its hand-checked precision, is
// ops/reports/prompt-caching-adoption-2026-12-07.md.
//
// Not shipped: an OpenAI "prefix break" check (a long prompt whose opening changes per call, so
// OpenAI's automatic caching never applies). Run over all 1,247 study repos on 2026-12-07 it hit 4
// prompts in 3 repos and only 1 was a real, worthwhile break (25%; the rule needs 70%). The misses:
// a date that is fixed for a whole batch run, and one-off calls with barely 1,024 tokens of fixed
// text. It also missed 2 of the 3 long, hand-labelled breaks, whose prompts are assembled across
// helper functions that static matching cannot follow.
const ANTHROPIC_RE =
  /\bnew Anthropic\(|@anthropic-ai\/sdk|api\.anthropic\.com|from anthropic import|^import anthropic\b|AsyncAnthropic|@ai-sdk\/anthropic|createAnthropic\(|@langchain\/anthropic|ChatAnthropic|langchain_anthropic|^[^\S\n]*import anthropic\b/m;
const ANTHROPIC_CALL_RE =
  /messages\.create|messages\.stream|beta\.messages\.|streamText\(|generateText\(|generateObject\(|streamObject\(|api\.anthropic\.com\/v1\/messages|\.invoke\(|\.ainvoke\(/;
// A prompt cache breakpoint ({type: "ephemeral"}) or the old prompt caching beta header. Plain HTTP
// and storage "Cache-Control" headers are not breakpoints.
const CACHE_BREAKPOINT_RE =
  /(?:cache_control|cacheControl)['"]?\s*[:=]\s*(?:dict\()?\{?\s*['"]?type['"]?\s*[:=]\s*['"]ephemeral|prompt-caching-20\d\d|cache_control['"]?\s*[:=]\s*\w*[Cc]ache|ephemeral['"]?\s*\}/;
// The Claude Agent SDK (and Claude Code underneath it) places cache breakpoints itself.
const AGENT_SDK_RE = /claude[-_]agent[-_]sdk|@anthropic-ai\/claude-code\b/;
const MANIFEST_RE = /(?:^|\/)(?:package\.json|requirements[\w.-]*\.txt|pyproject\.toml|Pipfile)$/i;
// The messages array grows: a tool loop, or a conversation that sends its history again.
// Multi-step helpers that loop by themselves.
// LangChain and LangGraph agents call the model again after every tool step.
const TOOL_LOOP_RE = /\bmaxSteps\b|\bstopWhen\b|stepCountIs\(|tool_runner|toolRunner|\bcreate_?react_?agent\(|\bcreate_tool_calling_agent\(|\bAgentExecutor\(|\bToolNode\(/i;
// A stop_reason check or a tool_result block alone is a single call or format conversion (an adapter,
// or a forced tool choice); inside an agent loop it is a tool loop.
const TOOL_STEP_RE = /stop_reason\s*(?:===?|!==?)\s*['"]tool_use['"]|['"]tool_result['"]/;
const AGENT_LOOP_RE =
  /\bwhile\s*\(?\s*(?:true|True|1)\b|\bfor\s*\(\s*;\s*;\s*\)|\bwhile\b[^\n]{0,80}(?:stop_reason|tool_use|tool_calls|step|iteration|turn|done|finished)|\bfor\s+\w+\s+in\s+range\(\s*[\w.]*(?:max|MAX|step|iter|turn)|\bfor\s*\(\s*(?:let|var)\s+\w+\s*=\s*0\s*;\s*\w+\s*<\s*[\w.]*(?:max|MAX|step|iter|turn)/i;
// A conversation grows only when the app adds the model's own replies back to the history.
const ASSISTANT_TURN_RE = /role['"]?\s*[:=]\s*['"]assistant['"]|\buseChat\(|AIMessage\(|AssistantMessage/;
const HISTORY_RE =
  /messages\.push\(|messages\.append\(|\.\.\.(?:history|messages|conversation|chatHistory|previousMessages|prevMessages|conversationHistory)\b|history\.map\(|conversationHistory|chatHistory|messages\s*\+=|messages\s*=\s*(?:\[\s*\.\.\.messages|messages\s*\+)|history\.(?:append|push)\(/;
// A route that takes the whole conversation from the request body (a chat UI resends it every turn).
const BODY_MESSAGES_RE =
  /\{[^{}]{0,120}\b(?:messages|conversationHistory|chatHistory|history)\b[^{}]{0,120}\}\s*=\s*(?:await\s+)?(?:(?:req|request)\.(?:json\(\)|body)|(?:body|payload|data)\b)|(?:req|request)\.body\.messages|\bbody\.(?:messages|conversationHistory|history)\b|\(await\s+(?:req|request)\.json\(\)\)\.messages|\bUIMessage\[\]|["']user["']\s*\|\s*["']assistant["']/;
// A gateway or proxy that serves the provider's own API passes requests through; the caller decides.
const GATEWAY_RE = /(?:post|route|api_route|add_api_route)\(\s*["'\x60]\/(?:v1\/)?(?:chat\/completions|messages)["'\x60]/;
// Lessons and tutorials are one-off calls, not a product.
const TUTORIAL_RE = /(?:^|\/)(?:lessons?|tutorials?|courses?|workshops?|notebooks?|cookbooks?)[-_ ]?\d*\//i;
// Chat UI components keep the visible history; the server call they reach may be one-shot.
const UI_FILE_RE = /\.(?:tsx|jsx|vue|svelte)$|(?:^|\/)components\//i;
// The messages array comes in from the caller (a chat UI or an agent loop elsewhere), not as one
// literal user message: a typed messages parameter, or someone else's `.messages` passed straight on.
const PASSED_MESSAGES_RE =
  /\bmessages\s*:\s*(?:readonly\s+)?(?:\w+\[\]|Array<|list\[|List\[)|\bmessages\s*[:=]\s*(?:\w+\()?\w+\.messages\b|\bof\s+\w+\.messages\b/;
const CHARS_PER_TOKEN = 4;
// Text files a prompt can be read from at run time (prompts/system.md, agent.txt, persona.j2).
const PROMPT_FILE_RE = /\.(?:md|txt|prompt|j2|jinja2?|hbs|mustache|tmpl)$/i;
// A prompt file read by name: readFileSync("prompts/system.md"), open("agent.txt").read(), Path(...).read_text().
const PROMPT_READ_RE = /(?:readFileSync|readFile|readTextFile|Deno\.readTextFile|open|Path|read_text|load_prompt|loadPrompt)\s*\([^)\n]{0,160}?['"\x60]([^'"\x60\n]*?([\w.-]+\.(?:md|txt|prompt|j2|jinja2?|hbs|mustache|tmpl)))['"\x60]/gi;
// A name that holds a system prompt, instructions or static context, or a tool list.
const PROMPT_NAME_RE = /prompt|system|instruction|persona|context|rules|guideline|policy|knowledge|preamble|examples?\b|shots?\b/i;
const TOOL_NAME_RE = /tools?\b|tool_?(?:defs?|definitions|schemas?|list|specs?)|functions\b|function_?(?:defs?|schemas?)/i;
// How many calls one task makes: an explicit step or turn cap (MAX_TURNS = 5, maxSteps: 5,
// stepCountIs(5), for i in range(5), for (let i = 0; i < 5; ...)).
const TURN_CAP_RE =
  /\b(?:max_?(?:turns|steps|iterations|iters|rounds|loops|tool_?(?:calls|loops|rounds|iterations|steps|turns))|MAX_\w*(?:TURNS|STEPS|ITERATIONS|ITERS|ROUNDS|LOOPS|CALLS))\b\s*(?::\s*\w+\s*)?[:=]\s*(\d{1,3})\b|\bmaxSteps\s*:\s*(\d{1,3})\b|stepCountIs\(\s*(\d{1,3})\s*\)|\bfor\s+\w+\s+in\s+range\(\s*(\d{1,3})\s*\)|\bfor\s*\(\s*(?:let|var)\s+\w+\s*=\s*0\s*;\s*\w+\s*<=?\s*(\d{1,3})\s*;/i;
// History kept as a sliding window (messages.slice(-10), history[-20:], MAX_HISTORY = 10): the oldest
// turns drop out, so the conversation itself is never a stable, growing prefix.
const HISTORY_CAP_RE =
  /\.slice\(\s*-\s*(?:\d{1,3}|[A-Za-z_]\w*)\s*\)|\[\s*-\s*(?:\d{1,3}|[A-Za-z_]\w*)\s*:\s*\]|\b(?:max_?history\w*|history_?(?:limit|size|window|messages|length|turns)|MAX_HISTORY\w*|HISTORY_\w*(?:LIMIT|SIZE|WINDOW|MESSAGES|LENGTH|TURNS)|(?:max|MAX)_?(?:CONTEXT|context)_?(?:MESSAGES|messages|TURNS|turns))\b\s*(?::\s*\w+\s*)?[:=]\s*\d{1,3}\b/;
// The history loaded from a store with a row limit (the last 20 messages): also a sliding window.
const HISTORY_QUERY_CAP_RE = /(?:history|messages|conversation)\b[^;]{0,300}?(?:\.limit\(\s*\d{1,3}\s*\)|\btake\s*:\s*-?\d{1,3}\b|\bLIMIT\s+\d{1,3}\b)/i;
const windowedHistory = (text) => HISTORY_CAP_RE.test(text) || HISTORY_QUERY_CAP_RE.test(text);
const DEFAULT_TURNS = 10; // calls per task assumed when the code sets no cap

// Smallest cacheable prompt per model, in tokens: the table of the Caelo meter (src/historyCache.ts, read
// from Anthropic's prompt caching page on 2026-12-07). Dots and dashes both occur in version numbers.
// Sonnet 4.5 and the Claude 3 models are not in that table; they keep the values this check has always used.
const MIN_CACHE_TOKENS = [
  [/(?:opus|sonnet|haiku)-5[-.]5|opus-5|fable-5|mythos-5/i, 512],
  [/mythos-preview|opus-4[-.]7/i, 2048],
  [/opus-4[-.][56](?!\d)|haiku-(?:4[-.]5|5)/i, 4096],
  [/claude-3(?:[-.]5)?-haiku|haiku-3/i, 2048],
];
/** The smallest prompt Anthropic will cache for the models a file names, in tokens. */
function minCacheTokens(text) {
  // Model names only: claude-code or claude-agent-sdk says nothing about a minimum.
  const models = (text.match(/claude-[\w.-]{2,40}/gi) || []).filter((m) => /opus|sonnet|haiku|fable|mythos|instant|claude-\d/i.test(m));
  if (!models.length) return 1024;
  return Math.min(...models.map((m) => (MIN_CACHE_TOKENS.find(([re]) => re.test(m)) || [null, 1024])[1]));
}

/**
 * Top-level constants that can make up a fixed prompt prefix: long strings and template literals
 * (their fixed opening), and arrays or objects named like a tool list or prompt. Returned so other
 * files that import them can be measured too.
 */
function prefixConstants(text, python) {
  const out = [];
  for (const l of longLiterals(text, python, 400)) {
    if (!promptLiteral(text, l, python)) continue;
    const head = text.slice(Math.max(0, l.index - 160), l.index);
    const m = python
      ? /(?:^|\n)(\w+)[ \t]*(?::[^=\n]+)?=[ \t]*\(?\s*[fFrRbBuU]{0,2}(?:"""|''')$/.exec(head)
      : /\b(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:\w+\s*\(\s*)?`$/.exec(head);
    // A shorter text counts only when its name says it is a prompt.
    if (m && (l.fixed >= 1024 || PROMPT_NAME_RE.test(m[1]))) out.push({ name: m[1], chars: l.stable, kind: TOOL_NAME_RE.test(m[1]) ? "tools" : "system" });
  }
  if (!python) {
    // Long single-line strings: const SYSTEM = "You are ...";
    for (const m of text.matchAll(/^(?:export\s+)?(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*(["'])((?:\\.|(?!\2)[^\\\n])*)\2/gm))
      if (m[3].length >= 400) out.push({ name: m[1], chars: m[3].length, kind: "system" });
  }
  const decl = python
    ? /^(\w+)[ \t]*(?::[^=\n]+)?=[ \t]*([[{])|^def[ \t]+(\w+)\s*\([^)]{0,2000}\)[^:\n]*:\s*\n?\s*return\s*([[{])/gm
    : /^(?:export\s+)?(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*([[{])|^(?:export\s+)?(?:async\s+)?function\s+(\w+)\s*\([^)]*\)[^{\n]*\{\s*return\s*([[{])/gm;
  for (const m of text.matchAll(decl)) {
    const name = m[1] || m[3];
    if (!TOOL_NAME_RE.test(name) && !PROMPT_NAME_RE.test(name)) continue;
    const open = m.index + m[0].length - 1;
    const span = text.slice(open, open + spanLength(text, open));
    if (TOOL_NAME_RE.test(name)) {
      // A list built from other lists or tools ([...mailTools, createEvent]) is as long as what it names.
      const refs = listRefs(span);
      const chars = definitionChars(span);
      if (chars >= 400 || refs.length) out.push({ name, chars, kind: "tools", refs });
    } else if (span.length >= 400) out.push({ name, chars: span.length, kind: "system" });
  }
  for (const t of toolDefinitions(text, python)) out.push(t);
  // A function that assembles a prompt from many fixed pieces (buildSystemPrompt, get_instructions):
  // the text of its string literals.
  const fnRe = python
    ? /^(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(/gm
    : /^(?:export\s+)?(?:async\s+)?function\s*\*?\s*(\w+)\s*\(|^(?:export\s+)?(?:const|let)\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*(?::[^=\n]+)?=>/gm;
  for (const m of text.matchAll(fnRe)) {
    const name = m[1] || m[2];
    if ((!PROMPT_NAME_RE.test(name) && !TOOL_NAME_RE.test(name)) || !/build|get|make|create|compose|render|format|generate|^system|prompt$/i.test(name)) continue;
    let body;
    if (python) {
      const next = /\n(?=\S)/g;
      next.lastIndex = m.index + m[0].length;
      const end = next.exec(text);
      body = text.slice(m.index, end ? end.index : text.length);
    } else {
      // The body opens after the parameter list, which can hold braces itself ({ name, files }: Options).
      const arrow = m[0].endsWith("=>");
      const params = m.index + m[0].length - 1;
      const open = text.indexOf("{", arrow ? params : params + spanLength(text, params));
      if (open < 0) continue;
      body = text.slice(open, open + spanLength(text, open));
    }
    // A function that hands back a constant sends that constant: return SYSTEM_PROMPT, or one of several
    // (planMode ? PLAN_TOOLS : ALL_TOOLS; return ALL_TOOLS if full else READ_TOOLS).
    const oneOf = [];
    for (const r of body.matchAll(/\breturn\s+(?:[\w.!]+\s*\?\s*(\w+)\s*:\s*(\w+)|(\w+)\s+if\s+[\w. ]+\s+else\s+(\w+)|([A-Za-z_]\w*))[ \t]*(?=[;\n}]|$)/g))
      oneOf.push(...r.slice(1).filter(Boolean));
    const tools = TOOL_NAME_RE.test(name);
    const chars = tools ? 0 : literalChars(body.slice(0, 200_000));
    if (chars >= 400 || oneOf.length) out.push({ name, chars, kind: tools ? "tools" : "system", oneOf });
  }
  return out.slice(0, 100);
}

/** Names a list or object literal is put together from: [...mailTools, createEvent], [*A, *B], { search, send: sendTool }. */
function listRefs(span) {
  const out = [];
  const take = (part) => {
    const m = /^\s*(?:\.\.\.|\*{1,2})?\s*(?:["']?\w+["']?\s*:\s*)?([A-Za-z_]\w*)\s*$/.exec(part);
    if (m && !/^(?:true|false|null|None|True|False|undefined)$/.test(m[1])) out.push(m[1]);
  };
  const inner = span.slice(1, -1).replace(/\/\*[\s\S]*?\*\/|(^|\s)\/\/[^\n]*|(^|\s)#[^\n]*/g, " ");
  let start = 0;
  for (let i = 0; i < inner.length && out.length < 100; i++) {
    const c = inner[i];
    if (c === "[" || c === "{" || c === "(") i += spanLength(inner, i) - 1;
    else if (c === '"' || c === "'" || c === "`") {
      for (i++; i < inner.length && inner[i] !== c; i++) if (inner[i] === "\\") i++;
    } else if (c === ",") { take(inner.slice(start, i)); start = i + 1; }
  }
  take(inner.slice(start));
  return out;
}

/** Size of tool definitions as sent: names, descriptions and schemas, without the code that runs the tool or the layout. */
function definitionChars(span) {
  let out = "";
  let from = 0;
  const body = /(?:=>|\))\s*(?::\s*[\w<>[\]., |]+)?\{/g;
  for (let m; (m = body.exec(span)) !== null; ) {
    const open = m.index + m[0].length - 1;
    out += span.slice(from, open);
    from = body.lastIndex = open + spanLength(span, open);
  }
  return (out + span.slice(from)).replace(/\s+/g, " ").length;
}

/** Single tools defined on their own, whatever their name: an object with a description and a schema, or a decorated Python function. */
function toolDefinitions(text, python) {
  const out = [];
  const re = python
    ? /^(\w+)[ \t]*(?::[^=\n]+)?=[ \t]*(?:\w+\s*)?([({])/gm
    : /^(?:export\s+)?const\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:new\s+)?(?:[\w.]+\s*)?([({])/gm;
  for (const m of text.matchAll(re)) {
    if (out.length >= 60) break;
    const open = m.index + m[0].length - 1;
    const span = text.slice(open, open + Math.min(spanLength(text, open), 50_000));
    if (!/\bdescription['"]?\s*[:=]/.test(span) || !/\b(?:schema|parameters|inputSchema|input_schema|args_schema)['"]?\s*[:=]/.test(span)) continue;
    out.push({ name: m[1], chars: definitionChars(span), kind: "tool" });
  }
  if (python)
    for (const m of text.matchAll(/^@(?:\w+\.)?(?:beta_)?(?:function_)?tool\b[^\n]*\n(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*(\([^)]*\))[^\n]*:\s*(?:"""([\s\S]*?)""")?/gm))
      if (out.length < 60) out.push({ name: m[1], chars: m[1].length + m[2].length + (m[3] || "").length, kind: "tool" });
  return out;
}

/** Total text of the string literals in a piece of code (pieces of 20 characters or more). */
function literalChars(code) {
  let n = 0;
  for (const m of code.matchAll(/"""[\s\S]*?"""|'''[\s\S]*?'''|`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'/g)) {
    const inner = m[0].replace(/\$\{[^}]*\}|\{[^{}\n]{1,80}\}/g, "").length - 2;
    if (inner >= 20) n += inner;
  }
  return n;
}

/**
 * The fixed prefix one file sends, as far as the file itself shows: its longest fixed prompt opening,
 * its largest tool list, the prompt files it reads by name and the imported names that may hold a
 * prompt or tool list (measured in scanPromptCache, once every file is known).
 */
/**
 * True when a long literal can be a prompt: not a Python docstring (a string that is a statement of
 * its own) and not code (a literal read out of step with the file's quotes, or a code template, where
 * many lines end with a semicolon or open with a statement keyword). JSON examples inside a prompt
 * end lines with braces and commas, so those do not count as code.
 */
function promptLiteral(text, lit, python) {
  const body = text.slice(lit.index, lit.index + lit.length);
  const lines = body.split("\n").filter((l) => l.trim());
  const code = lines.filter((l) => /;\s*$|=>|^\s*(?:(?:const|let|var|function|return|import|export|await)\b|(?:if|for|while)\s*\()/.test(l)).length;
  if (lines.length >= 3 && code / lines.length > 0.2) return false;
  if (python) {
    // A string that opens its own line is a value only when the line before leaves an expression open
    // (an assignment, a bracket, a comma, a dict key); after def or class, or after a full statement,
    // it is a docstring or a comment.
    const lineStart = text.lastIndexOf("\n", lit.index - 1) + 1;
    if (/^\s*[fFrRbBuU]*["']*$/.test(text.slice(lineStart, lit.index))) {
      const before = text.slice(Math.max(0, lineStart - 300), lineStart).trimEnd();
      const lastLine = before.slice(before.lastIndexOf("\n") + 1);
      if (!/[=([,{+]$|["']\s*:$/.test(before) || /^\s*(?:async\s+)?(?:def|class)\b/.test(lastLine)) return false;
    }
  }
  return true;
}

/**
 * Prompts a file sends only with a messages list written out in place and no earlier turns in it
 * (system: SUMMARY_PROMPT, messages: [{ role: "user", ... }]): one request each, so not the part that a
 * conversation or tool loop in the same file sends again.
 */
function oneShotPrompts(text) {
  const out = new Set();
  for (const m of text.matchAll(/\bsystem\w*\s*[:=]\s*([A-Za-z_]\w*)\s*,\s*messages\s*[:=]\s*(\[)/g)) {
    const open = m.index + m[0].length - 1;
    const list = text.slice(open, open + spanLength(text, open));
    const first = list.indexOf("{");
    // The list opens with a message, and no earlier turns are spread in after it.
    if (!/^\[\s*\{/.test(list) || /\.\.\.|\*\w/.test(list.slice(first + spanLength(list, first)))) continue;
    const uses = text.match(new RegExp(`\\b${m[1]}\\b`, "g")).length;
    const sends = text.match(new RegExp(`\\bsystem\\w*\\s*[:=]\\s*${m[1]}\\b`, "g")).length;
    // Named once where it is imported or defined, and otherwise only in such a request.
    if (sends === 1 && uses === 2) out.add(m[1]);
  }
  return out;
}

function prefixParts(text, relPath, python, all) {
  const oneShot = oneShotPrompts(text);
  const consts = all.filter((c) => !oneShot.has(c.name));
  const assigned = (l) => /(\w+)\s*(?::[^=\n]+)?=\s*\(?\s*`?$/.exec(text.slice(Math.max(0, l.index - 160), l.index))?.[1];
  const prompts = longLiterals(text, python).filter((l) => promptLiteral(text, l, python) && !oneShot.has(assigned(l)));
  const system = Math.max(0, ...prompts.map((l) => l.stable), ...consts.filter((c) => c.kind === "system").map((c) => c.chars));
  const lists = toolLists(text);
  const tools = Math.max(0, ...lists.map((l) => l.chars), ...consts.filter((c) => c.kind === "tools").map((c) => c.chars));
  // Lists and prompts put together from names: sized once every file is known.
  const composed = [...lists, ...consts.filter((c) => c.kind !== "tool")].filter((c) => c.refs?.length).map((c) => ({ chars: c.chars, kind: c.kind, refs: c.refs })).slice(0, 20);
  const reads = [...new Set([...text.matchAll(PROMPT_READ_RE)].map((m) => m[2].toLowerCase()))].slice(0, 20);
  const links = localImports(text, python, relPath);
  const imports = links
    .map((i) => ({ key: i.key, names: i.names.filter((n) => !oneShot.has(n) && (n === "*" || PROMPT_NAME_RE.test(n) || TOOL_NAME_RE.test(n) || /^[A-Z][A-Z0-9_]{3,}$/.test(n))) }))
    .filter((i) => i.names.length)
    .slice(0, 30);
  return { module: moduleKey(relPath), system, tools, composed, reads, imports, links: composed.length ? links : [] };
}

/** Calls per task: the explicit step or turn cap, else DEFAULT_TURNS. */
function turnsOf(text) {
  const m = TURN_CAP_RE.exec(text);
  const n = m ? parseInt(m.slice(1).find(Boolean), 10) : 0;
  return n >= 1 ? Math.min(n, 100) : 0;
}

/**
 * Share of the prefix's input cost that caching saves over `turns` calls: the first call writes the
 * cache at 1.25x the input price, every later call reads it at 0.1x.
 */
export function cacheSavings(turns) {
  if (turns < 2) return 0;
  return 1 - (1.25 + 0.1 * (turns - 1)) / turns;
}

/** Length of the bracketed span that opens at `open`, skipping string contents. */
function spanLength(text, open) {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    const c = text[i];
    if (c === '"' || c === "'" || c === "`") {
      for (i++; i < text.length && text[i] !== c; i++) if (text[i] === "\\") i++;
    } else if (c === "[" || c === "{" || c === "(") depth++;
    else if (c === "]" || c === "}" || c === ")") {
      if (--depth === 0) return i - open + 1;
    }
  }
  return text.length - open;
}

/**
 * Every long string in the file (Python triple quoted strings, JS template literals) with where its
 * first changing value sits: `stable` is the fixed opening up to the first interpolated value (constant
 * names in ALL_CAPS count as fixed), `fixed` is all its fixed text, `expr` the first changing value.
 * Template literals are read with their nesting, so a template inside `${...}` cannot throw it off.
 */
export function longLiterals(text, python, min = 1024) {
  const constant = (expr) => /^\s*[A-Z][A-Z0-9_]*\s*$/.test(expr);
  const out = [];
  const keep = (index, length, stable, fixed, expr) => {
    if (fixed >= min) out.push({ index, length, stable: stable < 0 ? length : stable, fixed, expr });
  };
  if (python) {
    const re = /([fF]?[rR]?)("""|''')([\s\S]*?)\2(\s*\.format\()?/g;
    for (let m; (m = re.exec(text)) !== null; ) {
      let stable = -1, expr = "", fixed = m[3].length;
      if (/f/i.test(m[1]) || m[4]) {
        const interp = /\{(?!\{)([^{}\n]{1,100})\}/g;
        for (let v; (v = interp.exec(m[3])) !== null; ) {
          if (constant(v[1])) continue;
          fixed -= v[0].length;
          if (stable < 0) [stable, expr] = [v.index, v[1]];
        }
      }
      keep(m.index, m[3].length, stable, fixed, expr);
    }
    return out;
  }
  const n = text.length;
  // Reads code from i. Inside `${...}` it returns the index of the closing brace. No real file nests
  // templates 100 deep, and one that does must not exhaust the stack: the rest of it is left unread.
  const code = (i, inExpr, level = 0) => {
    if (level > 100) return n;
    for (let depth = 0; i < n; i++) {
      const c = text[i];
      if (c === "/" && text[i + 1] === "/") i = text.indexOf("\n", i) < 0 ? n : text.indexOf("\n", i);
      else if (c === "/" && text[i + 1] === "*") i = text.indexOf("*/", i + 2) < 0 ? n : text.indexOf("*/", i + 2) + 1;
      else if (c === '"' || c === "'") for (i++; i < n && text[i] !== c && text[i] !== "\n"; i++) i += text[i] === "\\" ? 1 : 0;
      else if (c === "`") i = template(i, level);
      else if (inExpr && c === "{") depth++;
      else if (inExpr && c === "}" && depth-- === 0) return i;
    }
    return n;
  };
  // Reads a template literal that opens at i; returns the index of its closing backtick.
  const template = (i, level) => {
    const start = i + 1;
    let stable = -1, expr = "", fixed = 0;
    for (i = start; i < n && text[i] !== "`"; i++) {
      if (text[i] === "\\") { i++; fixed++; }
      else if (text[i] === "$" && text[i + 1] === "{") {
        const end = code(i + 2, true, level + 1);
        const e = text.slice(i + 2, end);
        if (stable < 0 && !constant(e)) [stable, expr] = [i - start, e];
        i = end;
      } else fixed++;
    }
    keep(start, i - start, stable, fixed, expr);
    return i;
  };
  code(0, false);
  return out;
}

/** The tool lists in the file: `tools: [...]`, `tools = {...}`, bindTools([...]) or a TOOLS constant. */
function toolLists(text) {
  const out = [];
  const re = /\b(?:\w+_)?(?:tools|TOOLS|Tools)\s*[:=]\s*(?:\w+\s*\(\s*)?([[{])|\b(?:bindTools|bind_tools)\(\s*(\[)/g;
  for (let m; (m = re.exec(text)) !== null && out.length < 50; ) {
    const open = m.index + m[0].length - 1;
    const span = text.slice(open, open + spanLength(text, open));
    out.push({ kind: "tools", chars: definitionChars(span), refs: listRefs(span) });
  }
  return out;
}

// Who pays: the Anthropic key comes from the deployment's own environment or config (a client made with no
// arguments reads it there), or a user types it in.
const OWNER_KEY_RE = /\b(?:Async)?Anthropic\(\s*\)|(?:\benv\b|environ|getenv|settings|config)[^\n]{0,40}(?:ANTHROPIC|CLAUDE)_(?:API_)?KEY|^[^\S\n]*anthropic_api_key\s*:/im;
const USER_KEY_RE =
  /(?:localStorage|AsyncStorage|SecureStore|chrome\.storage)[^\n]{0,80}(?:api[_-]?key|anthropic)|placeholder\s*=\s*\{?\s*["'`]sk-ant|\b(?:user_?api_?keys?|userApiKeys?|byok)\b|startsWith\(\s*["']sk-ant|(?:enter|add|paste|save|bring) your (?:own )?(?:\w+ )?api key/i;
// The file that makes the call itself turns a request away until the user gives a key: the server's key,
// if it has one, is only the fallback. A message about the deployment's .env is for the owner.
const ASKS_USER_KEY_RE = /\b(?:enter|add|paste|bring) your [^\n]{0,60}?\bapi key\b(?![^\n]*\benv)/i;

/**
 * What one file says about prompt caching: whether it calls Anthropic with a growing messages array
 * or a long fixed prefix, whether it sets a cache breakpoint, and whether it uses the Claude Agent SDK.
 */
export function promptCacheFacts(relPath, text) {
  const facts = { anthropic: null, ownerKey: false, userKey: false, cached: false, agentSdk: false, history: false, gateway: false, consts: null, promptFile: null, prefix: null };
  if (MANIFEST_RE.test(relPath)) {
    facts.agentSdk = AGENT_SDK_RE.test(text);
    return facts;
  }
  // A prompt kept in a text file: its size, so a call that reads it by name can count it.
  if (PROMPT_FILE_RE.test(relPath) && !/(?:^|\/)(?:README|CHANGELOG|LICENSE|CONTRIBUTING)[^/]*$/i.test(relPath)) {
    facts.promptFile = { base: relPath.split("/").pop().toLowerCase(), chars: text.length };
    return facts;
  }
  if (NOT_SERVED_RE.test(relPath) || TUTORIAL_RE.test(relPath) || !CODE_FILE_RE.test(relPath)) return facts;
  const python = /\.py$/i.test(relPath);
  facts.agentSdk = AGENT_SDK_RE.test(text);
  // A project that names cache_control anywhere (a gateway that passes it through, a field it accepts)
  // already knows about caching; Caelo does not second-guess it.
  facts.cached = CACHE_BREAKPOINT_RE.test(text) || /\bcache_control\b/.test(text);
  facts.gateway = GATEWAY_RE.test(text);
  const consts = prefixConstants(text, python);
  if (consts.length) facts.consts = { module: moduleKey(relPath), consts, links: localImports(text, python, relPath) };
  facts.ownerKey = OWNER_KEY_RE.test(text) || (ANTHROPIC_RE.test(text) && serverKey(text));
  facts.userKey = USER_KEY_RE.test(text);
  const toolLoop = TOOL_LOOP_RE.test(text) || (TOOL_STEP_RE.test(text) && AGENT_LOOP_RE.test(text));
  const conversation = (HISTORY_RE.test(text) && ASSISTANT_TURN_RE.test(text)) || BODY_MESSAGES_RE.test(text);
  // Evidence, for adapters elsewhere, that the project resends a growing history: a server-side tool
  // loop or conversation (a chat UI component alone does not show what its server call sends).
  facts.history = !UI_FILE_RE.test(relPath) && (toolLoop || conversation);
  // What such a file sends as its fixed prefix, for an adapter that only passes it on.
  if (facts.history) facts.prefix = { ...prefixParts(text, relPath, python, consts), turns: turnsOf(text), windowed: windowedHistory(text), toolLoop };
  if (!ANTHROPIC_RE.test(text)) return facts;
  const fetchCall = /api\.anthropic\.com/.test(text) && /\bfetch\(/.exec(text);
  // A call written inside a template string (a code sample in a blog post, a generated file) is text.
  const callRe = new RegExp(ANTHROPIC_CALL_RE.source, "g");
  let call = null;
  // In Python, a call named in a docstring or a comment is prose.
  const live = python ? blankComments(text, true).replace(/"""[\s\S]*?"""|'''[\s\S]*?'''/g, (s) => s.replace(/[^\n]/g, " ")) : text;
  for (let m, n = 0; (m = callRe.exec(live)) !== null && n++ < 50; ) if (!insideTemplateText(live, m.index)) { call = m; break; }
  call = call || fetchCall;
  if (!call) return facts;
  // A browser fetch with no key cannot reach the API at all.
  if ((call === fetchCall || /^api\.anthropic\.com/.test(call[0])) && !/x-api-key|api[_-]?key|anthropic_api/i.test(text)) return facts;
  if (ASKS_USER_KEY_RE.test(text)) return facts;
  // A messages array passed in by the caller (a generic adapter) counts only when the project elsewhere
  // keeps a growing history (ai.history in scanPromptCache): a single-prompt adapter repeats nothing.
  const loop = toolLoop ? "tool loop" : conversation ? "conversation" : PASSED_MESSAGES_RE.test(text) || HISTORY_RE.test(text) ? "adapter" : null;
  if (!loop) return facts;
  // An "adapter" whose own call builds a fresh messages list in place ([{ role: "user", ... }], no
  // spread of earlier turns) sends one prompt: the messages types it names belong to something else.
  if (loop === "adapter") {
    const open = live.indexOf("(", call.index);
    const args = open >= 0 ? live.slice(open, open + Math.min(spanLength(live, open), 4000)) : "";
    const sent = /\bmessages\s*[:=]\s*\[/.exec(args);
    if (sent && !/^\[[^\]]*\.\.\./.test(args.slice(sent.index + sent[0].length - 1, sent.index + sent[0].length - 1 + spanLength(args, sent.index + sent[0].length - 1)))) return facts;
  }
  facts.anthropic = {
    line: lineCounter(text)(call.index),
    loop,
    ...prefixParts(text, relPath, python, consts),
    turns: turnsOf(text),
    windowed: windowedHistory(text),
    conversation,
    minTokens: minCacheTokens(text),
  };
  return facts;
}

/** Adds one file's prompt cache facts to the project's. */
export function addPromptCacheFacts(ai, file, cache) {
  if (cache.anthropic) ai.cacheCalls.push({ file, ...cache.anthropic });
  if (cache.consts && ai.cacheConsts.length < 2000) ai.cacheConsts.push(cache.consts);
  if (cache.prefix && ai.cachePrefixes.length < 500) ai.cachePrefixes.push({ file, ...cache.prefix });
  if (cache.promptFile && ai.promptFiles.length < 5000) ai.promptFiles.push(cache.promptFile);
  for (const k of ["cached", "agentSdk", "history", "gateway", "ownerKey", "userKey"]) ai[k] ||= cache[k];
}

const sameModule = (mod, key) => mod.module === key || mod.module.endsWith("/" + key);

/** Chars of a named prompt, tool or tool list, with the names it is put together from followed through imports. */
function namedChars(ai, module, name, seen) {
  const id = `${module}:${name}`;
  if (seen.has(id) || seen.size > 200) return 0;
  seen.add(id);
  for (const mod of ai.cacheConsts) {
    if (!sameModule(mod, module)) continue;
    const c = mod.consts.find((x) => x.name === name);
    if (c) {
      const sum = (c.refs || []).reduce((n, r) => n + namedChars(ai, mod.module, r, seen), 0);
      return c.chars + sum + Math.max(0, ...(c.oneOf || []).map((r) => namedChars(ai, mod.module, r, seen)));
    }
    const link = mod.links.find((l) => l.names.includes(name));
    if (link) return namedChars(ai, link.key, name, seen);
  }
  return 0;
}

/** Chars of the fixed prefix a call or loop file sends, with imported constants and prompt files resolved. */
function resolvePrefix(p, ai) {
  if (!p) return { system: 0, tools: 0 };
  let { system, tools } = p;
  const add = (kind, chars) => { if (kind === "tools") tools = Math.max(tools, chars); else system = Math.max(system, chars); };
  for (const c of p.composed || []) {
    const seen = new Set();
    add(c.kind, c.chars + c.refs.reduce((n, r) => {
      const imp = p.links.find((i) => i.names.includes(r));
      return n + namedChars(ai, imp ? imp.key : p.module, r, seen);
    }, 0));
  }
  for (const imp of p.imports || []) {
    for (const mod of ai.cacheConsts || []) {
      if (!sameModule(mod, imp.key)) continue;
      for (const c of mod.consts) {
        if (c.kind === "tool" || (!imp.names.includes("*") && !imp.names.includes(c.name))) continue;
        add(c.kind, namedChars(ai, mod.module, c.name, new Set()));
      }
    }
  }
  for (const base of p.reads || []) {
    const f = (ai.promptFiles || []).find((x) => x.base === base);
    if (f) system = Math.max(system, f.chars);
  }
  return { system, tools };
}

/**
 * One finding per project: an Anthropic tool loop or conversation that resends a fixed prefix (system
 * prompt, tools and static context) of at least the model's smallest cacheable size, with no cache
 * breakpoint anywhere in the project and no Claude Agent SDK (which caches by itself).
 *
 * The prefix is estimated from the code: the fixed opening of the longest prompt literal, the largest
 * tool list, prompt constants imported from other files and prompt files read by name (about 4
 * characters a token). An adapter that only passes on what its caller sends is measured by the
 * callers' prefix. A conversation that keeps its whole history (no sliding window) also resends every
 * earlier turn, so its prefix grows past the minimum within a few turns. Hand-labelled precision and
 * the misses that set these lines: ops/reports/precision-fresh2 (labels of 9 Dec 2026).
 */
function scanPromptCache(ai, findings) {
  if (ai.cached || ai.agentSdk || ai.gateway) return;
  // Users bring their own key and nothing reads one of the app's own: the saving is not the owner's.
  if (ai.userKey && !ai.ownerKey) return;
  // An adapter resends a growing prefix only where the project keeps a history elsewhere; its prefix is
  // the largest one those files send.
  const callers = (ai.cachePrefixes || []).map((p) => ({ ...p, ...resolvePrefix(p, ai) }));
  const best = callers.reduce((a, b) => (b.system + b.tools > a.system + a.tools ? b : a), { system: 0, tools: 0, turns: 0, windowed: true, toolLoop: false });
  const judged = [];
  for (const c of ai.cacheCalls || []) {
    let own = resolvePrefix(c, ai);
    let { loop, turns, windowed } = c;
    if (loop === "adapter") {
      if (!ai.history) continue;
      loop = best.toolLoop ? "tool loop" : "conversation";
      if (best.system + best.tools > own.system + own.tools) own = { system: best.system, tools: best.tools };
      turns = turns || best.turns;
      windowed = windowed && best.windowed;
    }
    const tokens = Math.round((own.system + own.tools) / CHARS_PER_TOKEN);
    // A conversation that keeps every turn: the history itself becomes a long, growing prefix.
    const growing = (loop === "conversation" || c.conversation) && !windowed;
    // A fixed prefix that barely reaches the minimum, resent a handful of times, saves little, and the
    // estimate is rough: it has to be at least one and a half times the model's minimum, or the history
    // has to keep growing on top of a prefix of half the minimum or more.
    // In a tool loop every step's result stays in the messages, so the cached part grows from the first step.
    const large = tokens >= (loop === "tool loop" && !windowed ? 1 : 1.5) * c.minTokens;
    if (!large && !(growing && tokens >= c.minTokens / 2)) continue;
    judged.push({ ...c, loop, tokens, turns: turns || DEFAULT_TURNS, capped: Boolean(turns), growing });
  }
  if (!judged.length) return;
  const first = judged.reduce((a, b) => (b.tokens > a.tokens ? b : a));
  const pct = Math.round(cacheSavings(first.turns) * 100);
  const turnsText = first.capped ? `up to ${first.turns} calls per task (the cap in the code)` : `about ${first.turns} calls per task (no cap in the code; an assumption)`;
  const shape = `a ${first.loop} that resends a fixed prefix of about ${first.tokens.toLocaleString("en-US")} tokens (system prompt, tools and static context)${first.growing ? " plus its whole history" : ""} on ${turnsText}`;
  findings.push({
    file: first.file,
    ruleId: "ai-spend.no-prompt-cache",
    title: "Anthropic calls resend the same prompt without prompt caching",
    severity: "medium",
    line: first.line,
    value: `Anthropic call with ${shape}; no cache_control anywhere in the project; estimated saving about ${pct}% of that prefix's input cost`,
    why: `Overpaid: every call pays the full input price again for about ${first.tokens.toLocaleString("en-US")} tokens Anthropic has already seen${first.growing ? ", plus every earlier turn of the conversation" : ""}. Nothing in the project sets cache_control, so none of it is ever read from the cache. A cache read costs about 10% of the normal input price and the first write about 125%, so over ${first.turns} calls caching cuts the cost of that prefix by about ${pct}%. The prefix size is estimated from the code (about 4 characters a token); text added per call (the user's message, tool results) is not cached the first time it is sent, so the saving on the whole input bill is lower when that part is large.`,
    fix: `Fix: add cache_control: {type: "ephemeral"} to the last block that stays the same between calls: the last system block (tools come before it, so they are cached too) and, in a conversation or tool loop, the last message of each request, so the next call reads all earlier turns from the cache. Keep earlier messages unchanged between calls; editing or trimming them breaks the cache. If steps can be more than 5 minutes apart (a person replying, a slow tool), use the 1 hour cache, cache_control: {type: "ephemeral", ttl: "1h"}: the 5 minute cache would expire between steps and you would pay the cache write again for nothing. Prove it: make the same call twice within a minute. The second response's usage.cache_read_input_tokens is above 0.`,
    confidence: "needs_review",
  });
}

/**
 * The AI routes of the project: handlers that call a model themselves, and handlers that call a helper
 * module (imported by name) that calls the model with the app's key.
 */
function aiRoutes(entries) {
  const routes = entries.filter((e) => !e.kind);
  const helpers = entries.filter((e) => e.kind === "helper");
  // Guards: shared modules that check the user or limit the rate, and model helpers that do so themselves.
  const guards = entries.filter((e) => e.kind === "guard" || (e.kind === "helper" && e.auth));
  // A guard the route calls (imported by name from a module whose function checks the user or the rate).
  const guarded = (e, kind) =>
    guards.some((g) => (e.imports || []).some((i) => (g.module === i.key || g.module.endsWith("/" + i.key)) && i.names.some((n) => i.lines && i.lines[n] && g[kind].includes(n))));
  const withGuards = (e) => ({ ...e, authenticated: e.authenticated || guarded(e, "auth"), rateLimited: e.rateLimited || guarded(e, "limit") });
  if (!helpers.length) return routes.map(withGuards);
  for (const e of entries) {
    if (e.kind !== "importer") continue;
    let line = e.line;
    const h = helpers.find((h) =>
      e.imports.some((i) => {
        if (h.module !== i.key && !h.module.endsWith("/" + i.key)) return false;
        const n = i.names.find((n) => n === "*" || h.exports.includes(n));
        if (n && i.lines && i.lines[n]) line = i.lines[n];
        return Boolean(n);
      }),
    );
    if (h) routes.push({ ...e, kind: undefined, provider: h.provider, via: h.file, line, idempotent: Boolean(e.alreadyDone && e.alreadyDone < line) });
  }
  return routes.map(withGuards).sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
}

/**
 * Project-level AI spend findings from the per-file facts. A route is bounded by a rate limit or a
 * usage cap in its own handler, by a limiter that covers every route, or by a signed provider webhook
 * (callers cannot drive its volume). Each check reports the routes nothing bounds.
 */
function scanAiSpend(ai, findings) {
  if (!ai) return;
  scanPromptCache(ai, findings);
  const entries = ai.entries || [];
  // A server that listens only on 127.0.0.1, with nothing that deploys it, is a local tool: nobody else
  // can reach its routes.
  const localOnly = entries.some((e) => e.bind === "local") && !entries.some((e) => e.bind === "public" || e.kind === "deploy");
  if (localOnly) return;
  const imported = ai.importKeys || new Set();
  const isImported = (mod) => {
    if (imported.has(mod)) return true;
    for (const k of imported) if (k && mod.endsWith("/" + k)) return true;
    return false;
  };
  const authedMount = (mod) => (ai.authedMounts || []).some((k) => k && (mod === k || mod.endsWith("/" + k)));
  const all = aiRoutes(entries)
    // A handler file that no framework serves by its path and that nothing imports is dead code.
    .filter((e) => e.served !== false || !e.module || isImported(e.module))
    .map((e) => (e.authenticated || !(middlewareGuards(ai.middlewares || [], e.file) || (e.module && authedMount(e.module)) || (e.dispatched && ai.importers && ai.gates?.size && dispatchedBehindGate(e.module, ai))) ? e : { ...e, authenticated: true }));
  // Routes no caller can drive (signed webhooks) and routes a global limiter covers are bounded.
  const open = all.filter((e) => !e.signed && !ai.rateLimit);
  for (const e of open) {
    if (e.authenticated || e.rateLimited || e.capped || e.idempotent) continue;
    const { provider, line } = e;
    findings.push({
      file: e.file,
      ruleId: "ai-spend.unauthenticated-route",
      title: `AI route calls ${provider} with your key and checks no user`,
      severity: "high",
      line,
      value: `${provider} call in a request handler with no sign-in check${e.via ? ` (through ${e.via})` : ""}`,
      why: `Leak: anyone who finds this URL can call ${provider} through your server, as often as they like. You pay the bill. Nothing here ties a call to a signed-in user or limits the rate, so spend cannot be traced or stopped per user. A check in shared middleware would not show up here.`,
      fix: `Fix: check the session first and return 401 before any model call. Then record each call on the server: user id, model, and the token counts from the provider's response. Prove it: a request without a session gets 401 and never reaches ${provider}. For this key, the provider's usage report (OpenAI /v1/organization/usage/completions or Anthropic /v1/organizations/usage_report/messages, by API key) matches your usage table.`,
      confidence: "needs_review",
    });
  }
  const unlimited = open.filter((e) => !e.rateLimited && !e.capped && !e.operator && !e.idempotent);
  if (!unlimited.length) return;
  const first = unlimited[0];
  const providers = [...new Set(unlimited.map((e) => e.provider))].join(", ");
  const routes = `${unlimited.length} AI route${unlimited.length > 1 ? "s" : ""} (${providers})`;
  {
    findings.push({
      file: first.file,
      ruleId: "ai-spend.no-rate-limit",
      title: "AI routes have no rate limit",
      severity: "medium",
      line: first.line,
      value: `${routes} with no rate limit or usage cap in the handler, and no limiter that covers every route`,
      why: `Leak: nothing here limits how fast a caller can hit your AI routes. One script, one stuck retry loop or one abusive user can run up the ${providers} bill as fast as the provider allows. Limits set only in a hosting dashboard or gateway would not show up here.`,
      fix: "Fix: put a per-user and per-IP rate limit in front of every AI route (for example a sliding window in Redis or your database). Return 429 before the model call. Prove it: a burst past the limit gets 429 and never reaches the provider. The provider's usage report for that minute stays flat while your app logs the rejected requests.",
      confidence: "needs_review",
    });
  }
  if (!ai.cap) {
    findings.push({
      file: first.file,
      ruleId: "ai-spend.no-usage-cap",
      title: "AI routes have no per-user usage cap",
      severity: "medium",
      line: first.line,
      value: `${routes}; no credit, quota or usage limit found anywhere in the project`,
      why: `Leak: no user has a ceiling on AI usage. Your most active (or abusive) user decides the ${providers} bill, and your own records hold no number to check that bill against.`,
      fix: "Fix: keep a server-side usage table with one row per request id: user, model, and the input and output tokens from the provider response. Check a daily or monthly cap per user before the model call, in the same database transaction that reserves the usage. Prove it: a user over the cap gets 402 or 429 with no provider call. Your usage table per day matches the provider's usage report for the same keys within 1%.",
      confidence: "needs_review",
    });
  }
}

// ---- Env files -----------------------------------------------------------------------------------
const baseOf = (rel) => rel.split("/").pop();
export function isEnvFile(rel) {
  const base = baseOf(rel);
  return /^\.env(\.[A-Za-z0-9_-]+)*$/.test(base) && !/\.(example|sample|template|dist|defaults?)$/i.test(base);
}

const SECRETISH_NAME_RE = /SECRET|PASSWORD|PASSWD|PRIVATE|SERVICE_ROLE|TOKEN|API_?KEY|ACCESS_KEY|CREDENTIAL|_KEY$/;
// A comment in an env file saying the values are not real ("# Fake values only", "# dummy keys").
const ENV_FAKE_NOTE_RE = /^[^\S\n]*#.*\b(?:(?:fake|dummy|placeholder|example|sample|test)\s+(?:values?|data|keys?|credentials|secrets)|not\s+real\s+(?:values?|keys?|secrets))\b/im;
const PLACEHOLDER_VALUE_RE = /^(?:your|xxx|change_?me|todo|example|placeholder|<|\.\.\.|\$\{)|your[-_]/i;

/**
 * Parse KEY=value lines. Returns { real: number of real values, secretNames: [names],
 * liveSecretNames: [names] }. liveSecretNames leaves out values that only look like a secret: a
 * truncated prefix ("sk-..."), a synthetic or test value, or a database URL with local dev credentials.
 */
export function readEnv(text) {
  let real = 0;
  const secretNames = [];
  const liveSecretNames = [];
  for (const raw of text.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(raw);
    if (!m) continue;
    const name = m[1];
    // A quoted value ends at its closing quote; an unquoted one at a ` #` comment.
    const raw2 = m[2].trim();
    const quoted = /^(["'])(.*?)\1(?:\s+#.*)?$/.exec(raw2);
    const value = quoted ? quoted[2] : raw2.split(/\s#/, 1)[0].trimEnd();
    if (!value || PLACEHOLDER_VALUE_RE.test(value)) continue;
    real++;
    const upper = name.toUpperCase();
    const credsInUrl = /:\/\/[^\s:@/]+:[^\s@/]+@/.test(value);
    if (credsInUrl || (SECRETISH_NAME_RE.test(upper) && !PUBLIC_BY_DESIGN_RE.test(upper))) {
      secretNames.push(name);
      // A host with no dot (localhost, a docker compose service name) is not reachable from the internet.
      const localDb = credsInUrl && /@(?:[A-Za-z0-9_-]+|127\.0\.0\.1|0\.0\.0\.0|host\.docker\.internal)(?:[:/]|$)/i.test(value);
      // Lowercase words joined by - or _ ("provide-real-secret", "local-dev-only-change-me") are a
      // placeholder sentence: real keys and generated passwords carry digits or mixed case.
      const wordy = /^[a-z]+(?:[-_][a-z]+)+$/.test(value);
      // The fixed keys every local `supabase start` prints (issuer supabase-demo) are published, not secret.
      const demoJwt = /^eyJ/.test(value) && decodeJwtPayload(value)?.iss === "supabase-demo";
      if (!localDb && !wordy && !demoJwt && value.length >= 8 && !/\.{2,}|…/.test(value) && !looksSynthetic(value)) liveSecretNames.push(name);
    }
  }
  return { real, secretNames, liveSecretNames };
}

/**
 * Decide what an env file is, from git facts ({ tracked: true | false | null, ignored }):
 * "tracked"   git tracks it (committed or staged)
 * "local"     not tracked and ignored, or ignored with no git data: an ordinary local env file
 * "unignored" a repo is present, the file is not tracked, and nothing ignores it
 * "unknown"   no git data and nothing ignores it
 */
export function envStatus({ tracked, ignored }) {
  if (tracked === true) return "tracked";
  if (ignored) return "local";
  return tracked === false ? "unignored" : "unknown";
}

// A quoted identifier can hold any character but a quote ("chat-sessions"), so it is read whole.
const SQL_ID = String.raw`((?:(?:"[^"\n]+"|\w+)\.)?(?:"[^"\n]+"|\w+))`;
export const SQL_STMT_RE = new RegExp(
  [
    String.raw`\b(create|alter)\s+policy\s+("[^"]*"|\S+)\s+on\s+${SQL_ID}([^;]*)`, // 1 verb, 2 policy, 3 table, 4 rest
    String.raw`\bdrop\s+policy\s+(?:if\s+exists\s+)?("[^"]*"|\S+)\s+on\s+${SQL_ID}`, // 5 policy, 6 table
    String.raw`\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?${SQL_ID}`, // 7 table
    String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${SQL_ID}\s+(?:enable|force)\s+row\s+level\s+security`, // 8 table
    String.raw`\bdrop\s+table\s+(?:if\s+exists\s+)?${SQL_ID}`, // 9 table
  ].join("|"),
  "gi",
);
// Files that describe test data or the way back out of a migration, not the live schema.
// Folders whose name says the migrations in them are retired (migrations_archive, legacy_sql,
// deprecated), and hidden tool folders (.claude, .github, .cursor), which hold vendored tools, not the
// app's database.
const SQL_NOT_SCHEMA_RE =
  /(^|\/)(tests?|rollbacks?|seeds?|docs?|archived?|old|backups?|examples?)\/|(^|\/)[^/]*(?:archive|deprecated|legacy|obsolete|backup)[^/]*\/|(^|\/)\.[^/]+\/|\.down\.sql$|(^|\/)seed\.sql$/i;
// A schema dump made for reading, not running. The Supabase dashboard's export starts with "WARNING:
// This schema is for context only and is not meant to be run."
const SQL_CONTEXT_ONLY_RE = /\bnot\s+meant\s+to\s+be\s+run\b|\bfor\s+context\s+only\b/i;
// Dynamic SQL in a loop: `execute format('alter table %I enable row level security', t)`.
const SQL_DYNAMIC_RLS_RE = /'[^'\n]*enable\s+row\s+level\s+security[^'\n]*'/i;
// The same loop over the catalog rather than a list of names.
const SQL_CATALOG_LOOP_RE = /\b(?:pg_tables|pg_policies|information_schema\.tables|pg_class)\b/i;
// Row-level security switched on for every new table by the database itself: Supabase's
// rls_auto_enable() event-trigger function (the dashboard setting), or a DDL event trigger of the
// project's own whose function enables RLS on what was just created.
const SQL_AUTO_RLS_RE = /\brls_auto_enable\b/i;
const SQL_EVENT_TRIGGER_RE = /\bcreate\s+(?:or\s+replace\s+)?event\s+trigger\b|\bpg_event_trigger_ddl_commands\s*\(/i;
// `format('drop policy if exists "public read" on %I', t)`: 1 the policy name, or %I for any.
// 2 the table: a placeholder (%I, filled from a list or the catalog) or one table named in the string.
const SQL_DYNAMIC_DROP_POLICY_RE = /'[^'\n]*\bdrop\s+policy\s+(?:if\s+exists\s+)?("[^"\n]*"|[\w%]+)\s+on\s+(?:"?\w+"?\.)?(%[IsL]|"?\w+"?)/gi;
/** Table-like names written as string literals in a file ('orders', 'chat_messages'), lower case. */
function quotedNames(code) {
  const out = new Set();
  for (const m of code.matchAll(/'([A-Za-z_][A-Za-z0-9_]{0,62})'/g)) out.add(m[1].toLowerCase());
  return [...out];
}
// Prisma and Drizzle migrations: the app reaches these tables through its own server-side ORM.
const ORM_MIGRATION_RE = /(^|\/)(?:prisma|drizzle)\/(?:migrations\/)?/i;
/**
 * The role list of a policy: what follows `to`, up to `using`, `with` or the end of the statement.
 * Returns null when there is no list Caelo can read. A plain scan: the lazy regex this replaces
 * re-read the statement from every `to` and every space, so one long statement took minutes.
 */
function policyRoles(rest) {
  const to = /\bto\s+/gi;
  while (to.exec(rest) !== null) {
    const start = to.lastIndex;
    let end = start;
    while (end < rest.length && /[a-z_,\s"]/i.test(rest[end])) end++;
    const run = rest.slice(start, end);
    const stop = run.search(/\s(?:using|with)\b/i);
    if (stop > 0) return run.slice(0, stop);
    if (stop === -1 && end === rest.length && run) return run;
    // Something that is not a role name ends this list early. Any later `to` inside the same run
    // would end at the same place, so move past it.
    to.lastIndex = end;
  }
  return null;
}

// Roles a Supabase client can act as. A `true` policy for any other role (service_role, an ingest
// role a server logs in as) grants nothing to a visitor holding the anon key.
const CLIENT_ROLE_RE = /^(?:public|anon|authenticated)$/;
// Insert-only forms that are public on purpose: anyone may add a row, nobody may read them back.
const PUBLIC_FORM_TABLE_RE = /feedback|registration|download|contact|reservation|booking|waitlist|wait_list|newsletter|subscriber|signup|sign_up|inquir|enquir|survey|submission|lead|rsvp|report|vote|click|complaint|ticket|dsar|(?:^|_)events?$/;
// Write-only intake from visitors who have not signed in: browser CSP violation reports, page-view and
// visitor analytics, site-search logs, and a purchase or checkout request made before login.
const INTAKE_TABLE_RE = /csp|violation|page_?views?|visitor|analytics|search_(?:logs?|queries|history)|(?:purchase|checkout|quote)_?requests?/;
// Columns that make a table private: contact details, credentials, money and health data. A token is a
// column named for one (access_token, token); token counts and limits (input_tokens, token_limit) are not.
const SENSITIVE_COLUMN_RE =
  /\b\w*(?:e_?mail|phone|mobile|address|street|postcode|zip_?code|secret|password|passwd|api_?key|payment|card_|iban|ssn|social_security|date_of_birth|birth_?date|dob|salary|diagnos|medical|ip_address|stripe_customer)\w*\b|\b\w*token\b/;
// Column names that match SENSITIVE_COLUMN_RE but hold nothing private.
const NOT_SENSITIVE_COLUMN_RE =
  /\b(?:visible|show|hide|hidden|is|enable|enabled)_(?:on_)?mobile\w*\b|\bmobile_(?:view|layout|image|img|banner|only|menu|order|position|visible|enabled|first)\w*\b|\b\w*payment_(?:date|status|type|terms|due\w*|day)\b|\b\w*per_token\b/g;
// A column linking a row to a person.
const PERSON_COLUMN_RE =
  /\b(?:user_id|owner_id|profile_id|patient\w*|customer_id|account_id|member_id|created_by|client_id|employee_id|person_id|first_name|last_name|full_name|date_of_birth|birth_?date|dob)\b|\be_?mail\b|\bphone\b/;
// Tables of places, whose address column is public information.
const PLACE_TABLE_RE = /sites?$|venues?$|stores?$|shops?$|places?$|restaurants?$|branch|offices?$|locations?$|stations?$|clinics?$|schools?$|churche?s?$|parishes$|affiliates?$|events?$/;
// Tables that only keep the project awake or record that a job ran.
const HEARTBEAT_TABLE_RE = /^(?:keep_?alive|heartbeats?|health_?checks?|pings?)$/;
// A column tying a row to one user.
const OWNER_COLUMN_RE = /\b(?:user_id|owner_id|profile_id|patient_id|customer_id|account_id|member_id|created_by)\b/;
// Table names for content that is public on purpose: posts, reference and lookup data, counters.
const PUBLIC_TABLE_RE =
  /^public_|_public$|posts?$|comments?$|reactions?$|likes?$|votes?$|follow|reviews?$|ratings?$|categor|tags?$|^tag_|stats$|_stats|lookup|_types?$|definitions?$|keep_alive|versions?$|announcement|faqs?$|^pages?$|articles?$|products?$|prices?$|plans?$|features?$|locations?$|countr|regions?$|languages?$|achievement|gamification|leaderboard|catalog|templates?$|reads$|views$/;

/**
 * Whether a table that every role can read holds private data, judged from its name and columns.
 * `signedIn`: only signed-in users can read it. Then an owner column alone does not make the table
 * private (a directory of display names, a members list); sensitive columns or a sensitive name do.
 */
function privateTable(name, cols, signedIn = false) {
  if (/^public_|_public$/.test(name)) return false;
  // The address of a venue, a shop or a polling site is public on purpose; a person's is not.
  if (cols && PLACE_TABLE_RE.test(name)) cols = cols.replace(/\b\w*(?:address|street|postcode|zip_?code)\w*\b/g, "");
  if (cols) {
    // Columns that only sound sensitive: a display flag for phones (visible_mobile), the date or status
    // of a payment, a price per token.
    cols = cols.replace(NOT_SENSITIVE_COLUMN_RE, "");
    // A diagnosis or medical column is health data only when a row is about a person; in a table that
    // links no person it is reference or study content.
    if (!PERSON_COLUMN_RE.test(cols)) cols = cols.replace(/\b\w*(?:diagnos|medical)\w*\b/g, "");
  }
  if (cols && SENSITIVE_COLUMN_RE.test(cols)) return true;
  if (PUBLIC_TABLE_RE.test(name)) return false;
  if (cols) {
    if (!signedIn && OWNER_COLUMN_RE.test(cols)) return true;
    // A health or medical name with no person in its columns is system health (worker_health_scores).
    if (/medical|health/.test(name) && !/patient/.test(name)) return PERSON_COLUMN_RE.test(cols);
    return /patient|payment|invoice|order|message|calls?$|secret|credential|token/.test(name);
  }
  return /patient|medical|health|payment|invoice|order|message|call|document|secret|credential|token|setting/.test(name);
}

const policyKey = (table, policy) => `${sqlName(table)}|${policy.replace(/"/g, "").toLowerCase()}`;
const listNames = (names, max) => names.slice(0, max).join(", ") + (names.length > max ? `, +${names.length - max} more` : "");

/**
 * Replay order inside a migrations folder. Migration tools apply files by their version number
 * (`20260101120000_x.sql`, `128_x.sql`). A file without one (`combined_123_134.sql`,
 * `catchup_062_to_086.sql`) is a bundle pasted by hand into the SQL editor when the newest migration
 * it holds was current, so it sits after that number and before any later migration, which can still
 * drop or rewrite what it created. Path order would put it after every numbered file. Files outside a
 * migrations folder keep their path order, and each folder keeps the slots its files had.
 */
function migrationOrder(sqlFiles) {
  const dirOf = (p) => p.slice(0, p.lastIndexOf("/") + 1);
  const groups = new Map();
  sqlFiles.forEach((f, i) => {
    const dir = dirOf(f.relPath);
    if (!/(^|\/)migrations\/$/i.test(dir)) return;
    if (!groups.has(dir)) groups.set(dir, []);
    groups.get(dir).push(i);
  });
  const out = sqlFiles.slice();
  for (const slots of groups.values()) {
    const keyed = slots.map((i) => {
      const base = sqlFiles[i].relPath.slice(dirOf(sqlFiles[i].relPath).length);
      const lead = /^(\d+)/.exec(base);
      const nums = base.match(/\d+/g);
      // A bundle with no number at all (schema.sql) keeps its place after the numbered files.
      const version = lead ? Number(lead[1]) : nums ? Math.max(...nums.map(Number)) : Infinity;
      return { f: sqlFiles[i], version, bundle: lead ? 0 : 1, base };
    });
    // Only reorder when the folder really numbers its migrations.
    if (!keyed.some((k) => !k.bundle)) continue;
    keyed.sort((a, b) => a.version - b.version || a.bundle - b.bundle || (a.base < b.base ? -1 : a.base > b.base ? 1 : 0));
    slots.forEach((slot, n) => (out[slot] = keyed[n].f));
  }
  return out;
}

/**
 * SQL checks. Migrations are replayed in version order, so a policy that a later migration drops or
 * rewrites, or a table that gets row-level security three files later, is judged on its final state.
 */
function scanSql(files, ctx, findings) {
  let sqlFiles = files.filter((f) => f.text && /\.sql$/i.test(f.relPath) && !SQL_NOT_SCHEMA_RE.test(f.relPath) && !SQL_CONTEXT_ONLY_RE.test(f.text.slice(0, 600)));
  // Row-level security switched on anywhere in the project counts, in any file order: a root-level
  // rls.sql read before the file that creates the table, or a loop in a later migration over a list of
  // table names ('orders', 'messages') that runs `execute format('alter table %I enable row level
  // security', t)`. The author applied those by hand or in that order; path order does not show it.
  const rlsAnywhere = new Set();
  // The database enables RLS on every table it creates (an event trigger). That is live state, so it
  // covers tables from any migration, in any file order.
  let rlsAuto = false;
  for (const f of sqlFiles) {
    const code = sqlCode(f.text);
    SQL_STMT_RE.lastIndex = 0;
    let m;
    while ((m = SQL_STMT_RE.exec(code)) !== null) if (m[8]) rlsAnywhere.add(sqlName(m[8]));
    if (SQL_DYNAMIC_RLS_RE.test(code)) for (const n of quotedNames(code)) rlsAnywhere.add(n);
    if (SQL_AUTO_RLS_RE.test(code) || (SQL_EVENT_TRIGGER_RE.test(code) && /enable\s+row\s+level\s+security/i.test(code))) rlsAuto = true;
  }
  // When the project has a supabase/ folder, that is the schema Supabase serves. Other .sql files
  // (a Cloudflare D1 worker, a Neon export) are different databases with different rules.
  const inSupabaseDir = sqlFiles.filter((f) => /(^|\/)supabase\//.test(f.relPath));
  if (inSupabaseDir.length) sqlFiles = inSupabaseDir;
  // The Supabase CLI applies the migrations of the supabase/ folder that holds config.toml. When the
  // project has one, a supabase/ folder elsewhere without its own config.toml (a copy inside one app
  // of a monorepo) is not what gets applied.
  const linked = (ctx.workspace?.supabaseDirs || []).filter((d) => !SQL_NOT_SCHEMA_RE.test(`${d}/`) && !TEST_PATH_RE.test(`${d}/`));
  if (linked.length) {
    const applied = sqlFiles.filter((f) => linked.some((d) => f.relPath.startsWith(d ? `${d}/` : "")));
    if (applied.length) sqlFiles = applied;
  }
  // In a monorepo, SQL in a nested package outside the root workspaces (an old copy of the app kept in
  // a subfolder) is not what the project deploys, as long as the root or a workspace has its own schema.
  if (ctx.workspace?.globs?.length) {
    const inWorkspace = sqlFiles.filter((f) => !outsideWorkspaces(f.relPath, ctx.workspace));
    if (inWorkspace.length) sqlFiles = inWorkspace;
  }
  sqlFiles = migrationOrder(sqlFiles);

  const tables = new Map(); // name -> { file, line, rls }
  const columns = new Map(); // name -> the column list of its create table, lower case
  const policies = new Map(); // "table|policy" -> { file, line, table, cmd, roles }
  const keysByTable = new Map(); // table -> Set of keys in `policies`, so dropping a table is one lookup
  const inPublic = (raw) => !raw.includes(".") || /^"?public"?\./i.test(raw);

  for (const f of sqlFiles) {
    const code = sqlCode(f.text);
    const lineOf = lineCounter(code);
    SQL_STMT_RE.lastIndex = 0;
    let m;
    while ((m = SQL_STMT_RE.exec(code)) !== null) {
      if (m[1]) {
        const key = policyKey(m[3], m[2]);
        const rest = m[4];
        const prev = policies.get(key);
        const cmd = (/\bfor\s+(all|select|insert|update|delete)\b/i.exec(rest)?.[1] || prev?.cmd || "all").toLowerCase();
        // USING picks the rows a role may touch; WITH CHECK validates the new row. A policy is only
        // wide open when the clause that applies to its command is literally true and the other
        // clause does not narrow it. Restrictive policies can only narrow access, never grant it.
        const usingTrue = /\busing\s*\(\s*true\s*\)/i.test(rest);
        const checkTrue = /\bwith\s+check\s*\(\s*true\s*\)/i.test(rest);
        const hasUsing = /\busing\s*\(/i.test(rest);
        const hasCheck = /\bwith\s+check\s*\(/i.test(rest);
        const open =
          !/\bas\s+restrictive\b/i.test(rest) &&
          (cmd === "insert"
            ? checkTrue
            : cmd === "select" || cmd === "delete"
              ? usingTrue
              : cmd === "update"
                // An update policy with no USING clause adds no row qual, so Postgres lets it update
                // no existing row: WITH CHECK (true) alone grants nothing.
                ? usingTrue && (checkTrue || !hasCheck)
                : (usingTrue || checkTrue) && (usingTrue || !hasUsing) && (checkTrue || !hasCheck));
        if (!open) {
          // A rewrite with a real condition replaces whatever was there; a bare rename does not.
          if (m[1].toLowerCase() === "create" || hasUsing || hasCheck) policies.delete(key);
          continue;
        }
        const roles = (policyRoles(rest) || prev?.roles || "public")
          .replace(/["\s]/g, "")
          .toLowerCase();
        const table = sqlName(m[3]);
        policies.set(key, { file: f.relPath, line: lineOf(m.index), table, cmd, roles });
        if (!keysByTable.has(table)) keysByTable.set(table, new Set());
        keysByTable.get(table).add(key);
      } else if (m[5]) {
        policies.delete(policyKey(m[6], m[5]));
      } else if (m[7]) {
        // Only the public schema is served by the Supabase API.
        const name = sqlName(m[7]);
        if (inPublic(m[7]) && !tables.has(name)) tables.set(name, { file: f.relPath, line: lineOf(m.index), rls: false });
        const open = SQL_STMT_RE.lastIndex + (/^\s*/.exec(code.slice(SQL_STMT_RE.lastIndex, SQL_STMT_RE.lastIndex + 200))?.[0].length || 0);
        if (code[open] === "(" && !columns.has(name)) columns.set(name, code.slice(open, open + Math.min(spanLength(code, open), 20000)).toLowerCase());
      } else if (m[8]) {
        const t = tables.get(sqlName(m[8]));
        if (t) t.rls = true;
      } else if (m[9]) {
        const name = sqlName(m[9]);
        tables.delete(name);
        for (const key of keysByTable.get(name) || []) policies.delete(key);
        keysByTable.delete(name);
      }
    }
    // RLS turned on by a loop (execute format('alter table %I enable row level security', t)) covers
    // the tables this file creates; Caelo cannot read the loop's list, so it trusts it.
    // A loop over the catalog (`select tablename from pg_tables ...`) covers every table so far.
    if (SQL_DYNAMIC_RLS_RE.test(code)) for (const t of tables.values()) if (t.file === f.relPath || SQL_CATALOG_LOOP_RE.test(code)) t.rls = true;
    // A loop that drops policies (`execute format('drop policy if exists "public read" on %I', t)`)
    // over a list of table names, or over pg_policies, retires those policies before new ones replace them.
    SQL_DYNAMIC_DROP_POLICY_RE.lastIndex = 0;
    let d;
    while ((d = SQL_DYNAMIC_DROP_POLICY_RE.exec(code)) !== null) {
      const anyPolicy = /^%[IsL]$/i.test(d[1]);
      const literal = !/^%[IsL]$/i.test(d[2]);
      // `for p in select policyname from pg_policies where tablename = 'x' and cmd = 'INSERT'` drops
      // only that table's policies for that command.
      const cmd = literal && SQL_CATALOG_LOOP_RE.test(code) ? /\bcmd\s*=\s*'(\w+)'/i.exec(code)?.[1].toLowerCase() : null;
      const names = literal ? [sqlName(d[2])] : SQL_CATALOG_LOOP_RE.test(code) ? [...keysByTable.keys()] : quotedNames(code);
      for (const n of names) {
        if (anyPolicy) for (const key of keysByTable.get(n) || []) {
          if (!cmd || policies.get(key)?.cmd === cmd) policies.delete(key);
        }
        else policies.delete(policyKey(n, d[1]));
      }
    }
  }
  for (const [name, t] of tables) if (rlsAuto || rlsAnywhere.has(name)) t.rls = true;

  // Policies only matter where Supabase serves the tables: plain Postgres (Neon through Drizzle, a
  // self-hosted database) has no anon role reaching them. `auth.uid()` alone is not enough: schemas
  // ported off Supabase keep it. The anon and authenticated roles and storage.objects exist only there.
  const supabaseDb = ctx.supabase || ctx.supabaseUses || sqlFiles.some((f) => /\bto\s+(?:anon|authenticated)\b|\bstorage\.objects\b/i.test(f.text));
  // Supabase used only from a server: the project has a Supabase client, but no anon or publishable key
  // reaches a browser or app. A `true` policy for the default role then grants nothing to a visitor,
  // who never holds a key. A policy written `to anon` or `to authenticated` says a client holds one
  // (an app kept in another repository), so it still counts.
  const serverOnly = ctx.supabaseUses && !ctx.supabaseBrowser;

  // Tables some client role can read in full, after every migration.
  const openReadTables = new Set();
  for (const p of policies.values()) if ((p.cmd === "select" || p.cmd === "all") && p.roles.split(",").some((r) => CLIENT_ROLE_RE.test(r))) openReadTables.add(p.table);
  const reads = [];
  for (const p of policies.values()) {
    // service_role bypasses RLS anyway, so a `true` policy scoped to it grants nothing new.
    // So does a policy only for a custom role (an ingest role a server logs in as).
    if (!supabaseDb || !p.roles.split(",").some((r) => CLIENT_ROLE_RE.test(r))) continue;
    if (serverOnly && !p.roles.split(",").some((r) => r === "anon" || r === "authenticated")) continue;
    if (p.cmd === "select") {
      const signedIn = p.roles.split(",").every((r) => r === "authenticated");
      if (privateTable(p.table, columns.get(p.table), signedIn)) reads.push(p);
      continue;
    }
    const insert = p.cmd === "insert";
    if (insert && PUBLIC_FORM_TABLE_RE.test(p.table)) continue;
    // Intake a browser posts to before anyone signs in (CSP reports, visitor analytics, search logs, a
    // checkout request): open insert is the point, as long as no client role can read the rows back.
    if (insert && INTAKE_TABLE_RE.test(p.table) && !openReadTables.has(p.table)) continue;
    findings.push({
      file: p.file,
      ruleId: "supabase.permissive-policy",
      title: insert ? "RLS policy lets the role insert any row" : `RLS policy lets the role ${p.cmd === "all" ? "read and write" : p.cmd} every row`,
      severity: insert ? "medium" : "high",
      line: p.line,
      value: `${p.table}: for ${p.cmd} to ${p.roles}, condition is (true)`,
      why: insert
        ? `Any "${p.roles}" client can insert rows into ${p.table} with whatever values it likes. That is fine for something like a public contact form and a problem for anything else.`
        : `The condition is literally true, so any "${p.roles}" client can ${p.cmd === "all" ? "read, change and delete" : p.cmd} every row in ${p.table}, not only its own.`,
      fix: "Scope the policy to the signed-in user, e.g. `using (auth.uid() = user_id)` and the same in `with check`.",
      confidence: "needs_review",
    });
  }
  if (reads.length) {
    reads.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
    const tablesRead = [...new Set(reads.map((p) => p.table))];
    findings.push({
      file: reads[0].file,
      ruleId: "supabase.public-read-policy",
      title: `RLS policies let the role read every row of ${tablesRead.length} table${tablesRead.length > 1 ? "s" : ""}`,
      severity: "low",
      line: reads[0].line,
      value: `select using (true) on: ${listNames(tablesRead, 12)}`,
      why: "Reading every row is right for public content (posts, products) and wrong for per-user data (profiles, orders, messages). Caelo cannot tell which these are.",
      fix: "For per-user tables, scope the select policy, e.g. `using (auth.uid() = user_id)`.",
      confidence: "needs_review",
    });
  }

  // Tables that never get `enable row level security`. Only where the anon key reaches them: the project
  // creates a Supabase client with the anon or publishable key in code a browser or app runs, or
  // ships that key in a public env variable. Plain Postgres, MySQL or SQLite schemas, and Supabase
  // used only from a server with the service key, are not exposed through a public API.
  if (!ctx.supabaseBrowser) return;
  const byFile = new Map();
  for (const [name, t] of tables) {
    if (t.rls || ORM_MIGRATION_RE.test(t.file)) continue;
    // A keep-alive or heartbeat table (one timestamp row that stops the free tier pausing) holds no
    // data anyone could misuse, unless its columns say otherwise.
    const cols = columns.get(name);
    if (HEARTBEAT_TABLE_RE.test(name) && !(cols && (SENSITIVE_COLUMN_RE.test(cols) || OWNER_COLUMN_RE.test(cols)))) continue;
    if (!byFile.has(t.file)) byFile.set(t.file, { line: t.line, names: [] });
    byFile.get(t.file).names.push(name);
  }
  for (const [file, { line, names }] of byFile) {
    findings.push({
      file,
      ruleId: "supabase.rls-not-enabled",
      title: names.length > 1 ? `${names.length} tables created without row-level security` : "Table created without row-level security",
      severity: "high",
      line,
      value: `no \`enable row level security\` for: ${listNames(names, 8)}`,
      why: "No SQL file in this project turns on row-level security for these tables. In Supabase, a public-schema table with RLS off can be read and written by anyone holding the anon key. RLS switched on by hand in the dashboard would not show up here.",
      fix: "Add `alter table <name> enable row level security;` plus policies that scope rows to their owner, then confirm the live state in the Supabase dashboard.",
      confidence: "needs_review",
    });
  }
}

// ---- Supabase reachability -----------------------------------------------------------------------
const SUPABASE_LIB_RE = /@supabase\/(?:supabase-js|ssr|auth-helpers|postgrest-js)|from\s+supabase\s+import|import\s+supabase\b|supabase_flutter|supabase-swift|io\.github\.jan\.supabase|Supabase\.initialize|SupabaseClient\(|\bsupabase\.createClient\(/;
const SUPABASE_CLIENT_RE = /\bcreate(?:Browser|Server)?Client\s*[(<]|Supabase\.initialize|SupabaseClient\(|create_client\(/;
// The anon or publishable key, read from a browser-public variable or named as such in client code.
const SUPABASE_PUBLIC_KEY_RE =
  /(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_|PUBLIC_)SUPABASE_(?:ANON|PUBLISHABLE|(?:API_)?KEY\b)\w*|\bsupabase_?anon_?key\b|\banonKey\b|sb_publishable_|SUPABASE_ANON_KEY|SUPABASE_PUBLISHABLE_KEY/i;
const PUBLIC_ANON_VAR_RE = /(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_|PUBLIC_)SUPABASE_(?:ANON|PUBLISHABLE|(?:API_)?KEY\b)/;
const CLIENT_SIDE_FILE_RE = /\.(?:[cm]?[jt]sx?|vue|svelte|astro|html?|dart|swift|kt)$/i;

/**
 * What one file says about Supabase: `uses`, the project talks to Supabase; `browser`, the anon or
 * publishable key reaches a browser or app (a client created with it in client-side code, or the key
 * behind a public prefix in an env file), so every public-schema table without RLS is open to anyone.
 */
export function supabaseFacts(relPath, text) {
  // envBrowser: an env file declares the anon key under a browser-public prefix. It counts (in scan.js)
  // only when code in the project also uses a Supabase client, so an unused template line is not enough.
  const facts = { uses: false, browser: false, envBrowser: false };
  if (TEST_PATH_RE.test(relPath) || PROSE_RE.test(relPath)) return facts;
  const base = relPath.split("/").pop();
  if (/^\.env/.test(base)) {
    facts.envBrowser = PUBLIC_ANON_VAR_RE.test(text) && /^[^\S\n]*(?:export\s+)?\w*SUPABASE_(?:ANON|PUBLISHABLE|(?:API_)?KEY\b)\w*\s*=/m.test(text);
    return facts;
  }
  facts.uses = SUPABASE_LIB_RE.test(text) || (base === "config.toml" && /(?:^|\/)supabase\//.test(relPath));
  // A helper module (lib/supabase/client.ts) reaches the app only if something imports it. scan.js
  // keeps its import key and decides once every file is read (supabaseReach).
  facts.code = facts.uses && base !== "package.json" && base !== "config.toml";
  if (facts.uses && HELPER_MODULE_RE.test(relPath) && !ENTRY_MODULE_RE.test(relPath) && /^[^\S\n]*export\b|\bmodule\.exports\b|\bexports\.\w/m.test(text)) facts.key = moduleKey(relPath);
  // A module that imports server-only code (`import 'server-only'`) never runs in a browser.
  if (!facts.uses || !CLIENT_SIDE_FILE_RE.test(relPath) || SERVER_FILE_RE.test(relPath) || SERVER_IMPORT_RE.test(text)) return facts;
  facts.client = true;
  // A module that builds both an anon client from a browser-public variable and an admin client still
  // exports the anon one to the app.
  const service = /SERVICE_ROLE|service_?role_?key|SUPABASE_SECRET/i.test(text);
  facts.browser = SUPABASE_CLIENT_RE.test(text) && SUPABASE_PUBLIC_KEY_RE.test(text) && (!service || PUBLIC_ANON_VAR_RE.test(text));
  // Precision round 4: a module that builds its client from the service-role key and never names the
  // anon or publishable key is an admin client. It cannot carry the anon key into a bundle, so a
  // public env line for that key does not make it a browser client.
  facts.admin = service && !SUPABASE_PUBLIC_KEY_RE.test(text);
  return facts;
}

// ---- Project structure: imports and workspaces ----------------------------------------------------
// Precision round 2 (9 Dec 2026): a browser Supabase client that nothing imports, beside a server one
// that API routes do import, ships no key; and SQL in a nested copy of the app outside the package
// workspaces is not the schema the project deploys.
const HELPER_MODULE_RE = /\.(?:[cm]?[jt]sx?)$/i;
// Files a framework loads itself (pages, layouts, entry points), so no import is needed to run them.
const ENTRY_MODULE_RE =
  /(?:^|\/)(?:app|pages|src\/app|src\/pages|routes|src\/routes)\/|(?:^|\/)(?:page|layout|template|_app|_document|main|index|App|entry[\w.-]*)\.[cm]?[jt]sx?$/;
const IMPORTER_FILE_RE = /\.(?:[cm]?[jt]sx?|vue|svelte|astro|mdx)$/i;
export const IMPORT_SPEC_RE = /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s+|\brequire\s*\(\s*)['"]([^'"\n]{1,300})['"]/g;

/**
 * Record what a file imports into `into` ({ resolved: Set, tails: Set }): relative imports resolved
 * against the file, and alias or base-url imports ('@/lib/supabase/client') as path tails.
 */
export function collectImports(relPath, text, into) {
  if (!IMPORTER_FILE_RE.test(relPath)) return;
  const dir = relPath.includes("/") ? relPath.slice(0, relPath.lastIndexOf("/")) : "";
  for (const m of text.matchAll(IMPORT_SPEC_RE)) {
    const spec = m[1].replace(/\?.*$/, "").replace(/\.(?:[cm]?[jt]sx?)$/i, "");
    if (into.external && !spec.startsWith(".")) { into.external.add(spec); continue; }
    if (into.bases) into.bases.add(spec.split("/").pop());
    if (spec.startsWith(".")) {
      const parts = [];
      for (const p of `${dir}/${spec}`.split("/")) {
        if (!p || p === ".") continue;
        if (p === "..") parts.pop();
        else parts.push(p);
      }
      into.resolved.add(parts.join("/"));
      into.resolved.add(parts.join("/").replace(/\/index$/, ""));
    } else addTail(spec, into);
  }
}
function addTail(spec, into) {
  const tail = spec.replace(/^(?:[@~#]|\$\w*)\//, "").replace(/^@[\w.-]+\//, "");
  if (tail) into.tails.add(tail);
}

/** Package names a package.json declares: its own, and the ones it installs. */
export function packageNames(text) {
  try {
    const pkg = JSON.parse(text);
    return { own: typeof pkg.name === "string" ? pkg.name : null, installed: ["dependencies", "devDependencies", "peerDependencies"].flatMap((k) => Object.keys(pkg[k] || {})) };
  } catch {
    return { own: null, installed: [] };
  }
}
/**
 * Settle the non-relative imports collected in `into.external`: `import OpenAI from "openai"` names the
 * installed package, not a local lib/openai.ts. Anything that is not an installed package (an alias, a
 * base-url path, a package of this repository) may be a local module.
 */
export function settleExternals(into, installed, own) {
  for (const spec of into.external) {
    const name = spec.split("/").slice(0, spec.startsWith("@") ? 2 : 1).join("/");
    if (installed.has(name) && !own.has(name)) continue;
    into.bases.add(spec.split("/").pop());
    addTail(spec, into);
  }
}

/** Whether a module key is imported by any file whose imports were collected. */
export function isImported(key, imports) {
  if (imports.resolved.has(key) || imports.resolved.has(`${key}/index`)) return true;
  const parts = key.split("/");
  for (let i = 0; i < parts.length; i++) if (imports.tails.has(parts.slice(i).join("/"))) return true;
  return false;
}

/** A file whose imports can pull a module into a browser bundle: not tests, server routes or server modules. */
export function clientImporter(relPath, text) {
  return !TEST_PATH_RE.test(relPath) && !SERVER_FILE_RE.test(relPath) && !/\.cjs$/i.test(relPath) && !ARCHIVE_PATH_RE.test(relPath) && !SERVER_IMPORT_RE.test(text);
}
// Archived, backup and legacy copies of code that no build includes.
const ARCHIVE_PATH_RE = /(?:^|\/)(?:archive|archived|archives|backup|backups|deprecated|legacy)(?:[-_][^/]*)?\//i;
// Files a framework or an HTML page loads by itself, so nothing needs to import them.
const BROWSER_ENTRY_RE =
  /(?:^|\/)app\/(?:.*\/)?(?:page|layout|template|default|loading|error|not-found|global-error)\.[cm]?[jt]sx?$|(?:^|\/)(?:src\/)?pages\/|(?:^|\/)routes\/|\+(?:page|layout|error)(?:\.server)?\.(?:[jt]s|svelte)$|(?:^|\/)(?:main|index|app|_app|_document|entry[\w.-]*|root|client|bootstrap)\.[cm]?[jt]sx?$|\.(?:html?|vue|svelte|astro|dart|mdx)$|\.config\.[cm]?[jt]s$|(?:^|\/)public\//i;

/**
 * Whether a module with a browser.public-secret-name finding is never pulled into a browser bundle: not
 * an entry, and no client file imports it (dead code, or a helper only server routes import). Only
 * judged when client files import local modules at all; with no import graph Caelo cannot tell.
 */
export function browserModuleUnreached(relPath, clientImports) {
  if (!clientImports.resolved.size || BROWSER_ENTRY_RE.test(relPath)) return false;
  // A module whose file name any client import names (through a package alias the graph cannot
  // resolve, or a package's own index) may be bundled: keep it.
  const key = moduleKey(relPath);
  if (clientImports.bases?.has(key.split("/").pop())) return false;
  return !isImported(key, clientImports);
}

/**
 * Whether the anon key reaches a browser, from the per-file facts of every Supabase file
 * ({ key?, client, browser }) and the project's imports. A helper module counts only when something
 * imports it, but only once the project shows it imports its Supabase modules at all: a lone helper
 * with no importer in view (a partial checkout, a snippet) is still trusted.
 */
export function supabaseReach(modules, imports, envBrowser, importers = null) {
  const graph = modules.some((m) => m.key && isImported(m.key, imports));
  const live = modules.filter((m) => !m.key || !graph || isImported(m.key, imports));
  // Precision round 4: a helper module that only server code imports, directly or through other
  // helpers (an API route imports a repository that imports lib/supabase/client.ts), never reaches a
  // bundle, whatever key it reads.
  const shipped = (m) => !(m.key && importers && serverOnlyModule(m.key, importers));
  if (live.some((m) => m.browser && shipped(m))) return true;
  // The anon key in a public env variable ships with any client-side Supabase code. When every piece of
  // Supabase code in view runs on a server (`import 'server-only'`, API routes), it ships with none,
  // and an admin client built from the service-role key never carries it.
  return envBrowser && modules.length > 0 && (live.some((m) => m.client && !m.admin && shipped(m)) || !modules.some((m) => m.code));
}

/**
 * The imports of one file, for the importer index: relative imports resolved against the file and
 * alias imports as path tails, as collectImports records them.
 */
export function fileImports(relPath, text) {
  const into = { resolved: new Set(), tails: new Set() };
  collectImports(relPath, text, into);
  return { resolved: [...into.resolved], tails: [...into.tails] };
}

/**
 * An index from imported module to importing files. `edges`: [{ rel, server, resolved, tails }], one per
 * file that imports anything; `server` marks code that never runs in a browser (see clientImporter).
 */
export function importerIndex(edges) {
  const byResolved = new Map();
  const byTail = new Map();
  const add = (map, k, i) => (map.has(k) ? map.get(k).push(i) : map.set(k, [i]));
  const bases = new Set();
  edges.forEach((e, i) => {
    for (const r of e.resolved) add(byResolved, r, i);
    for (const t of e.tails) add(byTail, t, i);
    for (const x of [...e.resolved, ...e.tails]) bases.add(x.split("/").pop());
  });
  return { edges, byResolved, byTail, bases };
}

export function importersOf(key, idx) {
  const out = new Set([...(idx.byResolved.get(key) || []), ...(idx.byResolved.get(`${key}/index`) || [])]);
  const parts = key.split("/");
  for (let i = 0; i < parts.length; i++) for (const j of idx.byTail.get(parts.slice(i).join("/")) || []) out.add(j);
  return [...out].map((j) => idx.edges[j]).filter((e) => moduleKey(e.rel) !== key);
}

/**
 * Whether a module is imported, and only by server code: every importer is a server file (an API route,
 * a script, a module importing 'server-only'), or a file that is itself imported only by server code
 * (a barrel index.ts between a route and a repository), or dead (a helper nothing imports). A module
 * nobody imports is not, nor one that a page, a component or a browser entry pulls in.
 */
export function serverOnlyModule(key, idx, seen = new Set()) {
  if (seen.has(key)) return true; // a cycle: the other importers decide
  seen.add(key);
  const importers = importersOf(key, idx);
  if (!importers.length) return false;
  for (const e of importers) {
    if (e.server) continue;
    // Any other importer must itself be imported only by server code, or be dead.
    if (!serverOnlyModule(moduleKey(e.rel), idx, seen)) {
      // An importer nobody imports is where a bundle starts when it is a page, a component (.tsx, .vue)
      // or a browser entry (main.ts). A plain .ts or .js helper nobody imports is dead code, unless
      // some import names its file through a path the index cannot resolve.
      if (importersOf(moduleKey(e.rel), idx).length) return false;
      if (BROWSER_ENTRY_RE.test(e.rel) || !/\.[cm]?[jt]s$/i.test(e.rel) || idx.bases.has(moduleKey(e.rel).split("/").pop())) return false;
    }
  }
  return true;
}

/** The root workspace globs from package.json ("workspaces") or pnpm-workspace.yaml, or null. */
export function workspaceGlobs(relPath, text) {
  if (relPath === "package.json") {
    try {
      const w = JSON.parse(text).workspaces;
      const list = Array.isArray(w) ? w : Array.isArray(w?.packages) ? w.packages : null;
      return list ? list.filter((g) => typeof g === "string") : null;
    } catch {
      return null;
    }
  }
  if (relPath === "pnpm-workspace.yaml") {
    const block = /^packages\s*:\s*\n((?:[ \t]*(?:-[^\n]*|#[^\n]*)?\n)*)/m.exec(text.replace(/\r/g, "") + "\n");
    if (!block) return null;
    return [...block[1].matchAll(/^[ \t]*-\s*['"]?([^'"\n#]+?)['"]?\s*(?:#.*)?$/gm)].map((m) => m[1]);
  }
  return null;
}

const globRe = (g) =>
  new RegExp("^" + g.replace(/\/+$/, "").replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*\*/g, "\u0000").replace(/\*/g, "[^/]*").replace(/\u0000/g, ".*") + "$");

/**
 * True when a file sits in a nested package (a folder with its own package.json) that the root
 * workspaces do not include: a stale copy of the app, not part of what the monorepo builds.
 */
function outsideWorkspaces(relPath, workspace) {
  const res = (workspace.globs || []).filter((g) => !g.startsWith("!")).map(globRe);
  let owner = "";
  for (const d of workspace.packageDirs || []) if (d && relPath.startsWith(`${d}/`) && d.length > owner.length) owner = d;
  if (!owner) return false;
  // The package, or any package above it, is a workspace member.
  const parts = owner.split("/");
  for (let i = 1; i <= parts.length; i++) if (res.some((re) => re.test(parts.slice(0, i).join("/")))) return false;
  return true;
}

/** Project-level checks: env files, and SQL policies and tables judged on their final state. */
export function scanProject(files, ctx = {}) {
  // files: [{ relPath, text|null }], ctx.env: Map relPath -> status (see envStatus)
  const findings = [];
  const notes = [];
  const env = ctx.env || new Map();

  const local = [];
  const publicTracked = [];
  for (const f of files) {
    const status = env.get(f.relPath);
    if (!status || !f.text) continue;
    const { real, secretNames, liveSecretNames } = readEnv(f.text);
    if (!real) continue;
    // With no git data, a file is worth a finding only when it holds a value that looks like a live
    // secret. Placeholders, public config, local dev credentials and test env files are not.
    if (status === "unknown" && (!liveSecretNames.length || /\.env\.(?:test|ci)$/i.test(baseOf(f.relPath)))) continue;
    // An untracked env file in a test or fixture folder, or one whose own comments say its values are
    // fake, is test data: no running app reads it as its configuration.
    if (status !== "tracked" && status !== "local" && (TEST_PATH_RE.test(f.relPath) || TEACHING_PATH_RE.test(f.relPath) || ENV_FAKE_NOTE_RE.test(f.text))) continue;
    const base = baseOf(f.relPath);
    if (status === "local") { local.push(f.relPath); continue; }
    // Decision (recall bench, 9 Dec 2026): a tracked env file with only public-looking values (an app
    // name, a localhost URL, a port, a NEXT_PUBLIC_ setting) is not a leak. Frameworks expect files such
    // as .env.development to be committed. It becomes a note, not a finding. A key-shaped value in it is
    // still reported by the secret checks, which read every tracked env file.
    if (status === "tracked" && !secretNames.length) { publicTracked.push(f.relPath); continue; }
    const names = secretNames.slice(0, 5).join(", ") + (secretNames.length > 5 ? `, +${secretNames.length - 5} more` : "");
    if (status === "tracked") {
      findings.push({
        file: f.relPath,
        ruleId: "env.committed",
        title: secretNames.length ? "Env file with secret-looking values is tracked by git" : "Env file is tracked by git (only public-looking values found)",
        severity: secretNames.length ? "high" : "low",
        line: 1,
        value: secretNames.length ? `(${base} sets ${names})` : `(${base})`,
        why: secretNames.length
          ? "Git tracks this file, so its values are in the repository for anyone with access, and stay in history after you delete the file."
          : "Git tracks this file. The values in it look like public configuration, which some frameworks expect you to commit. Check that nothing in it is secret.",
        fix: "Remove it from the repo and its history (git rm --cached, then a history rewrite), add it to .gitignore, rotate every secret it held, and commit a .env.example with placeholders instead.",
        confidence: secretNames.length ? "confirmed" : "needs_review",
      });
    } else {
      // "unignored": a repo is here and does not track the file yet. "unknown": no git data at all.
      findings.push({
        file: f.relPath,
        ruleId: "env.not-ignored",
        title: secretNames.length ? "Env file with secret-looking values is not git-ignored" : "Env file is not git-ignored",
        severity: secretNames.length ? "high" : "low",
        line: 1,
        value: secretNames.length ? `(${base} sets ${names})` : `(${base})`,
        why:
          status === "unignored"
            ? "Git does not track this file today, but no .gitignore rule excludes it, so the next `git add .` commits it."
            : "There is no git metadata in this folder, so Caelo cannot tell whether this file is committed. No .gitignore rule excludes it, and if this folder was exported or downloaded from a repository, the file was in that repository.",
        fix: "Add `.env*` and `!.env.example` to the root .gitignore. If the file was ever committed, remove it from history and rotate every secret it held.",
        confidence: status === "unignored" ? "confirmed" : "needs_review",
      });
    }
  }
  if (publicTracked.length) {
    const shown = publicTracked.slice(0, 4).join(", ") + (publicTracked.length > 4 ? `, +${publicTracked.length - 4} more` : "");
    notes.push(`${publicTracked.length} env file${publicTracked.length > 1 ? "s" : ""} tracked by git with only public-looking values (${shown}): not flagged. Keep secrets out of ${publicTracked.length > 1 ? "them" : "it"}.`);
  }
  if (local.length) {
    const shown = local.slice(0, 4).join(", ") + (local.length > 4 ? `, +${local.length - 4} more` : "");
    notes.push(`${local.length} git-ignored env file${local.length > 1 ? "s" : ""} (${shown}): the secret values inside were not flagged, since an ignored local env file is where secrets belong.`);
  }

  scanSql(files, ctx, findings);
  scanAiSpend(ctx.ai, findings);

  return { findings, notes };
}
