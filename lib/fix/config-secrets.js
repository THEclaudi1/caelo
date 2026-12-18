// Hardcoded keys. A key in code gets steps and never an edit. Moving it to an env file was tried and reviewed twice, and
// each time apps were found that then sent the key to visitors or no longer started: what else reads the environment
// cannot be proven from the source. Only text that nothing runs, documentation and example env files, is edited.
import { IMPORT_SPEC_RE, JWT_RE, SECRET_PATTERNS, TEST_PATH_RE, decodeJwtPayload, isEnvFile, looksPlaceholder } from "../rules.js";
import { proposeCommitted, proposeIgnore } from "./config-env.js";
import { dirOf, inDir, lexed, manualOnly, perContext, upFrom } from "./config-lex.js";

// Per provider: the usual variable name, and where the key is revoked.
const PROVIDERS = {
  "stripe-secret": ["STRIPE_SECRET_KEY", "the Stripe dashboard (Developers, API keys)"],
  "stripe-restricted": ["STRIPE_RESTRICTED_KEY", "the Stripe dashboard (Developers, API keys)"],
  openai: ["OPENAI_API_KEY", "the OpenAI dashboard (API keys)"],
  anthropic: ["ANTHROPIC_API_KEY", "the Anthropic console (API keys)"],
  "aws-akia": ["AWS_ACCESS_KEY_ID", "AWS IAM (the user's security credentials)"],
  "github-pat": ["GITHUB_TOKEN", "GitHub (Settings, Developer settings, Personal access tokens)"],
  "github-oauth": ["GITHUB_TOKEN", "GitHub (Settings, Applications)"],
  sendgrid: ["SENDGRID_API_KEY", "SendGrid (Settings, API Keys)"],
  slack: ["SLACK_TOKEN", "Slack (your app's OAuth settings)"],
  "google-api": ["GOOGLE_API_KEY", "the Google Cloud console (Credentials)"],
  "private-key": ["PRIVATE_KEY", "the service that trusts this key"],
  "supabase-secret": ["SUPABASE_SECRET_KEY", "the Supabase dashboard (Settings, API keys)"],
  "supabase-service-role": ["SUPABASE_SERVICE_ROLE_KEY", "the Supabase dashboard (Settings, API keys)"],
};
export const SECRET_RULES = [...SECRET_PATTERNS.map((p) => `secrets.${p.id}`), "secrets.supabase-service-role"];

// ---- Raw values ----------------------------------------------------------------------------------

const matches = (text, provider) => {
  if (provider === "supabase-service-role") return [...text.matchAll(JWT_RE)].filter((m) => decodeJwtPayload(m[0])?.role === "service_role");
  const p = SECRET_PATTERNS.find((x) => x.id === provider);
  return p ? [...text.matchAll(p.re)].filter((m) => provider === "private-key" || !looksPlaceholder(m[0])) : [];
};
const lineCache = perContext(() => new Map());
/** The distinct raw values of one provider on the finding's line. Findings only carry a masked form. */
function rawValues(ctx, file, provider, line) {
  const cache = lineCache(ctx);
  const k = `${provider}|${file}`;
  if (!cache.has(k)) {
    const text = ctx.read(file) ?? "";
    const byLine = new Map();
    let n = 1, at = 0;
    for (const m of matches(text, provider)) {
      for (let e; (e = text.indexOf("\n", at)) !== -1 && e < m.index; at = e + 1) n++;
      if (!byLine.has(n)) byLine.set(n, new Set());
      byLine.get(n).add(m[0]);
    }
    cache.set(k, byLine);
  }
  return [...(cache.get(k).get(line) || [])];
}

/** A whole PEM block from its header, or null when it has no end. */
function pemBlock(text, start) {
  const end = /-----END [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----/.exec(text.slice(start, start + 20_000));
  return end ? text.slice(start, start + end.index + end[0].length) : null;
}

const CODE_RE = /\.(?:[cm]?[jt]sx?|py|vue|svelte|astro|dart|go|rb|php|java|kt|swift|cs|rs)$/i;
const NAMED_RE = /(?:pass(?:word|wd|phrase)?|pwd|secret|token|key|credentials?|auth)[\w-]{0,40}["'`\]]{0,2}[ \t]{0,5}(?:=>|[:=])[ \t]{0,5}/gi;
const WORD_RE = /^(?:string|number|boolean|bool|true|false|null|undefined|none|required|optional|here|your[\w-]*)$/i;
// Masking costs time for each value, so a file with more than this is not one to edit.
const MAX_HIDDEN = 500;

const hiddenCache = perContext(() => new Map());
/** Every value in a file that a diff of it must not show, including those only in its context lines. */
function hiddenIn(ctx, rel) {
  const cache = hiddenCache(ctx);
  if (!cache.has(rel)) cache.set(rel, findHidden(rel, ctx.read(rel) ?? ""));
  return cache.get(rel);
}
function findHidden(rel, text) {
  const out = new Set();
  let end = 0; // a key header inside the last block needs no second look
  for (const id of Object.keys(PROVIDERS)) for (const m of matches(text, id)) {
    out.add(m[0]);
    if (id !== "private-key" || m.index < end) continue;
    const block = pemBlock(text, m.index) || text.slice(m.index, m.index + 20_000);
    end = m.index + block.length;
    for (const l of block.split(/\r?\n|\\n/)) if (l.length > 7 && !l.startsWith("-----")) out.add(l);
  }
  // A value after a name that says what it is. Without quotes it is a value only where the file is not code.
  const code = CODE_RE.test(rel);
  for (const m of text.matchAll(NAMED_RE)) {
    const at = m.index + m[0].length;
    const part = text.slice(at, at + 500);
    const value = /^"([^"\n]+)"|^'([^'\n]+)'|^`([^`\n]+)`/.exec(part);
    if (value) out.add(value[1] ?? value[2] ?? value[3]);
    else if (!code) {
      const line = /^[^\r\n]*/.exec(part)[0].trim().replace(/[,;|`]{1,5}$/, "");
      for (const v of [line, line.split(/[\s,;|`]/, 1)[0]]) out.add(v);
    }
  }
  for (const m of text.matchAll(/\b(?:Basic|Bearer)[ \t]{1,3}([A-Za-z0-9+/=._~-]{4,})/gi)) out.add(m[1]);
  for (const m of text.matchAll(/:\/\/[^\s:@/"'`]{0,200}:([^\s@/"'`]{1,500})@/g)) out.add(m[1]);
  if (/(?:^|\/)\.?env[^/]*$|\.env$/i.test(rel)) for (const e of envEntries(text)) out.add(e.value);
  return [...out].filter((v) => v && v.trim().length > 3 && !WORD_RE.test(v)).sort((a, b) => b.length - a.length);
}

/** NAME=value lines: { name, value, start, end } with the span of everything after the equals sign. */
function envEntries(text) {
  return [...text.matchAll(/^([ \t]*(?:export[ \t]+)?([A-Za-z_]\w*)[ \t]*=)([^\r\n]*)/gm)].map((m) => {
    const raw = m[3].trim();
    const q = /^(["'])(.*?)\1/.exec(raw);
    let cut = q ? -1 : raw.indexOf("#");
    while (cut > 0 && !/\s/.test(raw[cut - 1])) cut = raw.indexOf("#", cut + 1);
    return { name: m[2], value: q ? q[2] : (cut === -1 ? raw : raw.slice(0, cut)).trim(), start: m.index + m[1].length, end: m.index + m[0].length };
  });
}

// ---- Where the code runs -------------------------------------------------------------------------

// Packages that only work in Node. `http`, `os` and `path` are left out: bundlers ship browser versions.
const NODE_ONLY_RE = /^(?:node:(?:fs|fs\/promises|http|https|child_process|net|tls|cluster|worker_threads|readline|os)|fs|fs\/promises|child_process|net|tls|cluster|worker_threads|express|fastify|koa|@hapi\/hapi|@nestjs\/(?:core|common)|nodemailer|pg|mysql2?(?:\/promise)?|mongoose|@prisma\/client|firebase-admin(?:\/[\w-]+)?|firebase-functions(?:\/[\w\/-]+)?|dotenv(?:\/config)?|server-only|next\/headers)$/;
const BROWSER_RE = /\b(?:window|document|localStorage|sessionStorage|navigator)\s{0,20}(?:\.|\[|\?\.)|\btypeof\s{1,20}(?:window|document|navigator)\b|\bimport\.meta\.env\b/;

const EDGE_FN_RE = /^(?:.*\/)?supabase\/functions\//;

/** The packages a JS file loads: [{ spec, clause, index }]. `clause` is the text between import and from. */
function imports(lex) {
  lex.imports ??= lex.strings.flatMap((s) => {
    const before = lex.mask.slice(Math.max(0, s.start - 30), s.start);
    const how = /(?:^|[^\w$.])(from|import|require\s{0,5}\(|import\s{0,5}\()\s{0,5}$/.exec(before)?.[1];
    if (!how) return [];
    const spec = lex.text.slice(s.start + s.quote.length, s.end - s.quote.length).replace(/^(?:npm:|jsr:|https:\/\/esm\.sh\/)(@?[^@?]{1,200}).{0,200}$/, "$1");
    if (how === "import" || how.startsWith("import")) return [{ spec, clause: "", index: s.start }];
    const part = lex.mask.slice(Math.max(0, s.start - 1000), s.start);
    if (how === "from") {
      const at = Math.max(part.lastIndexOf("import"), part.lastIndexOf("export"));
      return at === -1 ? [] : [{ spec, clause: part.slice(at + 6, part.lastIndexOf("from")).trim(), index: s.start, exported: part.startsWith("export", at) }];
    }
    const held = /(?:const|let|var)\s{1,5}([\w$]{1,80}|\{[^{}]{0,800}\})\s{0,5}=\s{0,5}require\s{0,5}\(\s{0,5}$/.exec(part)?.[1];
    return [{ spec, clause: held || "", index: s.start, required: true }];
  });
  return lex.imports;
}

const packages = perContext(() => new Map());
/** The nearest package.json above a file: { dir, json, deps }. */
function packageOf(ctx, rel) {
  const cache = packages(ctx);
  const here = dirOf(rel);
  if (!cache.has(here)) cache.set(here, findPackage(ctx, rel));
  return cache.get(here);
}
function findPackage(ctx, rel) {
  for (const d of upFrom(rel)) {
    const text = ctx.read(inDir(d, "package.json"));
    if (text === null) continue;
    try {
      const json = JSON.parse(text);
      return { dir: d, json, deps: { ...json.dependencies, ...json.devDependencies, ...json.peerDependencies } };
    } catch { return { dir: d, json: {}, deps: {}, broken: true }; }
  }
  return { dir: "", json: {}, deps: {} };
}

/** Whether a JS or TS file certainly runs only on a server, from the file itself. */
function serverFile(ctx, rel) {
  const lex = lexed(ctx, rel);
  if (!lex?.ok || /\.config\.[^/]+$|(?:^|\/)(?:public|static|assets|www)\//i.test(rel)) return false;
  if (EDGE_FN_RE.test(rel)) return true;
  if (/^\s*["']use client["']/.test(lex.code) || BROWSER_RE.test(lex.mask)) return false;
  const pkg = packageOf(ctx, rel);
  const local = pkg.dir ? rel.slice(pkg.dir.length + 1) : rel;
  if (pkg.deps.next) {
    if (/^(?:src\/)?pages\/api\/.+\.[jt]s$/.test(local)) return true;
    if (/^(?:src\/)?app\/(?:.+\/)?route\.[jt]s$/.test(local) && /\bexport\s{1,20}(?:(?:async\s{1,20})?function|const)\s{1,20}(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b|\bexport\s{0,20}\{[^}]{0,500}\b(?:GET|POST)\b/.test(lex.mask)) return true;
    if (/^(?:src\/)?app\/(?:.+\/)?(?:page|layout)\.[jt]sx?$/.test(local)) return true; // a server component unless it says "use client"
    if (/^\s*["']use server["']/.test(lex.code)) return true;
  }
  if (/^(?:api|netlify\/functions)\/.+\.[cm]?[jt]s$/.test(local) && /\(\s*(?:req|request|event)\b/.test(lex.mask)) return true;
  if (/^#![^\n]{0,200}\bnode\b/.test(lex.text)) return true;
  return imports(lex).some((i) => NODE_ONLY_RE.test(i.spec) && !i.exported && !/^type\b/.test(i.clause));
}

const baseName = (rel) => {
  const parts = rel.replace(/\.[^./]+$/, "").split("/");
  return parts.at(-1) === "index" && parts.length > 1 ? parts.at(-2) : parts.at(-1);
};
/** last path segment -> files that import something with that name. Over-inclusive on purpose. */
const importers = perContext((ctx) => {
  const out = new Map();
  for (const f of ctx.files()) {
    if (!/\.(?:[cm]?[jt]sx?|vue|svelte|astro|mdx|html?)$/i.test(f) || /\.d\.ts$/.test(f) || TEST_PATH_RE.test(f)) continue;
    const text = ctx.read(f);
    if (!text) continue;
    const pkg = packageOf(ctx, f);
    const specs = [...text.matchAll(IMPORT_SPEC_RE)].map((m) => m[1]);
    for (const m of text.matchAll(/<script[^>]{1,300}src=["']([^"'?]{1,300})/gi)) specs.push("./" + m[1]);
    for (const s of specs) {
      const name = s.split("/").slice(0, s.startsWith("@") ? 2 : 1).join("/");
      if (!s.startsWith(".") && pkg.deps[name] && !/^(?:workspace:|file:|link:)/.test(pkg.deps[name])) continue;
      const parts = s.replace(/[?#].*$/, "").replace(/\.(?:[cm]?[jt]sx?)$/i, "").split("/");
      const last = parts.at(-1) === "index" ? parts.at(-2) : parts.at(-1);
      // `import "."`, `import "@"` and similar name a folder this cannot tell apart.
      const k = !last || /^(?:\.{1,2}|[@~#])$/.test(last) ? "*" : last;
      if (!out.has(k)) out.set(k, new Set());
      out.get(k).add(f);
    }
  }
  return out;
});
/** The files that may import this one. */
const importersOf = (ctx) => (rel) => [...(importers(ctx).get(baseName(rel)) || []), ...(/(?:^|\/)index\.[^/]+$/.test(rel) ? importers(ctx).get("*") || [] : [])].filter((f) => f !== rel);
/** A server file, or a module that something imports and only server code does, all the way up. */
function serverModule(ctx, rel, seen = new Set()) {
  if (seen.has(rel)) return true;
  seen.add(rel);
  const lex = lexed(ctx, rel);
  if (!lex?.ok) return false;
  if (serverFile(ctx, rel)) return true;
  if (seen.size > 200 || !/\.[cm]?[jt]s$/i.test(rel) || /\.config\.|(?:^|\/)(?:public|static|assets|www)\//i.test(rel) || /^\s*["']use client["']/.test(lex.code) || BROWSER_RE.test(lex.mask)) return false;
  const by = importersOf(ctx)(rel);
  return by.length > 0 && by.every((f) => serverModule(ctx, f, seen));
}

// The scanned project decides how many copies there are.
const MAX_COPIES = 20;

const revoke = (provider) => `Revoke the old key in ${PROVIDERS[provider][1]} and create a new one. It stays exposed, also in git history, until you do.`;

// ---- Entry points --------------------------------------------------------------------------------

const EXAMPLE_ENV_RE = /(?:^|\/)\.?env(?:\.[\w-]+)*\.(?:example|sample|template|dist|defaults?)$|(?:^|\/)\.env\.[\w.-]*(?:example|sample|template)[\w.-]*$/i;

export function proposeSecret(ctx, finding) {
  const { file, line } = finding;
  const provider = finding.ruleId.slice(8);
  const text = ctx.read(file);
  if (text === null || !PROVIDERS[provider]) return null;
  if (isEnvFile(file)) return ctx.tracked(file) === true ? proposeCommitted(ctx, finding) : proposeIgnore(ctx, finding);
  const raws = rawValues(ctx, file, provider, line);
  if (!raws.length) return null;
  return (EXAMPLE_ENV_RE.test(file) && blankExample(ctx, file, text, provider, raws)) || steps(ctx, finding, provider);
}

const MARKUP_RE = /\.(?:[jt]sx|vue|svelte|astro|html?|dart|swift|kt)$/i;
const JS_RE = /\.[cm]?[jt]s$/i;

// Files a web server hands to visitors as they are, and data or page files, which are never server code.
const SERVED_RE = /(?:^|\/)(?:public|static|assets|www|dist|build|out|_site|\.next|\.output)\//i;
const DATA_RE = /\.(?:json5?|ya?ml|toml|txt|html?|ejs|hbs|handlebars|mdx?)$/i;

// Supabase gives every edge function its own keys, and refuses a secret whose name starts with SUPABASE_
// (supabase.com/docs/guides/functions/secrets, read 11 Dec 2026).
const EDGE_KEYS = {
  "supabase-service-role": 'Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")',
  "supabase-secret": 'JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS")!).default',
};
const injected = (read) => `${read}, which Supabase sets in every edge function. Do not add it as a secret yourself: names starting with SUPABASE_ are refused`;

/** Steps for a key in code. Never a public variable: that would publish the key again. */
function steps(ctx, finding, provider) {
  const { file, line } = finding;
  const name = PROVIDERS[provider][0];
  const at = `${file}, line ${line}`;
  const pkg = packageOf(ctx, finding.file);
  const edge = !pkg.deps.next && pkg.deps["@supabase/supabase-js"];
  const where = pkg.deps.next ? "a route handler such as app/api/<name>/route.ts"
    : edge ? "a Supabase edge function (supabase functions new <name>)" : "an endpoint on your own server or a serverless function";
  const give = edge && EDGE_KEYS[provider] ? `Read the new key there with ${injected(EDGE_KEYS[provider])}.` : `Give it the new key as the server-side variable ${name}, without a public prefix.`;
  if (SERVED_RE.test(file) || DATA_RE.test(file)) {
    return manualOnly("Take this key out of a file people can read", SERVED_RE.test(file)
      ? "This file is sent to visitors as it is, so every visitor can read the key."
      : "This is a data or page file, not server code, so Caelo cannot prove that only a server reads it.", [
      revoke(provider),
      `Delete every copy of the old key from ${file}, comments included (first one: line ${line}).`,
      `Create ${where}. ${give} Let it make the request that needs the key.`,
      "Let the page fetch the data it needs from that endpoint. Never put the key in a public variable or in any file the site serves.",
      "Build and deploy again. Old builds still contain the old key, which is why it must be revoked.",
    ]);
  }
  const server = JS_RE.test(file) ? serverModule(ctx, file) : !MARKUP_RE.test(file);
  if (server) {
    const python = /\.py$/i.test(file);
    const own = EDGE_FN_RE.test(file) && EDGE_KEYS[provider];
    const read = python ? `os.environ["${name}"]` : own ? injected(own) : EDGE_FN_RE.test(file) ? `Deno.env.get("${name}")` : JS_RE.test(file) ? `process.env.${name}` : name;
    return manualOnly("Move this key out of the code", "Anyone with this code can copy the key. Caelo leaves this change to you, because it cannot prove what else in your app reads the environment.", [
      revoke(provider),
      provider === "private-key" ? `Keep the new key in a secret store or a file outside the repository, and load it where ${at} uses it.` : `Remove every copy of the old key from ${file}, comments included (first one: line ${line}), and read the new one from a server-side variable such as ${read}.`,
      ...(own ? [] : ["Set the new value in your host's settings and in a local env file that git ignores and your app loads."]),
      "Check that no page, endpoint or log shows the whole environment or the env file. The new key would be in it.",
      ...(python ? ['If a pydantic settings class reads that env file, add the variable to it or set extra="ignore". Otherwise the app stops at start.'] : []),
    ]);
  }
  return manualOnly("Move this call to a server", "Caelo cannot prove that this file stays on a server, and in browser or app code every user can read the key, whatever the variable is called.", [
    revoke(provider),
    `Create ${where}. ${give}`,
    `Move the code that uses the key (${at}) into it. Check there who is signed in and what they may do.`,
    "Let the browser call that endpoint instead, and delete the key from this file.",
    "Build and deploy again. Old builds still contain the old key, which is why it must be revoked.",
    "If this file only ever runs on a server, read the key from the environment there instead.",
  ]);
}

function blankExample(ctx, file, text, provider, raws) {
  if (raws.length > MAX_COPIES || hiddenIn(ctx, file).length > MAX_HIDDEN) return null;
  const edits = [];
  for (const raw of raws) {
    const own = envEntries(text).filter((e) => e.value === raw);
    if (!own.length || own.length !== text.split(raw).length - 1) return null;
    for (const e of own) edits.push({ file, start: e.start, end: e.end, text: "" });
  }
  return { tier: "review", title: "Remove the real key from the example env file", why: "The example file is meant to be shared, so it should name the variable without its value.", edits, secrets: hiddenIn(ctx, file), manual: [revoke(provider)] };
}

/** A key in documentation: every copy in the file becomes a placeholder. */
export function proposeDocs(ctx, finding) {
  const text = ctx.read(finding.file);
  if (text === null) return null;
  const provider = finding.provider && PROVIDERS[finding.provider] ? finding.provider : null;
  if (!provider) return null;
  const raws = rawValues(ctx, finding.file, provider, finding.line);
  if (!raws.length) return null;
  if (raws.length > MAX_COPIES || hiddenIn(ctx, finding.file).length > MAX_HIDDEN) return manualOnly("Remove the keys from the documentation", "Anyone with the repository can copy them, and this file holds too many secrets to edit safely.", [revoke(provider), `Delete every real key from ${finding.file}. The first one of this kind is on line ${finding.line}.`]);
  const spans = new Map();
  const put = (raw, name) => { for (let i = text.indexOf(raw); i !== -1; i = text.indexOf(raw, i + raw.length)) spans.set(i, { file: finding.file, start: i, end: i + raw.length, text: `YOUR_${name}` }); };
  for (const raw of raws) {
    if (provider !== "private-key") { put(raw, PROVIDERS[provider][0]); continue; }
    const block = pemBlock(text, text.indexOf(raw));
    if (!block) return manualOnly("Remove the private key from the documentation", "Anyone with the repository can copy it, and Caelo cannot see where the key ends.", [revoke(provider), `Delete the key from ${finding.file}, line ${finding.line}.`]);
    put(block, "PRIVATE_KEY");
  }
  const hidden = new Set(hiddenIn(ctx, finding.file));
  // The access key id is the harmless half. Its secret has no format of its own, only a label.
  if (provider === "aws-akia") for (const m of text.matchAll(/secret_?(?:access_?)?key["'`\s:=|]{1,6}([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])/gi)) { put(m[1], "AWS_SECRET_ACCESS_KEY"); hidden.add(m[1]); }
  return {
    tier: "review",
    title: "Replace the key in the documentation with a placeholder",
    why: "No app should read a key from here, but anyone with the repository can copy it.",
    edits: [...spans.values()].sort((a, b) => a.start - b.start),
    secrets: [...hidden],
    manual: [`If this was ever a real key: ${revoke(provider)}`],
  };
}

