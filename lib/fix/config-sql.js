// Row-level security: one new migration that turns it on for the tables the scanner names.
//
// The detector itself says which tables lack it and whether the new file settles them, so the two cannot
// disagree. An old migration is never edited. `if exists` keeps the migration from failing on a table
// that a function or a hand-run script was meant to create.
import { SQL_STMT_RE, TEST_PATH_RE, scanProject, sqlCode, sqlName, workspaceGlobs } from "../rules.js";
import { dirOf, eolOf, inDir, manualOnly, next, perContext } from "./config-lex.js";

// The detector names eight tables at a time, so a project with very many would cost very many passes.
const MAX_TABLES = 400;
const MAX_WORK = 20_000_000; // characters of SQL the detector may read again for one project
const RULE = "supabase.rls-not-enabled";
const ID = String.raw`((?:(?:"[^"\n]+"|\w+)\.)?(?:"[^"\n]+"|\w+))`;
const MOVED_RE = new RegExp(String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${ID}\s+(?:rename\s+to|set\s+schema)\b`, "gi");
const RESHAPED_RE = new RegExp(String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${ID}\s+(?=[^;]{0,2000}\b(?:rename|drop|alter)\b)`, "gi");
const ADDED_RE = new RegExp(String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${ID}\s+(add\b[^;]{0,4000})`, "gi");
const SEARCH_PATH_RE = /(?:^|;)\s*set\s+(?:local\s+|session\s+)?search_path\s*(?:to|=)\s*(?!["']?public\b)/i;

/** An identifier as Postgres stores it: quoted names keep their case, others fold to lower case. */
const stored = (raw) => {
  const name = raw.slice(/^(?:"[^"\n]+"|\w+)\./.exec(raw)?.[0].length || 0);
  return name.startsWith('"') ? name.slice(1, -1) : name.toLowerCase();
};
const quoted = (raw) => {
  const name = raw.slice(/^(?:"[^"\n]+"|\w+)\./.exec(raw)?.[0].length || 0);
  return name.startsWith('"') ? name : name.toLowerCase();
};

function splitColumns(list) {
  const out = [];
  let depth = 0, from = 0;
  for (let i = 0; i < list.length; i++) {
    if (list[i] === "'") { for (i++; i < list.length && list[i] !== "'"; i++); }
    else if (list[i] === "(") depth++;
    else if (list[i] === ")") depth--;
    else if (list[i] === "," && !depth) { out.push(list.slice(from, i)); from = i + 1; }
  }
  return [...out, list.slice(from)].map((c) => c.trim()).filter(Boolean);
}

/**
 * What a policy leaves open: "all" when its condition is always true, "unknown" when nothing shows that it
 * depends on who asks, null when it does or when it gives nothing away.
 */
function openness(rest) {
  if (/\bas\s{1,20}restrictive\b/i.test(rest) || /\bto\s{1,20}"?service_role"?\s{1,20}(?:using|with)\b/i.test(rest)) return null;
  if (/\(\s{0,20}(?:true|'t'|1\s{0,5}=\s{0,5}1)\s{0,20}\)/i.test(rest)) return "all";
  if (/\bor\b|\bnot\s{1,20}null\b|\btrue\b/i.test(rest)) return "unknown";
  // Every condition compares the caller's id with something.
  const parts = rest.split(/\b(?:using|with\s{1,20}check)\b/i).slice(1);
  return parts.length && parts.every((p) => /auth\.uid\(\)\s{0,5}\)?(?:\s{0,5}::\s{0,5}\w{1,20})?\s{0,5}=|=\s{0,5}\(?\s{0,5}(?:select\s{1,5})?auth\.uid\(\)/i.test(p)) ? null : "unknown";
}

/** Everything the SQL of the project says, read once. */
const readSql = perContext((ctx) => {
  const records = ctx.files().filter((f) => /\.sql$/i.test(f)).sort().map((relPath) => ({ relPath, text: ctx.read(relPath) })).filter((f) => f.text);
  const workspace = { globs: null, packageDirs: [], supabaseDirs: [] };
  for (const f of ctx.files()) {
    if (/(?:^|\/)package\.json$/.test(f)) workspace.packageDirs.push(dirOf(f));
    if (/(?:^|\/)supabase\/config\.toml$/.test(f)) workspace.supabaseDirs.push(dirOf(f));
    if (f === "package.json" || f === "pnpm-workspace.yaml") workspace.globs ||= workspaceGlobs(f, ctx.read(f) || "");
  }
  const tables = new Map(); // name -> [{ raw, file, columns, nested }]
  // table -> policy as stored -> { name, open }: what is left after every file has run, in order. DROP POLICY
  // and DROP TABLE (which takes the table's policies with it) remove entries.
  const live = new Map();
  const moved = new Set();
  const reshaped = new Set();
  const added = new Map(); // table -> names of columns that a later statement adds
  const pathSet = new Set(); // files that create tables in another schema
  let dynamicPolicies = false;
  for (const f of records) {
    const code = sqlCode(f.text);
    if (SEARCH_PATH_RE.test(code)) pathSet.add(f.relPath);
    const bodies = [...code.matchAll(/\$\w*\$/g)].map((m) => m.index);
    let marks = 0;
    SQL_STMT_RE.lastIndex = 0;
    for (let m; (m = SQL_STMT_RE.exec(code));) {
      if (m[1]) {
        const on = sqlName(m[3]);
        if (!live.has(on)) live.set(on, new Map());
        const set = live.get(on);
        const was = set.get(stored(m[2]));
        const renamed = /^\s*rename\s+to\s+("[^"]*"|\S+)/i.exec(m[4]);
        if (renamed) {
          set.delete(stored(m[2]));
          set.set(stored(renamed[1]), { name: renamed[1].slice(0, 80), open: was ? was.open : "unknown" });
        } else if (!(was && /^alter$/i.test(m[1]) && !/\b(?:using|with\s+check)\b/i.test(m[4]))) {
          // A condition too long to judge is not one that certainly restricts.
          set.set(stored(m[2]), { name: m[2].slice(0, 80), open: m[4].length > 4000 ? "unknown" : openness(m[4]) });
        }
      }
      if (m[5]) live.get(sqlName(m[6]))?.delete(stored(m[5]));
      if (m[9]) live.delete(sqlName(m[9]));
      if (!m[7]) continue;
      const name = sqlName(m[7]);
      if (tables.size > MAX_TABLES) break;
      const open = next(code, SQL_STMT_RE.lastIndex);
      let end = -1;
      // Columns matter only for a table that is created once (ownerColumn).
      if (code[open] === "(" && !tables.has(name)) {
        const stop = Math.min(code.length, open + 50_000);
        for (let i = open, depth = 0; i < stop; i++) {
          if (code[i] === "'") { for (i++; i < stop && code[i] !== "'"; i++); }
          else if (code[i] === "(") depth++;
          else if (code[i] === ")" && --depth === 0) { end = i; break; }
        }
      }
      // Inside a $$ body or a quoted string the statement may never run.
      while (marks < bodies.length && bodies[marks] < m.index) marks++;
      const nested = marks % 2 === 1 || /'[^'\n;]*$/.test(code.slice(Math.max(0, m.index - 200), m.index));
      if (!tables.has(name)) tables.set(name, []);
      tables.get(name).push({ raw: m[7], file: f.relPath, nested, columns: end === -1 ? [] : splitColumns(code.slice(open + 1, end)) });
    }
    for (const m of code.matchAll(MOVED_RE)) moved.add(sqlName(m[1]));
    for (const m of code.matchAll(RESHAPED_RE)) reshaped.add(sqlName(m[1]));
    for (const m of code.matchAll(ADDED_RE)) {
      const names = [...m[2].matchAll(/\badd\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?("[^"\n]+"|\w+)/gi)].map((c) => stored(c[1]));
      added.set(sqlName(m[1]), [...(added.get(sqlName(m[1])) || []), ...names]);
    }
    if (/'[^'\n]{0,2000}\b(?:create|alter)\s{1,20}policy\b/i.test(code)) dynamicPolicies = true;
  }
  // table -> [{ name, open }]: its surviving policies that may let too many in; empty when all restrict, and
  // no entry when it has no policy left.
  const policies = new Map();
  for (const [on, set] of live) if (set.size) policies.set(on, [...set.values()].filter((p) => p.open));
  return { records, workspace, tables, policies, moved, reshaped, added, pathSet, dynamicPolicies };
});

/** { file -> [table names] } that the detector still reports once `extra` is part of the project. */
function missing(sql, extra) {
  const files = extra ? [...sql.records, extra].sort((a, b) => (a.relPath < b.relPath ? -1 : 1)) : sql.records;
  const out = new Map();
  for (const f of scanProject(files, { supabase: true, supabaseUses: true, supabaseBrowser: true, workspace: sql.workspace }).findings)
    if (f.ruleId === RULE) out.set(f.file, f.value.slice(f.value.indexOf(" for: ") + 6).split(", ").filter((n) => !/^\+\d+ more$/.test(n)));
  return out;
}

// ---- The file name -------------------------------------------------------------------------------

function nextVersion(digits) {
  const w = digits.length;
  const d = /^(\d{4})(\d\d)(\d\d)(?:(\d\d)(\d\d)(\d\d))?$/.exec(digits);
  if (d && (w === 8 || w === 14)) {
    const at = new Date(Date.UTC(+d[1], +d[2] - 1, +d[3], +(d[4] || 0), +(d[5] || 0), +(d[6] || 0)));
    const show = (x) => x.toISOString().replace(/\D/g, "").slice(0, w);
    if (show(at) === digits) return show(new Date(+at + (w === 8 ? 86_400_000 : 1000)));
  }
  return String(BigInt(digits) + 1n).padStart(w, "0");
}

/**
 * The path of the new migration, or null when its place after the others is not certain. The version is
 * the last one plus one step, not the clock: a preview and the apply that follows must agree on the plan.
 */
function newFile(ctx, sql, dir, sources) {
  if (/(?:^|\/)supabase\/schemas(?:\/|$)/.test(dir)) return null; // declarative schema: migrations are generated from it
  const names = sql.records.filter((f) => dirOf(f.relPath) === dir).map((f) => f.relPath.slice(dir ? dir.length + 1 : 0));
  if (names.some((n) => /\.(?:up|down)\.sql$|^[VU]\d+(?:[._]\d+)*__/i.test(n))) return null; // paired or Flyway files
  const numbered = names.map((n) => ({ n, v: /^(\d+)([_-])/.exec(n) })).filter((x) => x.v);
  const base = (f) => f.slice(dir ? dir.length + 1 : 0);
  const mine = sources.filter((f) => dirOf(f) === dir).map(base);
  let name;
  if (numbered.length) {
    const last = numbered.reduce((a, b) => (BigInt(b.v[1]) > BigInt(a.v[1]) || (BigInt(b.v[1]) === BigInt(a.v[1]) && b.n > a.n) ? b : a));
    name = `${nextVersion(last.v[1])}${last.v[2]}enable_rls.sql`;
    // Tools sort by number or by text. The new file must come last either way.
    if (numbered.some((x) => x.n >= name)) return null;
  } else {
    if (!mine.length) return null;
    name = `${mine.sort().at(-1).replace(/\.sql$/i, "")}_enable_rls.sql`;
  }
  if (mine.some((n) => n >= name) || ctx.exists(inDir(dir, name))) return null;
  return inDir(dir, name);
}

/** Where the migration belongs: the folder of the table's file, or the Supabase migrations beside it. */
function targetDir(sql, file) {
  const root = /^((?:.*\/)?supabase)\//.exec(file)?.[1];
  const dir = dirOf(file);
  if (root && dir === root && sql.records.some((f) => dirOf(f.relPath) === `${root}/migrations` && /\/\d+[_-][^/]*$/.test(f.relPath))) return `${root}/migrations`;
  return dir;
}

// ---- Owner policies ------------------------------------------------------------------------------

const OWNER_NAME_RE = /^(?:user_?id|owner_?id|owner|uid|id)$/i;
// Other people also have a claim on the row, so "only the owner" may be wrong.
const SHARED_RE = /^(?:team|org|organi[sz]ation|workspace|tenant|company|group|household|family|project|room|channel|conversation|shared|is_public|public|visibility|published)(?:_?ids?|_?with|_at)?$/i;
// Not even the owner's browser should hold these: such tables are often for the server alone.
const SECRET_RE = /token|secret|passw|credential|api_?key|byok|hash|cipher|encrypt|otp/i;

const refOf = (def) => /\breferences\s+((?:(?:"[^"\n]+"|\w+)\.)?(?:"[^"\n]+"|\w+))(?:\s*\(\s*("[^"\n]+"|\w+)\s*\))?/i.exec(def);
const columnOf = (def) => /^("[^"\n]+"|\w+)\s+([\s\S]+)$/.exec(def);
const CONSTRAINT_RE = /^(?:constraint|primary\s+key|foreign\s+key|unique|check|exclude|like)\b/i;

/** "auth" when the column holds auth.users ids, "other" when it points elsewhere, null when nothing says. */
function pointsAt(sql, table, column, depth = 0) {
  const defs = sql.tables.get(table);
  if (!defs || defs.length !== 1 || depth > 3) return "other";
  for (const def of defs[0].columns) {
    const fk = /^(?:constraint\s+(?:"[^"\n]+"|\w+)\s+)?foreign\s+key\s*\(\s*("[^"\n]+"|\w+)\s*\)/i.exec(def);
    const col = !CONSTRAINT_RE.test(def) && columnOf(def);
    if (!((fk && stored(fk[1]) === column) || (col && stored(col[1]) === column))) continue;
    const ref = refOf(def);
    if (!ref) continue;
    if (/^"?auth"?\."?users"?$/i.test(ref[1])) return !ref[2] || stored(ref[2]) === "id" ? "auth" : "other";
    return pointsAt(sql, sqlName(ref[1]), ref[2] ? stored(ref[2]) : "id", depth + 1) === "auth" ? "auth" : "other";
  }
  return null;
}

/** The one column that certainly says whose row it is, or null. */
function ownerColumn(sql, name) {
  const defs = sql.tables.get(name);
  if (defs.length !== 1 || defs[0].nested || sql.reshaped.has(name)) return null;
  const cols = defs[0].columns.filter((d) => !CONSTRAINT_RE.test(d)).map(columnOf).filter(Boolean);
  const names = [...cols.map((c) => stored(c[1])), ...(sql.added.get(name) || [])];
  if (names.some((n) => SHARED_RE.test(n)) || [name, ...names].some((n) => SECRET_RE.test(n))) return null;
  const owners = cols.filter((c) => {
    const col = stored(c[1]);
    const to = pointsAt(sql, name, col);
    return to === "auth" && /^uuid\b(?!\s*\[)/i.test(c[2]); // only a foreign key proves whose id it is
  });
  return owners.length === 1 && OWNER_NAME_RE.test(stored(owners[0][1])) ? quoted(owners[0][1]) : null;
}

/** The tables that client code reads or writes: `.from("notes").insert(`. name -> set of operations. */
const clientUse = perContext((ctx) => {
  const out = new Map();
  for (const f of ctx.files()) {
    if (!/\.(?:[cm]?[jt]sx?|vue|svelte|dart)$/i.test(f) || TEST_PATH_RE.test(f) || /(?:^|\/)(?:api|server|functions|scripts?)\/|\.server\./.test(f)) continue;
    const text = ctx.read(f);
    if (!text || !text.includes("from") || /service_?role|supabase_?admin|createAdminClient|SUPABASE_SECRET/i.test(text)) continue;
    for (const m of text.matchAll(/\.from\(\s{0,20}['"`]([^'"`\n]{1,80})['"`]\s{0,20}\)\s{0,200}\.(select|insert|upsert|update|delete)\(/g)) {
      if (!out.has(m[1])) out.set(m[1], new Set());
      out.get(m[1]).add(m[2]);
    }
  }
  return out;
});
const usedBy = (ctx, sql, name) => clientUse(ctx).get(stored(sql.tables.get(name)[0].raw)) || new Set();

/**
 * The policy that lets owners read their own rows, or null. There is never one for writing: an owner who
 * may write a row may write every column of it, also the one that says what they paid for or what they may do.
 */
function readPolicy(ctx, sql, name, table, target) {
  if (sql.policies.has(name) || dirOf(sql.tables.get(name)[0].file) !== dirOf(target)) return null;
  const owner = ownerColumn(sql, name);
  if (!owner || !usedBy(ctx, sql, name).has("select")) return null; // only the server reads it, as far as the code shows
  return [`create policy "Owner can select" on ${table}`, "  for select to authenticated", `  using ((select auth.uid()) = ${owner});`];
}

// ---- The proposal --------------------------------------------------------------------------------

/** { file -> proposal }: the findings that share a migrations folder share one new file. */
const plans = perContext((ctx) => {
  const sql = readSql(ctx);
  const out = new Map();
  if (sql.tables.size > MAX_TABLES) return out;
  const size = sql.records.reduce((n, f) => n + f.text.length, 0);
  sql.passes = Math.max(3, Math.floor(MAX_WORK / (size + 1)));
  const first = missing(sql);
  const groups = new Map();
  for (const f of ctx.findings) {
    if (f.ruleId !== RULE || !first.has(f.file)) continue;
    const dir = targetDir(sql, f.file);
    if (!groups.has(dir)) groups.set(dir, new Set());
    groups.get(dir).add(f.file);
  }
  for (const [dir, files] of groups) {
    const plan = build(ctx, sql, dir, [...files].sort(), first);
    // One file with an unclear table must not cost the others their fix.
    for (const f of files) out.set(f, plan || null);
    if (!plan && files.size > 1 && files.size <= 40) {
      const good = [...files].filter((f) => build(ctx, sql, dir, [f], first));
      const rest = good.length ? build(ctx, sql, dir, good.sort(), first) : null;
      for (const f of good) out.set(f, rest);
    }
  }
  return out;
});

function build(ctx, sql, dir, files, first) {
  const target = newFile(ctx, sql, dir, files);
  if (!target) return null;
  const found = new Map(); // name -> table as written in SQL
  let left = first;
  for (let round = 0; round <= MAX_TABLES / 8 && files.some((f) => left.has(f)); round++) {
    if (--sql.passes < 0) return null;
    const was = found.size;
    for (const f of files) for (const name of left.get(f) || []) {
      const defs = sql.tables.get(name);
      if (!defs || sql.moved.has(name) || new Set(defs.map((d) => stored(d.raw))).size > 1) return null;
      // Created by a function that may run after this migration: the statement would do nothing and the finding would still go away.
      if (defs.every((d) => d.nested)) return null;
      if (sql.dynamicPolicies || sql.policies.get(name)?.length) return null;
      if (defs.some((d) => !d.raw.includes(".") && sql.pathSet.has(d.file))) return null;
      found.set(name, `public.${quoted(defs[0].raw)}`);
    }
    if (found.size === was) return null;
    left = missing(sql, { relPath: target, text: [...found.values()].map((t) => `alter table if exists ${t} enable row level security;`).join("\n") });
  }
  if (!found.size || files.some((f) => left.has(f))) return null;

  const eol = eolOf(ctx.read(files[0]));
  const lines = ["-- Row-level security for tables that were created without it.", "-- With it on, a client can reach only the rows a policy allows.", ""];
  for (const t of found.values()) lines.push(`alter table if exists ${t} enable row level security;`);
  const open = []; // no policy at all
  const readable = [];
  for (const [name, t] of found) {
    const policy = readPolicy(ctx, sql, name, t, target);
    if (policy) { lines.push("", ...policy); readable.push(name); } else if (!sql.policies.has(name)) open.push(name);
  }
  const written = readable.filter((name) => [...usedBy(ctx, sql, name)].some((op) => op !== "select"));
  const n = found.size;
  const some = (names) => names.slice(0, 12).join(", ") + (names.length > 12 ? ` and ${names.length - 12} more` : "");
  return {
    tier: "review",
    title: `Turn on row-level security for ${n} table${n > 1 ? "s" : ""}`,
    why: "Anyone with the public key can read and change these tables today" +
      (open.length ? `, and this blocks all browser and app access to ${open.length === n ? (n > 1 ? "them" : "the table") : `${open.length} of them`} until you add a policy.` : ", and this blocks everything the policies do not allow."),
    edits: [{ file: target, create: true, text: lines.join(eol) + eol }],
    secrets: [],
    manual: [
      ...(open.length ? [`Before you run it, add a policy for each table your app reads or writes with the public key. No policy yet: ${some(open)}. Server code with the service-role key is not affected.`] : []),
      ...(readable.length ? [`Check each "Owner can select" policy: signed-in users can read their own rows of ${some(readable)}, with every column.`] : []),
      ...(written.length ? [`Your app also writes to ${some(written)} with the public key, and this migration blocks that. Before you run it, write the policies that let people add, change or delete their own rows. Do not let them set columns such as role, staff, plan, price or trial end: keep those in a table that only the server writes.`] : []),
      /(?:^|\/)supabase\/migrations$/.test(dir) ? "The file changes nothing until you run it. Try it on a local or preview database, then run supabase db push." : "The file changes nothing until you run it against your database, for example in the Supabase SQL editor.",
      "Then open the Supabase dashboard and check that each table shows row-level security as enabled.",
    ],
  };
}

export function proposeRls(ctx, finding) {
  const plan = plans(ctx).get(finding.file);
  if (plan) return plan;
  const sql = readSql(ctx);
  const names = [...sql.tables].filter(([, defs]) => defs.some((d) => d.file === finding.file)).map(([name]) => name);
  const doubtful = names.flatMap((name) => (sql.policies.get(name) || []).map((p) => ({ ...p, name: `${p.name} on ${name}` })));
  if (doubtful.length || sql.dynamicPolicies) {
    const all = doubtful.filter((p) => p.open === "all");
    const shown = (all.length ? all : doubtful).slice(0, 12).map((p) => p.name).join(", ");
    return manualOnly("Check the policies, then turn on row-level security", all.length
      ? "Anyone with the public key can read and change these tables. Turning on row-level security is not enough, because an existing policy still lets everyone in."
      : "Anyone with the public key can read and change these tables. With row-level security on, an existing policy may still let everyone in.", [
      shown ? `Look at each policy here: ${shown}. Decide who should reach the rows.` : "Some policies are created by SQL that is put together while it runs. Find them and decide who should reach the rows.",
      "In a new migration that runs last, drop each policy that is too open and create it again with a real condition, for example using ((select auth.uid()) = user_id), with your own owner column. Leave a policy that is open on purpose.",
      `In the same migration, add for each table in ${finding.file} that lacks it: alter table <name> enable row level security;`,
      "Run it, then try it as two different users and without signing in.",
    ]);
  }
  return manualOnly("Turn on row-level security", "Anyone with the public key can read and change these tables, but Caelo cannot be certain of the table names or of where a new migration belongs.", [
    `Find the tables created in ${finding.file} that never get row-level security, under their current names.`,
    "In a new migration that runs last, add for each one: alter table <name> enable row level security;",
    "In the same migration add a policy for each table the app uses with the public key. Without one, all client access is blocked.",
    "Run it, then check each table in the Supabase dashboard.",
  ]);
}
