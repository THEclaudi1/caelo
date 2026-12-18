// Project kind: is this code a deployed product? Reviewers mark server-risk warnings false in code that
// is not one: archived or backup copies, numbered teaching labs, talk demos, and local-only tools (a CLI
// or desktop app with no server). This module gathers a few cheap facts during the walk and decides at
// the end. It is conservative on purpose:
// - archived or backup paths silence every rule in those files except secrets (a leaked key is real anywhere);
// - a teaching or local-only project silences only the server-risk rules, and never when the project
//   carries deployment config (hosting config, a server Dockerfile, a manifest, a deploy workflow).

const SERVER_RISK = [/^ai-spend\./, /^ai-reliability\.no-timeout$/, /^supabase\./, /^firebase\./, /^idor\./, /^mcp\.http-no-auth$/, /^cors\./, /^access\./];
const NEVER_SILENCED = [/^secrets\./, /^env\./, /^browser\.public-secret-name$/];

// A folder that holds a retired copy of code. A compound name counts too (functions_archive, obsolete_20251029).
const ARCHIVE_DIR = /^(?:_*archived?s?|old|legacy|deprecated|backups?|bak)$|(?:^|[-_.])(?:archived?|obsolete|deprecated|backups?)(?:[-_.]|$)|^obsolete/i;
// Folders where a path segment is a URL, so "archive" there is a feature (an archive route), not a retired copy.
const ROUTE_DIR = /^(?:api|app|pages|routes?|functions|handlers?|controllers?|endpoints?|views?|screens?)$/i;
// A backup copy of one file: index-old-backup.ts, route.bak.ts, main_old.py, app.py.bak.
const BACKUP_FILE = /(?:^|[-_.])(?:backup|bak|old|orig)$/i;
const BACKUP_EXT = /\.(?:bak|orig|old)$/i;

/** True when the file sits in an archived or backup location, or is itself a backup copy. */
export function isArchivedPath(rel) {
  const parts = rel.split("/");
  const name = parts.pop();
  let routed = false;
  for (const seg of parts) {
    if (ROUTE_DIR.test(seg)) routed = true;
    else if (!routed && ARCHIVE_DIR.test(seg)) return true;
  }
  if (BACKUP_EXT.test(name)) return true;
  const stem = name.replace(/\.[^.]+$/, "");
  return BACKUP_FILE.test(stem) || /(?:^|[-_.])(?:bak|backup)\./i.test(name);
}

// A folder that is one step of a numbered lesson series: chatbot-v4-file-uploads, lab-03, week2, lesson_7-intro.
const LESSON_DIR = /(?:^|[-_ ])(?:v|lab|labs|lesson|week|day|module|chapter|part|step|exercise|session|unit)[-_ ]?(\d{1,3})(?:$|[-_ ])/i;
const NUMBERED_DIR = /^(\d{1,2})[-_. ][a-z]/i;

// Self-descriptions that say the repository is teaching or talk material, not a product.
const TALK = /\b(?:code|demo|examples?|slides|material)s? (?:for|from|of) (?:the|my|our|a|this) (?:conference |meetup )?(?:talk|presentation|keynote|webinar)\b|\bconference talk\b/i;
const TEACHING = [
  /\b(?:this|the) (?:repo|repository|project|code) (?:is|was) (?:part of|for|from|built for|created for|made for) (?:a|an|the|my|our) [\w -]{0,40}?\b(?:course|class|bootcamp|workshop|tutorial|training|curriculum|assignment|homework|lecture)\b/i,
  /\b(?:companion|accompanying) (?:code|repo|repository) (?:for|to) (?:the|my|our|a)\b/i,
  /\bfor (?:educational|learning|teaching|training) purposes\b/i,
  /\b(?:hands-on|step-by-step) (?:labs?|lessons?|exercises?|workshop)\b/i,
  /\b(?:course|workshop|bootcamp|training) (?:labs?|lessons?|exercises?|modules?|materials?)\b/i,
];

const DEPLOY_FILES = /(?:^|\/)(?:vercel\.json|netlify\.toml|fly\.toml|render\.ya?ml|railway\.(?:json|toml)|Procfile|app\.ya?ml|apphosting\.ya?ml|wrangler\.(?:toml|json|jsonc)|serverless\.ya?ml|amplify\.ya?ml|firebase\.json|supabase\/config\.toml|now\.json|Chart\.yaml|kustomization\.ya?ml)$/;
const SERVER_DEPS = /"(?:express|fastify|koa|hono|@hono\/node-server|next|nuxt|@nestjs\/core|@remix-run\/[\w-]+|@sveltejs\/kit|astro|socket\.io|ws|http-server|restify|@hapi\/hapi|elysia|@trpc\/server)"\s*:/;
const DESKTOP_DEPS = /"(?:electron|@tauri-apps\/api|@tauri-apps\/cli|@neutralinojs\/lib)"\s*:/;
const PY_SERVER = /\b(?:fastapi|flask|django|uvicorn|gunicorn|starlette|aiohttp|sanic|tornado|quart|litestar|streamlit|gradio)\b/i;

/** Does this file carry deployment config? Read as data: names, a few keywords. */
function deployMarker(rel, base, text) {
  if (DEPLOY_FILES.test(rel)) return true;
  if (/^Dockerfile(?:\.[\w-]+)?$|\.Dockerfile$/i.test(base)) {
    // A Dockerfile that runs a server (exposes a port or starts a web server), not one that runs a CLI.
    return /^[^\S\n]*EXPOSE\b/im.test(text) || /\b(?:uvicorn|gunicorn|hypercorn|daphne|next start|npm (?:run )?start|node server|serve\b|nginx|httpd|caddy|flask run|manage\.py runserver|streamlit run)/i.test(text);
  }
  if (/^(?:docker-)?compose(?:\.[\w-]+)?\.ya?ml$/i.test(base)) return /^[^\S\n]*build\s*:/m.test(text);
  if (/(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(rel)) {
    return /\b(?:deploy|vercel|netlify|flyctl|fly deploy|gcloud|aws-actions|azure\/webapps|wrangler|firebase|railway|heroku|docker\/build-push-action|docker push|kubectl|helm)\b/i.test(text);
  }
  if (/\.ya?ml$/i.test(base) && /^[^\S\n]*kind:\s*(?:Deployment|StatefulSet|Ingress|Service)\b/m.test(text) && /^[^\S\n]*apiVersion:/m.test(text)) return true;
  return false;
}

/** Facts collected during the walk. Only small files near the root are read for text. */
export function createProjectKind() {
  const dirs = new Map(); // parent dir -> Set of child dir names (depth <= 2)
  const deploys = []; // relPaths of deployment markers
  let readme = "";
  let pkg = null;
  let pyproject = "";

  function addDirs(rel) {
    const parts = rel.split("/");
    for (let i = 0; i < Math.min(parts.length - 1, 3); i++) {
      const parent = parts.slice(0, i).join("/");
      let set = dirs.get(parent);
      if (!set) dirs.set(parent, (set = new Set()));
      if (set.size < 500) set.add(parts[i]);
    }
  }

  return {
    add(rel, text) {
      addDirs(rel);
      const base = rel.slice(rel.lastIndexOf("/") + 1);
      if (rel.split("/").length <= 6 && deployMarker(rel, base, text)) deploys.push(rel);
      if (/^readme(?:\.\w+)?$/i.test(rel)) readme = text.slice(0, 20000);
      else if (rel === "package.json") { try { pkg = JSON.parse(text); pkg.__text = text; } catch { pkg = null; } }
      else if (rel === "pyproject.toml") pyproject = text.slice(0, 20000);
    },
    finish() {
      // Numbered lesson series: three or more sibling folders, each a numbered step.
      const series = [];
      for (const [parent, names] of dirs) {
        // A bare version folder (v1, v2, v3) is an API version, not a lesson: "v" needs a name around it.
        const lesson = [...names].filter((n) => LESSON_DIR.test(n) && !/^v\d+$/i.test(n));
        const numbered = [...names].filter((n) => NUMBERED_DIR.test(n));
        const nums = (list, re) => new Set(list.map((n) => Number(n.match(re)[1])));
        if (lesson.length >= 3 && nums(lesson, LESSON_DIR).size >= 3) for (const n of lesson) series.push(parent ? `${parent}/${n}` : n);
        else if (numbered.length >= 4 && nums(numbered, NUMBERED_DIR).size >= 4) for (const n of numbered) series.push(parent ? `${parent}/${n}` : n);
      }
      const inSeries = (rel) => series.some((s) => rel === s || rel.startsWith(`${s}/`));
      // Deployment config outside any lesson folder makes the project deployed. A lesson that teaches
      // deployment carries its own Dockerfile; that does not deploy the other lessons or the repo.
      const deployed = deploys.some((d) => !inSeries(d));

      const about = [readme, pkg && typeof pkg.description === "string" ? pkg.description : "", (pyproject.match(/^[^\S\n]*description\s*=\s*"([^"]*)"/m) || [])[1] || ""].join("\n");
      const talk = TALK.test(about);
      const teachingHits = TEACHING.filter((re) => re.test(about)).length;
      const teaching = !deployed && (talk || teachingHits >= 2);

      // Local-only tool: a package with a command (bin) or a desktop shell and no server framework anywhere in
      // its root manifest. Python: a console script and no web framework in pyproject.
      const pkgText = pkg ? pkg.__text : "";
      const nodeLocal = !!pkg && (!!pkg.bin || DESKTOP_DEPS.test(pkgText)) && !SERVER_DEPS.test(pkgText);
      const pyLocal = /^[^\S\n]*\[(?:project\.scripts|tool\.poetry\.scripts)\]/m.test(pyproject) && !PY_SERVER.test(pyproject) && !(pkg && SERVER_DEPS.test(pkgText));
      const local = !deployed && (nodeLocal || pyLocal);

      return { deployed, teaching, local, series, inSeries };
    },
  };
}

export const isServerRisk = (ruleId) => SERVER_RISK.some((re) => re.test(ruleId));

/**
 * Should this finding be dropped? kind is the result of finish().
 * Archived or backup files: every rule but secrets. Teaching or local projects: server-risk rules only.
 * A numbered lesson series silences only the files inside its lessons.
 */
export function notAProduct(f, kind) {
  if (!f.file || NEVER_SILENCED.some((re) => re.test(f.ruleId))) return false;
  if (isArchivedPath(f.file)) return true;
  if (!isServerRisk(f.ruleId) || kind.deployed) return false;
  if (kind.teaching || kind.local) return true;
  return kind.inSeries(f.file);
}
