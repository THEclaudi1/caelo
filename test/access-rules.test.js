// Access rules (lib/access-rules.js): an API that never checks its caller, and a signing secret with a
// fallback in the code. Every fixture is written to a temp folder at run time.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";
import { CANDIDATE_RULES, DEFAULT_RULES } from "../lib/candidate-rules.js";

delete process.env.CAELO_CANDIDATE_RULES;
const OPEN = "access.open-api";
const SIGN = "access.signing-secret-fallback";

function scan(files, candidates = [OPEN, SIGN]) {
  const dir = mkdtempSync(path.join(tmpdir(), "caelo-access-"));
  try {
    for (const [rel, body] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), body);
    }
    return scanDir(dir, { candidates }).findings;
  } finally { rmSync(dir, { recursive: true, force: true }); }
}
const ids = (files) => scan(files).filter((f) => f.ruleId.startsWith("access.")).map((f) => f.ruleId);

const DOCKER = 'FROM python:3.12\nCOPY . .\nEXPOSE 8000\nCMD ["uvicorn", "app.main:app", "--host", "0.0.0.0"]\n';
const api = (guard = "", extra = "") => `from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session
from app.db import get_db, Invoice
${extra}
app = FastAPI()

@app.get("/health")
def health():
    return {"ok": True}

@app.get("/invoices")
def list_invoices(db: Session = Depends(get_db)${guard}):
    return db.query(Invoice).all()
`;

test("both rules are candidates: off by default, on when selected", () => {
  for (const id of [OPEN, SIGN]) {
    assert.ok(CANDIDATE_RULES.includes(id));
    assert.ok(!DEFAULT_RULES.includes(id));
  }
  const off = scan({ Dockerfile: DOCKER, "app/main.py": api() }, false);
  assert.equal(off.filter((f) => f.ruleId.startsWith("access.")).length, 0);
});

test("open-api: a deployed API with no caller check that lists private records", () => {
  const hits = scan({ Dockerfile: DOCKER, "app/main.py": api() }).filter((f) => f.ruleId === OPEN);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].line, 11);
  assert.match(hits[0].why, /^Risk: /);
  assert.match(hits[0].fix, /^Fix: .*Prove it: /);
  assert.doesNotMatch(hits[0].why + hits[0].fix + hits[0].title, /[–—]/);
});

test("open-api: quiet when a caller check exists, in this file or another", () => {
  assert.deepEqual(ids({ Dockerfile: DOCKER, "app/main.py": api(", user=Depends(get_current_user)") }), []);
  assert.deepEqual(ids({ Dockerfile: DOCKER, "app/main.py": api(), "app/security.py": "from fastapi.security import HTTPBearer\nbearer = HTTPBearer()\n" }), []);
});

test("open-api: a check that is commented out is not a check", () => {
  assert.deepEqual(ids({ Dockerfile: DOCKER, "app/main.py": api("", "# from app.auth import login_required") }), [OPEN]);
});

test("open-api: quiet with no sign of deployment, and for public content", () => {
  assert.deepEqual(ids({ "app/main.py": api() }), []);
  assert.deepEqual(ids({ Dockerfile: DOCKER, "app/main.py": api().replace(/invoices/g, "products") }), []);
});

test("open-api: a Flask rebuild job open to anyone, and its guarded twin", () => {
  const flask = (check) => `from flask import Flask, jsonify, request
import chromadb
app = Flask(__name__)

@app.route("/api/reindex", methods=["POST"])
def reindex():
${check}    rebuild()
    return jsonify(ok=True)
`;
  const Procfile = "web: gunicorn app:app\n";
  assert.deepEqual(ids({ Procfile, "app.py": flask("") }), [OPEN]);
  assert.deepEqual(ids({ Procfile, "app.py": flask('    if request.headers.get("X-Admin-Key") != KEY:\n        return jsonify(error="no"), 401\n') }), []);
});

const PLACEHOLDER = ["change", "me", "in", "real", "use"].join("-");
test("signing-secret-fallback: JavaScript sign with a default, and the same app refusing to start", () => {
  const auth = (def) => `import jwt from "jsonwebtoken";\n${def}\nexport const issue = (id) => jwt.sign({ id }, JWT_SECRET);\n`;
  const hits = scan({ "src/auth.js": auth(`const JWT_SECRET = process.env.JWT_SECRET || "${PLACEHOLDER}";`) }).filter((f) => f.ruleId === SIGN);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].line, 2);
  assert.ok(!JSON.stringify(hits[0]).includes(PLACEHOLDER), "the secret itself is never printed");
  assert.deepEqual(ids({ "src/auth.js": auth('const JWT_SECRET = process.env.JWT_SECRET;\nif (!JWT_SECRET) throw new Error("JWT_SECRET is required");') }), []);
  assert.deepEqual(ids({ "src/auth.js": auth(`const JWT_SECRET = process.env.JWT_SECRET || "${PLACEHOLDER}";\nif (process.env.NODE_ENV === "production" && !process.env.JWT_SECRET) throw new Error("JWT_SECRET must be set in production");`) }), []);
});

test("signing-secret-fallback: a schema default used in another file", () => {
  const files = (tail) => ({
    "src/env.ts": `import { z } from "zod";\nexport const env = z.object({\n  JWT_SECRET: z.string()${tail},\n}).parse(process.env);\n`,
    "src/token.ts": 'import jwt from "jsonwebtoken";\nimport { env } from "./env";\nexport const check = (t: string) => jwt.verify(t, env.JWT_SECRET);\n',
  });
  assert.deepEqual(ids(files(`.default("${PLACEHOLDER}")`)), [SIGN]);
  assert.deepEqual(ids(files(".min(32)")), []);
});

test("signing-secret-fallback: Python default, and a random or guarded one", () => {
  const app = (line) => `import os, secrets\nfrom flask import Flask, session\napp = Flask(__name__)\n${line}\n\n@app.get("/me")\ndef me():\n    return session.get("uid")\n`;
  assert.deepEqual(ids({ "app.py": app(`app.secret_key = os.getenv("SECRET_KEY", "${PLACEHOLDER}")`) }), [SIGN]);
  assert.deepEqual(ids({ "app.py": app('app.secret_key = os.getenv("SECRET_KEY") or secrets.token_hex(32)') }), []);
  assert.deepEqual(ids({ "app.py": app(`SECRET_KEY = os.getenv("SECRET_KEY", "${PLACEHOLDER}")\nif SECRET_KEY == "${PLACEHOLDER}":\n    raise RuntimeError("SECRET_KEY must be set")\napp.secret_key = SECRET_KEY`) }), []);
});

test("signing-secret-fallback: another service's secret is not a signing key", () => {
  assert.deepEqual(ids({ "src/pay.js": `import jwt from "jsonwebtoken";\nconst STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET || "${PLACEHOLDER}";\nexport const v = (t, k) => jwt.verify(t, k) && STRIPE_WEBHOOK_SECRET;\n` }), []);
});

test("signing-secret-fallback: a page that only shows the setting signs nothing with it", () => {
  const show = `export const settings = () => ({ jwt_secret: process.env.AUTH_JWT_SECRET ?? "${PLACEHOLDER}" });\nexport const copy = (s) => s.jwt_secret;\n`;
  const other = 'import jwt from "jsonwebtoken";\nexport const read = (t, k) => jwt.verify(t, k);\n';
  assert.deepEqual(ids({ "src/settings.js": show, "src/other.js": other }), []);
  assert.deepEqual(ids({ "src/settings.js": show, "src/other.js": other.replace("(t, k) => jwt.verify(t, k)", "(t, s) => jwt.verify(t, s.jwt_secret)") }), [SIGN]);
});

test("open-api: a total over private records is quiet; deleting them is not", () => {
  assert.deepEqual(ids({ Dockerfile: DOCKER, "app/main.py": api().replace('"/invoices"', '"/metrics/invoices"') }), []);
  assert.deepEqual(ids({ Dockerfile: DOCKER, "app/main.py": api().replace('app.get("/invoices")', 'app.delete("/invoices/{invoice_id}")') }), [OPEN]);
});

test("open-api: quiet when compose publishes the port on this machine only", () => {
  const compose = (p) => `services:\n  api:\n    build: .\n    ports:\n      - "${p}"\n`;
  assert.deepEqual(ids({ Dockerfile: DOCKER, "docker-compose.yml": compose("127.0.0.1:8000:8000"), "app/main.py": api() }), []);
  assert.deepEqual(ids({ Dockerfile: DOCKER, "docker-compose.yml": compose("8000:8000"), "app/main.py": api() }), [OPEN]);
});

test("signing-secret-fallback: the word production inside the default is not a check", () => {
  const line = (tail) => `import jwt from "jsonwebtoken";
export const issue = (id) => jwt.sign({ id }, process.env.JWT_SECRET || ${tail});
`;
  assert.deepEqual(ids({ "src/auth.js": line('"change-this-in-production"') }), [SIGN]);
  assert.deepEqual(ids({ "src/auth.js": line("needSecret()") }), []);
});

test("signing-secret-fallback: quiet when startup collects the problem first and then stops", () => {
  const use = 'import jwt from "jsonwebtoken";\nimport { SESSION_SECRET } from "./config.js";\nexport const check = (t) => jwt.verify(t, SESSION_SECRET);\n';
  const config = (guard) => `export const SESSION_SECRET = process.env.SESSION_SECRET ?? "${PLACEHOLDER}";\n${guard}`;
  const zod = 'schema.superRefine((data, ctx) => {\n  if (!data.SESSION_SECRET) {\n    ctx.addIssue({ code: "custom", path: ["SESSION_SECRET"] });\n  }\n});\n';
  assert.deepEqual(ids({ "src/use.js": use, "src/config.js": config(zod) }), []);
  assert.deepEqual(ids({ "src/use.js": use, "src/config.js": config(zod.replaceAll("SESSION_SECRET", "PORT")) }), [SIGN]);
  const py = (names) => `import jwt\nfrom pydantic_settings import BaseSettings\n\nclass Settings(BaseSettings):\n    jwt_secret_key: str = "${PLACEHOLDER}"\n\nsettings = Settings()\n\ndef start(env):\n    weak = [n for n in (${names}) if len(getattr(settings, n)) < 32]\n    if weak and env == "production":\n        raise RuntimeError(weak)\n\ndef read(t):\n    return jwt.decode(t, settings.jwt_secret_key, algorithms=["HS256"])\n`;
  assert.deepEqual(ids({ "app.py": py('"jwt_secret_key", "other"') }), []);
  assert.deepEqual(ids({ "app.py": py('"database_url", "other"') }), [SIGN]);
});

test("signing-secret-fallback: a server-side session signs only a random id; a cookie session holds the user", () => {
  const app = (lib) => `import express from "express";\nimport session from "${lib}";\nconst app = express();\napp.use(session({\n  secret: process.env.SESSION_SECRET || "${PLACEHOLDER}",\n}));\napp.get("/me", (req, res) => res.json(req.session.user));\n`;
  assert.deepEqual(ids({ "server.js": app("express-session") }), []);
  assert.deepEqual(ids({ "server.js": app("cookie-session") }), [SIGN]);
});
