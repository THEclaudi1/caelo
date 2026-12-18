// Candidate AI spend leaks held back on 8 Dec 2026: usage or credits trusted from the client, and a
// credit balance deducted without a transaction or lock. Every "should flag" fixture has a twin that
// must not flag.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanDir } from "../lib/scan.js";
import { CANDIDATE_RULES } from "../lib/candidate-rules.js";

process.env.GIT_CEILING_DIRECTORIES = tmpdir();
delete process.env.CAELO_CANDIDATE_RULES;

const made = [];
function fixture(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "credit-"));
  made.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, content);
  }
  return dir;
}
test.after(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

const lines = (...l) => l.join("\n") + "\n";
const hits = (files, id, candidates = true) => scanDir(fixture(files), { candidates }).findings.filter((f) => f.ruleId === id);

test("both rules are listed as candidates", () => {
  assert.ok(CANDIDATE_RULES.includes("ai-spend.client-trusted-usage"));
  assert.ok(CANDIDATE_RULES.includes("ai-spend.non-atomic-credit"));
});

test("non-atomic credit: read then write balance minus cost is flagged; a transaction or decrement is not", () => {
  const racy = lines(
    "export async function POST(req) {",
    "  const user = await db.user.findUnique({ where: { id } });",
    "  const result = await openai.chat.completions.create({ model, messages });",
    "  await db.user.update({ where: { id }, data: { credits: user.credits - 1 } });",
    "}",
  );
  const found = hits({ "app/api/chat/route.ts": racy }, "ai-spend.non-atomic-credit");
  assert.equal(found.length, 1);
  assert.equal(found[0].candidate, true);
  assert.equal(hits({ "app/api/chat/route.ts": racy }, "ai-spend.non-atomic-credit", false).length, 0, "off by default");

  const atomic = racy.replace("credits: user.credits - 1", "credits: { decrement: 1 }");
  assert.equal(hits({ "app/api/chat/route.ts": atomic }, "ai-spend.non-atomic-credit").length, 0);
  const locked = racy.replace("const user =", "await db.$transaction(async (tx) => {});\n  const user =");
  assert.equal(hits({ "app/api/chat/route.ts": locked }, "ai-spend.non-atomic-credit").length, 0);
});

test("client-trusted usage: a browser credit RPC or a server write of a body amount is flagged", () => {
  const browser = lines(
    "'use client';",
    "import { useState } from 'react';",
    "export function Gen() {",
    "  const go = async () => { await supabase.rpc('deduct_credits', { amount: 1 }); };",
    "  return null;",
    "}",
  );
  assert.equal(hits({ "components/Gen.tsx": browser }, "ai-spend.client-trusted-usage").length, 1);
  assert.equal(hits({ "components/Gen.tsx": browser.replace("deduct_credits", "list_items") }, "ai-spend.client-trusted-usage").length, 0);

  const server = lines(
    "import express from 'express';",
    "app.post('/usage', async (req, res) => {",
    "  const { tokensUsed } = req.body;",
    "  await db.collection('users').update({ tokens_used: tokensUsed });",
    "});",
  );
  assert.equal(hits({ "server/usage.js": server }, "ai-spend.client-trusted-usage").length, 1);
  // A payment webhook may legitimately add credits from a verified body.
  assert.equal(hits({ "server/usage.js": server.replace("'/usage'", "'/stripe/webhook'") }, "ai-spend.client-trusted-usage").length, 0);
});

test("findings state the risk, the fix and the proof, with no dashes", () => {
  const f = hits({ "app/api/chat/route.ts": "const u = await get();\nawait db.user.update({ where: { id }, data: { credits: u.credits - 1 } });\n" }, "ai-spend.non-atomic-credit")[0];
  assert.ok(f);
  assert.match(f.why, /^Risk: /);
  assert.match(f.fix, /^Fix: .*Prove it: /s);
  assert.doesNotMatch(`${f.title} ${f.value} ${f.why} ${f.fix}`, /[–—]/);
});

test("server routes that take the amount or cost from the request body are flagged; server-computed amounts are not", () => {
  const next = lines(
    'import { createClient } from "@/lib/supabase/server";',
    "export async function POST(req) {",
    "  const supabase = await createClient();",
    "  const { data: { user } } = await supabase.auth.getUser();",
    "  const { tokensUsed, model } = await req.json();",
    '  await supabase.rpc("deduct_credits", { p_user: user.id, p_amount: tokensUsed });',
    "  return Response.json({ ok: true });",
    "}",
  );
  assert.equal(hits({ "app/api/usage/route.ts": next }, "ai-spend.client-trusted-usage").length, 1);
  const serverCount = next.replace("const { tokensUsed, model } = await req.json();", "const { model } = await req.json(); const tokensUsed = completion.usage.total_tokens;");
  assert.equal(hits({ "app/api/usage/route.ts": serverCount }, "ai-spend.client-trusted-usage").length, 0);

  const fastapi = lines(
    "from fastapi import APIRouter, Depends",
    "from pydantic import BaseModel",
    "router = APIRouter()",
    "class UsageReport(BaseModel):",
    "    feature: str",
    "    cost: int",
    '@router.post("/usage/report")',
    "def report_usage(body: UsageReport, user=Depends(current_user), db=Depends(get_db)):",
    '    db.execute("UPDATE users SET credits = credits - :c WHERE id = :u", {"c": body.cost, "u": user.id})',
    "    db.commit()",
  );
  const [f] = hits({ "app/billing.py": fastapi }, "ai-spend.client-trusted-usage");
  assert.equal(f.line, 9);
  assert.match(f.value, /body\.cost/);
  const priced = fastapi.replace('{"c": body.cost, "u": user.id}', '{"c": PRICES[body.feature], "u": user.id}');
  assert.equal(hits({ "app/billing.py": priced }, "ai-spend.client-trusted-usage").length, 0);

  const flask = lines("from flask import Flask, request", "app = Flask(__name__)", '@app.post("/spend")', "def spend():", "    data = request.get_json()", '    user.credits -= data["amount"]', "    db.session.commit()");
  assert.equal(hits({ "app.py": flask }, "ai-spend.client-trusted-usage").length, 1);
});

test("an ORM balance changed in memory and saved, or a supabase-py read then update, is not atomic", () => {
  const orm = lines(
    "from fastapi import APIRouter, Depends, HTTPException",
    "router = APIRouter()",
    '@router.post("/generate")',
    "def generate(body: dict, user_id: str = Depends(current_user), session=Depends(get_session)):",
    "    user = session.get(User, user_id)",
    "    if user.credits < 1:",
    '        raise HTTPException(402, "out of credits")',
    "    out = call_model(body)",
    "    user.credits -= 1",
    "    session.commit()",
  );
  const [f] = hits({ "app/routes.py": orm }, "ai-spend.non-atomic-credit");
  assert.equal(f.line, 9);
  assert.equal(hits({ "app/routes.py": orm.replace("session.get(User, user_id)", "session.query(User).filter_by(id=user_id).with_for_update().one()") }, "ai-spend.non-atomic-credit").length, 0);
  assert.equal(hits({ "app/routes.py": orm.replace("user.credits -= 1", 'User.objects.filter(id=user_id).update(credits=F("credits") - 1)') }, "ai-spend.non-atomic-credit").length, 0);

  const supa = lines(
    "def charge(user_id, cost):",
    '    row = supabase.table("profiles").select("credits").eq("id", user_id).single().execute()',
    '    supabase.table("profiles").update({"credits": row.data["credits"] - cost}).eq("id", user_id).execute()',
    "",
    '@app.post("/ask")',
    "def ask(q: str):",
    "    charge(current_user.id, 1)",
  );
  assert.equal(hits({ "api/main.py": supa }, "ai-spend.non-atomic-credit").length, 1);
});

test("a credit deduction in a function nothing calls or exports is dead code and not flagged", () => {
  const dead = lines(
    "import { db } from './db';",
    "async function oldCharge(id) {",
    "  const u = await db.user.findUnique({ where: { id } });",
    "  await db.user.update({ where: { id }, data: { credits: u.credits - 1 } });",
    "}",
    "export async function POST(req) { return Response.json({ ok: true }); }",
  );
  assert.equal(hits({ "app/api/chat/route.ts": dead }, "ai-spend.non-atomic-credit").length, 0);
  const live = dead.replace("return Response.json({ ok: true });", "await oldCharge(1); return Response.json({ ok: true });");
  assert.equal(hits({ "app/api/chat/route.ts": live }, "ai-spend.non-atomic-credit").length, 1);
});

test("a pydantic model used as an internal data type is not request input", () => {
  const ledger = [
    "from pydantic import BaseModel",
    "class UsageEntry(BaseModel):",
    "    credits: int = 0",
    "class Ledger:",
    "    async def update_entry(self, entry: UsageEntry) -> None:",
    "        entry.credits = price_credits(entry.raw_cost_usd)",
    "        await self.db.save(entry)",
    "",
  ].join("\n");
  assert.equal(hits({ "server/core/billing.py": ledger }, "ai-spend.client-trusted-usage").length, 0);
});
