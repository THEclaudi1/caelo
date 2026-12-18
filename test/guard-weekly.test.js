import test from "node:test";
import assert from "node:assert/strict";
import { weeklyHTML } from "../lib/guard/weekly.js";
import { overview } from "../lib/guard/history.js";

const now = Date.parse("2026-12-17T12:00:00Z");
const DAY = 86400000;
const rows = [
  { at: now - 2 * DAY, commit: "abcdef0123456789", checks: { revenue: { status: "review" }, journeys: { status: "pass" } } },
  { at: now - DAY, commit: null, checks: { revenue: { status: "pass" }, journeys: { status: "review" }, performance: { status: "incomplete" } } },
  { at: now, commit: "1234abcd98765432", checks: { revenue: { status: "pass" }, journeys: { status: "review" }, performance: { status: "incomplete" } } },
];

test("owner digest renders unresolved actions and weekly context from overview", () => {
  const html = weeklyHTML(overview(rows, now, 24), rows, now);
  assert.match(html, /<!doctype html>/);
  assert.match(html, /Customer journeys/);
  assert.match(html, /Restore current coverage/);
  assert.match(html, /Restore missing or incomplete source evidence/);
  assert.match(html, /2 pass &nbsp; \/ &nbsp; 1 review/);
  assert.match(html, /Commit 1234abcd/);
  assert.doesNotMatch(html, /1234abcd98765432/);
  assert.ok(html.indexOf("Commit 1234abcd") < html.indexOf("Commit abcdef01"));
  assert.match(html, /@media\(max-width:650px\)/);
  assert.match(html, /@media print/);
});

test("private fields and hostile source strings never cross the digest boundary", () => {
  const forbidden = "PRIVATE_DO_NOT_INCLUDE<script>alert(1)</script>";
  const input = [{ at: now, commit: forbidden, repo: forbidden, metrics: { secret: forbidden }, extra: forbidden, checks: {
    [forbidden]: { status: "review" }, revenue: { status: "pass", message: forbidden, metrics: forbidden }, journeys: { status: forbidden },
  } }];
  const week = overview(input, now, 24);
  week.checks[forbidden] = { latest: forbidden };
  week.checks.revenue.pass = forbidden;
  const html = weeklyHTML(week, input, now);
  assert.doesNotMatch(html, /PRIVATE_DO_NOT_INCLUDE|alert\(1\)|<script|secret|<iframe|<img|https?:\/\/|src=|href=/i);
  assert.match(html, /Unknown/);
  assert.match(html, /default-src 'none'/);
  assert.match(html, /base-uri 'none'; form-action 'none'/);
});

test("metrics and unrelated receipt fields are not even read", () => {
  const row = { at: now, commit: null, checks: { spend: { status: "pass" } } };
  for (const key of ["metrics", "repo", "signature", "sequence", "messages"]) Object.defineProperty(row, key, { get() { throw new Error("Private field accessed"); } });
  assert.doesNotThrow(() => weeklyHTML(overview([row], now, 24), [row], now));
});

test("empty history reports unknown coverage and never claims passing", () => {
  const html = weeklyHTML(overview([], now, 24), [], now);
  assert.match(html, /Establish your first evidence/);
  assert.match(html, /No run evidence is available/);
  assert.doesNotMatch(html, /Your latest checks<br>are passing/);
});

test("complete passing history describes bounded observed coverage", () => {
  const input = [{ at: now, checks: { revenue: { status: "pass" } } }];
  const html = weeklyHTML(overview(input, now, 24), input, now);
  assert.match(html, /Your latest checks<br>are passing/);
  assert.match(html, /a passing check covers only its approved scope/);
  assert.doesNotMatch(html, /Restore current coverage/);
});

test("timeline filters old, future and invalid entries, limits display and preserves caller order", () => {
  const input = Array.from({ length: 25 }, (_, index) => ({ at: now - index * 60000, checks: { backups: { status: "pass" } } }));
  input.push({ at: now - 8 * DAY, commit: "deadbeef12345678" }, { at: now + 1, commit: "facefeed12345678" }, { at: "bad" });
  const original = input.map((row) => row.at);
  const html = weeklyHTML(overview(input.filter((r) => typeof r.at === "number" && r.checks), now, 24), input, now);
  assert.match(html, /20 most recent of 25 available runs/);
  assert.equal((html.match(/class="run"/g) || []).length, 20);
  assert.doesNotMatch(html, /deadbeef|facefeed/);
  assert.deepEqual(input.map((row) => row.at), original);
});

test("unknown status, unsupported checks and malformed summaries cannot invent success", () => {
  const html = weeklyHTML({ runs: "<b>0</b>", gaps: -1, stale: false, checks: { performance: { latest: "pending" }, invented: { latest: "pass" } } }, [{ at: now, checks: {} }], now);
  assert.match(html, /Unknown/);
  assert.doesNotMatch(html, /invented|<b>0<\/b>|Your latest checks<br>are passing/);
  assert.throws(() => weeklyHTML({}, [], NaN), /Invalid digest time/);
});
