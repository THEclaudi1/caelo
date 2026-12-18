import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanAccounting, scanAccountingFile, finishAccounting, accountingSelection, ACCOUNTING_RULES, ACCOUNTING_DEFAULT, ACCOUNTING_CANDIDATES } from "../lib/accounting.js";
import { scanDir } from "../lib/scan.js";

const ids = (rel, text) => scanAccounting(rel, text).map((f) => f.ruleId).sort();
/** Findings for a small project: { rel: text }. */
const project = (files) => finishAccounting(Object.entries(files).map(([rel, text]) => scanAccountingFile(rel, text))).map((f) => f.ruleId).sort();

// Prompt caching that is really on, as an Anthropic call sends it.
const CACHED = `system = [{"type": "text", "text": PROMPT, "cache_control": {"type": "ephemeral"}}]\n`;

// Shapes taken from the reproduced defects in the "wrong numbers" corpus and their merged fixes.
const POSITIVE = {
  "pipecat-style total ignores cache it reads": ["services/anthropic.py", `
import anthropic
${CACHED}
def usage(u):
    cache_read = u.cache_read_input_tokens
    cache_write = u.cache_creation_input_tokens
    prompt_tokens = u.input_tokens
    completion_tokens = u.output_tokens
    total_tokens = prompt_tokens + completion_tokens
`, ["accounting.total-excludes-cache"]],
  "anthropic total never reads the cache": ["llm/claude.py", `
from anthropic import Anthropic
${CACHED}
def cost(resp):
    total = resp.usage.input_tokens + resp.usage.output_tokens
    return total
`, ["accounting.cache-blind-total"]],
  "haystack rename of net input to prompt_tokens": ["gen/anthropic_gen.py", `
# anthropic generator
from anthropic import Anthropic
${CACHED}${"\n".repeat(12)}
def meta(usage):
    usage["prompt_tokens"] = usage.pop("input_tokens")
    return usage
`, ["accounting.net-input-as-gross"]],
  "streamed openai call never asks for usage": ["app.py", `
from openai import OpenAI
client = OpenAI()
stream = client.chat.completions.create(model="gpt-4o", messages=m, stream=True)
for chunk in stream:
    if chunk.usage:
        tokens += chunk.usage.total_tokens
`, ["accounting.stream-usage-missing"]],
  "missing price is free": ["cost.py", `
PRICES = {"gpt-4o": 2.5}
def cost(model, tokens):
    return PRICES.get(model, 0) * tokens / 1e6
`, ["accounting.unknown-price-is-free"]],
  "parse failure scored as zero": ["metrics/judge.py", `
import re
def score_answer(text):
    m = re.search(r"Score: (\\d+)", text)
    score = float(m.group(1)) if m else 0.0
    return score
`, ["evals.unscorable-as-zero"]],
  "empty mean scored as zero": ["metrics/accuracy.py", `
def accuracy(scores):
    return sum(scores) / len(scores) if scores else 0.0
`, ["evals.empty-mean-is-zero"]],
  "a fallback swallows the cache-write multiplier": ["llm/anthropic.ts", `
const cost = (u: any) =>
  (u.inputTokens * inputMil) / 1_000_000 +
  (u.cacheCreationInputTokens ?? 0 * inputMil * 1.25) / 1_000_000;
`, ["accounting.fallback-swallows-math"]],
  "python or-fallback swallows the price": ["billing.py", `
def cost(usage, price):
    return usage.get("cache_write") or 0 * price
`, ["accounting.fallback-swallows-math"]],
  "claude cache writes priced below input": ["pricing.ts", `
export const PRICES = {
  "claude-sonnet-4-5": { input: 3.0, output: 15.0, cacheRead: 3.75, cacheWrite: 0.3 },
};
`, ["accounting.cache-write-underpriced"]],
};

const NEGATIVE = {
  "livekit-style fix folds cache into prompt tokens": ["plugins/bedrock.py", `
# bedrock
${CACHED}
def usage(u):
    prompt_tokens = u.input_tokens + u.cache_read_input_tokens + u.cache_write_input_tokens
    total_tokens = prompt_tokens + u.output_tokens
`],
  "openai-shaped usage already includes cached tokens": ["openai_usage.py", `
# also supports claude via proxy
${CACHED}
def usage(u):
    cached = u.prompt_tokens_details.cached_tokens
    total = u.prompt_tokens + u.completion_tokens
`],
  "streamed call that asks for usage": ["app.py", `
from openai import OpenAI
stream = client.chat.completions.create(model="m", messages=m, stream=True, stream_options={"include_usage": True})
for c in stream:
    if c.usage: n += c.usage.total_tokens
`],
  "price lookup that refuses unknown models": ["cost.py", `
PRICES = {"gpt-4o": 2.5}
def cost(model, tokens):
    return PRICES[model] * tokens / 1e6
`],
  "unscorable returns None": ["metrics/judge.py", `
def score_answer(text):
    m = re.search(r"Score: (\\d+)", text)
    score = float(m.group(1)) if m else None
    return score
`],
  "comment and docstring mention fields only": ["notes.py", `
"""anthropic: total = input_tokens + output_tokens is wrong, see cache_read_input_tokens"""
# total = usage.input_tokens + usage.output_tokens
x = 1
`],
  "test fixtures are not product code": ["tests/test_usage.py", `
import anthropic
${CACHED}
total = u.input_tokens + u.output_tokens
`],
};

for (const [name, [rel, text, want]] of Object.entries(POSITIVE)) {
  test(`flags: ${name}`, () => assert.deepEqual(ids(rel, text), [...want].sort()));
}
for (const [name, [rel, text]] of Object.entries(NEGATIVE)) {
  test(`quiet: ${name}`, () => assert.deepEqual(ids(rel, text), []));
}

test("the card 3 turn: 150 counted, 2,150 billed", () => {
  const f = scanAccounting("bot.py", `import anthropic\n${CACHED}total = usage.input_tokens + usage.output_tokens\n`);
  assert.equal(f.length, 1);
  assert.match(f[0].fix, /2,150/);
  assert.equal(f[0].category, "accounting");
});

test("crewAI shape: a dict-key total that ignores the cache counters it reads", () => {
  const text = `import anthropic
${CACHED}
def usage(u):
    input_tokens = u.input_tokens
    cache_read_tokens = getattr(u, "cache_read_input_tokens", 0)
    cache_creation_tokens = getattr(u, "cache_creation_input_tokens", 0)
    return {"input_tokens": input_tokens, "total_tokens": input_tokens + u.output_tokens}
`;
  assert.deepEqual(ids("providers/anthropic/completion.py", text), ["accounting.total-excludes-cache"]);
});

test("noisy rules are shown as needs review, not as confirmed", () => {
  const f = scanAccounting("metrics/m.py", "def accuracy(scores):\n    return sum(scores) / len(scores) if scores else 0.0\n");
  assert.equal(f[0].confidence, "needs_review");
});

// ---- Regression tests, one per cause found on the tune corpus and the older corpus ----------------

const BLIND = `import anthropic\nTOTAL = lambda u: u.input_tokens + u.output_tokens\n`;

test("cause: no prompt caching sent means the cache counters are zero", () => {
  assert.deepEqual(ids("llm/claude.py", BLIND), []);
});

test("cause: Supabase's cacheControl upload option and HTTP Cache-Control do not open the gate", () => {
  const supabase = `await supabase.storage.from("b").upload(path, file, { cacheControl: "3600", upsert: true });\n`;
  const http = `res.setHeader("Cache-Control", "no-store"); const headers = { "cache-control": "max-age=60" };\n`;
  assert.deepEqual(project({ "llm/claude.py": BLIND, "storage.ts": supabase, "server.ts": http }), []);
  assert.deepEqual(project({ "llm/claude.py": CACHED + BLIND, "storage.ts": supabase, "server.ts": http }), ["accounting.cache-blind-total"]);
});

test("cause: a total assembled in another file that folds the cache in is not cache-blind", () => {
  const adapter = `const usage = { promptTokens: u.input_tokens + Number(cacheWrite ?? 0) + Number(cacheRead ?? 0) };\n`;
  assert.deepEqual(project({ "llm/claude.py": CACHED + BLIND, "adapter.ts": adapter }), []);
  // getattr with a quoted field name is a read too.
  const py = `def total_in(u):\n    return int(getattr(u, "input_tokens", 0)) + int(getattr(u, "cache_read_input_tokens", 0))\n`;
  assert.deepEqual(project({ "llm/claude.py": CACHED + BLIND, "norm.py": py }), []);
});

test("cause: a cache counter that is only logged elsewhere does not excuse the total", () => {
  const logOnly = `c_read = u.get("cache_read_input_tokens", 0)\nif c_read:\n    logger.info("cache read=%s", c_read)\n`;
  assert.deepEqual(project({ "llm/claude.py": CACHED + BLIND, "llm_core.py": logOnly }), ["accounting.cache-blind-total"]);
});

test("cause: OpenAI and Responses API usage is gross, even in a file that also names Claude", () => {
  const responses = `// claude and openai adapters
${CACHED}
import OpenAI from "openai";
const r = await client.responses.create(body);
const promptTokens = r.usage.input_tokens;
const total = r.usage.input_tokens + r.usage.output_tokens;
`;
  assert.deepEqual(project({ "adapters/responsesAPI.ts": responses + "\n".repeat(40) + "// anthropic elsewhere\n" }), []);
});

test("cause: provider-neutral cache names (cachedInputTokens, inputTokenDetails) are normalised, gross usage", () => {
  const aiSdk = `// anthropic via the AI SDK
${CACHED}
const u = { inputTokens: t.inputTokens, cachedInputTokens: t.inputTokenDetails?.cacheReadTokens };
const total = u.inputTokens + u.outputTokens;
`;
  assert.deepEqual(ids("agent.ts", aiSdk), []);
});

test("cause: Go _test.go, test-*.js scripts, smoke scripts, docs and benchmarks are not product code", () => {
  const go = `package x // anthropic\n${CACHED}\nfunc t() { total := u.input_tokens + u.output_tokens }\n`;
  for (const rel of ["usage_test.go", "tools/test-cost.js", "scripts/assistant-smoke.ts", "docs/usage.py", "benchmarks/run.py"]) {
    assert.deepEqual(ids(rel, go), [], rel);
  }
});

test("cause: a log line that prints input and output derives no number", () => {
  const text = `import anthropic\n${CACHED}console.log("tokens", usage.input_tokens + usage.output_tokens);\n`;
  assert.deepEqual(ids("debugLogger.ts", text), []);
});

test("cause: the price regex no longer reads the leading 0 of 0.00001 as a zero price", () => {
  const head = "const tokens = usage.total; // per model\n";
  assert.deepEqual(ids("watch.ts", head + "const p = pricing[model] || 0.00001;\n"), []);
  assert.deepEqual(ids("watch.ts", head + "const p = pricing[model] || 0;\n"), ["accounting.unknown-price-is-free"]);
});

test("cause: empty-mean needs an eval context; ranking, OCR and similarity guards are real zeros", () => {
  const ranking = "def title_score(title, terms):\n    if not terms:\n        return 0.0\n    return sum(t in title for t in terms) / len(terms)\n";
  assert.deepEqual(ids("services/search/ranking.py", "# score\n" + ranking), []);
  const ocr = "def name_similarity(a, scores):\n    return sum(scores) / len(scores) if scores else 0.0\n";
  assert.deepEqual(ids("tuner.py", "# score\n" + ocr), []);
  const costMean = "# eval cost report\ndef mean(self, value):\n    answered = self.answered\n    return sum(value(c) for c in answered) / len(answered) if answered else 0.0\n";
  assert.deepEqual(ids("evals/costs.py", costMean), []);
});

test("cause: Groq's x_groq.usage always arrives on a stream", () => {
  const groq = `import OpenAI from "openai";
const stream = await client.chat.completions.create({ ...body, stream: true });
for await (const chunk of stream) { n += chunk.x_groq?.usage?.prompt_tokens || 0; }
`;
  assert.deepEqual(ids("groq_models.ts", groq), []);
});

test("cause: a total that only stands in for a reported total, or sums estimates, is not flagged", () => {
  const head = `// anthropic\n${CACHED}const cr = usage.cache_read_input_tokens, cw = usage.cache_creation_input_tokens;\n`;
  assert.deepEqual(ids("sanitize.ts", head + "const totalTokens = toNumber(u.total_tokens) ?? inputTokens + outputTokens;\n"), []);
  assert.deepEqual(ids("track.ts", head + "// estimated counts\nconst totalTokens = estimatedInputTokens + outputTokens;\n"), []);
});

test("cause: a file that prices or adds the cache counters keeps them apart from an I/O total on purpose", () => {
  const stats = `// claude stats
${CACHED}
agg.inputTokens += usage.input_tokens || 0
agg.cacheReadInputTokens += usage.cache_read_input_tokens || 0
agg.cacheCreationInputTokens += usage.cache_creation_input_tokens || 0
const totalTokens = (usage.input_tokens || 0) + (usage.output_tokens || 0)
`;
  assert.deepEqual(ids("stats.ts", stats), []);
});

test("cause: a third-party model behind an Anthropic-compatible URL prices its own cache writes", () => {
  const minimax = `{ baseUrl: "https://api.minimaxi.com/anthropic", models: [{ id: "MiniMax-M2.7", cost: { input: 12, output: 48, cacheRead: 1.5, cacheWrite: 6 } }] }\n`;
  assert.deepEqual(ids("providers.ts", minimax), []);
  const right = `{ "claude-haiku-4-5": { input: 1.0, output: 5.0, cacheRead: 0.1, cacheWrite: 1.25 } }\n`;
  assert.deepEqual(ids("pricing.ts", right), []);
});

test("cause: a bracketed fallback, or one inside a string, is not a precedence bug", () => {
  assert.deepEqual(ids("cost.ts", "const c = (u.cacheWriteTokens ?? 0) * price;\n"), []);
  assert.deepEqual(ids("cost.ts", 'const help = "token cost: x ?? 0 * y";\n'), []);
});

// ---- The known crash and per-rule isolation ------------------------------------------------------

test("crash fix: cache read under a loose name with the strict field absent does not throw", () => {
  const text = `import anthropic
${CACHED}
def usage(u):
    cache_read_tokens = u.cache_read
    return {"input": u.input_tokens, "cache_read_tokens": cache_read_tokens}
`;
  const errors = [];
  const r = scanAccountingFile("api/scan/route.py", text, (rule, e) => errors.push([rule, e.message]));
  assert.deepEqual(errors, []);
  const f = finishAccounting([r]);
  assert.deepEqual(f.map((x) => x.ruleId), ["accounting.cache-creation-ignored"]);
  assert.equal(f[0].value, "cache_read_tokens");
});

test("isolation: a failure is reported to onError and never thrown", () => {
  const bad = { replace() { throw new Error("boom"); } };
  const errors = [];
  const r = scanAccountingFile("a.py", bad, (rule) => errors.push(rule));
  assert.deepEqual(r.findings, []);
  assert.ok(errors.length >= 1);
  assert.doesNotThrow(() => scanAccountingFile("a.py", bad, () => { throw new Error("handler too"); }));
});

// ---- Selection and scan wiring --------------------------------------------------------------------

test("selection: kept-on and candidate lists split the rules, and the CAELO_CANDIDATE_RULES grammar works", () => {
  assert.deepEqual([...ACCOUNTING_DEFAULT, ...ACCOUNTING_CANDIDATES].sort(), [...ACCOUNTING_RULES].sort());
  assert.equal(accountingSelection(undefined, undefined), null);
  assert.equal(accountingSelection(undefined, "1").size, ACCOUNTING_CANDIDATES.length);
  assert.ok([...accountingSelection("evals", undefined)].every((r) => r.startsWith("evals.")));
  assert.equal(accountingSelection("ai-output.html", undefined), null);
});

function tempProject(files) {
  const root = mkdtempSync(path.join(tmpdir(), "caelo-acc-"));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    writeFileSync(path.join(root, rel), text);
  }
  return root;
}

test("scanDir: kept-on rules report by default, candidates only when selected and marked candidate", () => {
  const root = tempProject({
    "src/cost.ts": "export const cost = (u: any) => (u.cacheCreationInputTokens ?? 0 * inputPrice) / 1e6 + u.tokens;\n",
    "metrics/accuracy.py": "def accuracy(scores):\n    return sum(scores) / len(scores) if scores else 0.0\n",
  });
  try {
    const plain = scanDir(root, { candidates: false });
    const ruleIds = plain.findings.map((f) => f.ruleId);
    for (const id of ACCOUNTING_DEFAULT.filter((r) => r === "accounting.fallback-swallows-math")) assert.ok(ruleIds.includes(id), id);
    if (!ACCOUNTING_DEFAULT.includes("evals.empty-mean-is-zero")) assert.ok(!ruleIds.includes("evals.empty-mean-is-zero"));
    const all = scanDir(root, { candidates: "evals" });
    const em = all.findings.find((f) => f.ruleId === "evals.empty-mean-is-zero");
    assert.ok(em);
    if (!ACCOUNTING_DEFAULT.includes(em.ruleId)) assert.equal(em.candidate, true);
    assert.equal(plain.coverage.gaps.accounting_rule_error, undefined);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// Round 4 (10 Dec 2026): causes from the fresh-3 and fresh-4 blind labels.
const AI_SDK_CALL = `import { generateText } from "ai";
import { anthropic } from "@ai-sdk/anthropic";
const providerOptions = { anthropic: { cacheControl: { type: "ephemeral" } } };
export async function run(prompt) {
  const { text, usage } = await generateText({ model: anthropic("claude-sonnet-4-5"), prompt, providerOptions });
  const totalTokens = usage.inputTokens + usage.outputTokens;
  return { text, totalTokens };
}
`;
const pkg = (ai) => JSON.stringify({ name: "app", dependencies: { ai, "@ai-sdk/anthropic": "^2.0.0" } });

test("cause: AI SDK 6+ usage.inputTokens is gross, so input plus output is the full total", () => {
  assert.deepEqual(project({ "package.json": pkg("^6.0.0"), "src/llm.ts": AI_SDK_CALL }), []);
  assert.deepEqual(project({ "apps/runtime/package.json": pkg("7.0.184"), "apps/runtime/src/llm.ts": AI_SDK_CALL }), []);
  // The version 6 breakdown read anywhere in the project says the same without a manifest.
  const types = `export type Usage = { inputTokens?: number; inputTokenDetails?: { noCacheTokens?: number; cacheReadTokens?: number } };\n`;
  assert.deepEqual(project({ "src/llm.ts": AI_SDK_CALL, "src/types.ts": types }), []);
});

test("still fires: AI SDK 4 (net Anthropic input), and a direct Anthropic SDK call in an AI SDK 6 project", () => {
  assert.deepEqual(project({ "package.json": pkg("^4.3.0"), "src/llm.ts": AI_SDK_CALL }), ["accounting.cache-blind-total"]);
  // Version 5, or no version: what inputTokens holds is not established, so nothing is claimed.
  assert.deepEqual(project({ "package.json": pkg("^5.0.0"), "src/llm.ts": AI_SDK_CALL }), []);
  assert.deepEqual(project({ "src/llm.ts": AI_SDK_CALL }), []);
  const direct = `import Anthropic from "@anthropic-ai/sdk";
const system = [{ type: "text", text: PROMPT, cache_control: { type: "ephemeral" } }];
export async function chat(client, messages) {
  const r = await client.messages.create({ model: "claude-sonnet-4-5", system, messages, max_tokens: 1024 });
  return { totalTokens: r.usage.input_tokens + r.usage.output_tokens };
}
`;
  assert.deepEqual(project({ "package.json": pkg("^6.0.0"), "src/providers/anthropic.ts": direct }), ["accounting.cache-blind-total"]);
});

const NATIVE_SUMMARY = `import Anthropic from "@anthropic-ai/sdk";
const client = new Anthropic();
export async function summarise(text) {
  const res = await client.messages.create({ model: "claude-sonnet-4-5", system: [{ type: "text", text: RULES, cache_control: { type: "ephemeral" } }], messages: [{ role: "user", content: text }] });
  const inputTokens = res.usage.input_tokens;
  const cost = inputTokens * INPUT_PRICE / 1e6;
  return cost;
}
`;
const BEDROCK_SUMMARY = (extra) => `import { BedrockRuntimeClient, ConverseCommand } from "@aws-sdk/client-bedrock-runtime";
const client = new BedrockRuntimeClient({});
export async function summarise(text) {
  const res = await client.send(new ConverseCommand({ modelId: MODEL, messages: [{ role: "user", content: [{ text }${extra}] }] }));
  const inputTokens = res.usage?.inputTokens ?? 0;
  const cost = (inputTokens * INPUT_PRICE + res.usage.outputTokens * OUTPUT_PRICE) / 1e6;
  return cost;
}
`;

test("cause: a Bedrock ConverseCommand / InvokeModelCommand call without cachePoint has no cache reads to miss", () => {
  assert.deepEqual(project({ "src/agent.py": CACHED, "src/summary-client.ts": BEDROCK_SUMMARY("") }), []);
  const embed = BEDROCK_SUMMARY("").replace(/ConverseCommand/g, "InvokeModelCommand");
  assert.deepEqual(project({ "src/agent.py": CACHED, "src/embedding-client.ts": embed }), []);
});

// Round 6: AWS's service model calls Converse inputTokens "the number of tokens sent in the request", which does not
// establish a net count, so a cached Converse call is no longer reported. The same cost on Anthropic's own SDK is.
test("cause: a Bedrock Converse count is not established as net; the same cost on Anthropic's own SDK still fires", () => {
  assert.deepEqual(project({ "src/summary-client.ts": BEDROCK_SUMMARY(`, { cachePoint: { type: "default" } }`) }), []);
  assert.deepEqual(project({ "src/summary-client.ts": NATIVE_SUMMARY }), ["accounting.cache-read-never-read"]);
});

const STATS = (ext, body) => [`src/components/Stats.${ext}`, `const FAVOURITE = "claude-sonnet-4-5";
type ModelUsage = { inputTokens: number; outputTokens: number; cacheReadInputTokens: number; cacheCreationInputTokens: number };




export function totals(entries: [string, ModelUsage][]) {
  const totalTokens = entries.reduce((sum, [, u]) => sum + u.inputTokens + u.outputTokens, 0);
  ${body}
}
`];

test("cause: a screen component's display total, next to the cache counts it shows and pricing nothing", () => {
  const [rel, text] = STATS("tsx", "return <Box><Text>Total tokens: {totalTokens}</Text></Box>;");
  assert.deepEqual(project({ "src/agent.py": CACHED, [rel]: text }), []);
});

// The cached Anthropic call that hands its net counts to totals().
const STATS_CALLER = `import Anthropic from "@anthropic-ai/sdk";
import { totals } from "./components/Stats";
export async function POST(req) {
  const r = await new Anthropic().messages.create({ model: M, system: [{ type: "text", text: P, cache_control: { type: "ephemeral" } }], messages: [] });
  return Response.json(totals([[M, { inputTokens: r.usage.input_tokens, outputTokens: r.usage.output_tokens }]]));
}
`;
test("still fires: the same total in a module, or in a component that prices it", () => {
  const [rel, text] = STATS("ts", "return totalTokens;");
  assert.deepEqual(project({ "src/route.ts": STATS_CALLER, [rel]: text }), ["accounting.total-excludes-cache"]);
  const [rel2, text2] = STATS("tsx", "return <Text>{totalTokens * pricePerToken}</Text>;");
  assert.deepEqual(project({ "src/route.ts": STATS_CALLER, [rel2]: text2 }), ["accounting.total-excludes-cache"]);
});

test("cause: usage read after the stream belongs to the next, non-streamed call", () => {
  const text = `from openai import AzureOpenAI
client = AzureOpenAI()
async def stream(messages):
    response = await client.chat.completions.create(model=m, messages=messages, stream=True)
    async for r in response:
        yield r.choices[0].delta.content
async def once(messages):
    response = await client.chat.completions.create(model=m, messages=messages, stream=False)
    tokens = response["usage"]["total_tokens"]
`;
  assert.deepEqual(ids("proxy.py", text), []);
});

const OPENAI_STREAM = (fallback) => `import OpenAI from "openai";
const openai = new OpenAI();
export async function chat(model, messages, prompt) {
  let inputTokens = 0, outputTokens = 0, chars = 0;
  const stream = await openai.chat.completions.create({ model, messages, stream: true });
  for await (const chunk of stream) {
    if (chunk.usage) { inputTokens = chunk.usage.prompt_tokens; outputTokens = chunk.usage.completion_tokens; }
    chars += (chunk.choices[0]?.delta?.content || "").length;
  }
  ${fallback}
  await settle(inputTokens, outputTokens);
}
`;

test("cause: a stream whose missing usage is estimated before billing is not counted as zero", () => {
  const fb = "if (inputTokens === 0 && outputTokens === 0) { inputTokens = Math.ceil(prompt.length / 4); outputTokens = Math.ceil(chars / 4); }";
  assert.deepEqual(ids("routes/chat.ts", OPENAI_STREAM(fb)), []);
});

test("still fires: the same stream with no fallback bills zero tokens", () => {
  assert.deepEqual(ids("routes/chat.ts", OPENAI_STREAM("")), ["accounting.stream-usage-missing"]);
});

test("cause: a per-model running total starting at zero is a tally, not a missing price", () => {
  const text = `export function recordUsage(store, model, inputTokens, outputTokens, cost) {
  store.modelCosts[model] = (store.modelCosts[model] || 0) + cost;
}
`;
  assert.deepEqual(ids("usage-context.ts", text), []);
  const py = "def record(model_costs, model, tokens, cost):\n    model_costs[model] = model_costs.get(model, 0) + cost\n";
  assert.deepEqual(ids("usage.py", py), []);
});

test("still fires: a per-model price lookup that defaults to zero", () => {
  const text = `export function cost(model, tokens) {
  const price = modelPrices[model] || 0;
  return tokens * price;
}
`;
  assert.deepEqual(ids("usage-context.ts", text), ["accounting.unknown-price-is-free"]);
});

test("cause: an `if not x: return 0` guard on one value is not an empty mean", () => {
  const one = "def score_activity(publication_date):\n    if not publication_date:\n        return 0.0\n    days = (today() - parse(publication_date)).days\n    return max(0.0, 100.0 - days)\n";
  assert.deepEqual(ids("src/scoring/activity_scorer.py", one), []);
});

test("still fires: the same guard in front of a mean over the set", () => {
  const mean = "def mean_score(scores):\n    if not scores:\n        return 0.0\n    return sum(scores) / len(scores)\n";
  assert.deepEqual(ids("src/scoring/activity_scorer.py", mean), ["evals.empty-mean-is-zero"]);
});

// Round 6 (10 Dec 2026): a net-input finding needs a known net source with caching that runs.
const COST = `// prices for claude models
export function recordCost(inputTokens, outputTokens) {
  return (inputTokens / 1e6) * price.input + (outputTokens / 1e6) * price.output;
}
`;
const ROUTE = (cache) => `import { recordCost } from "@/lib/cost";
export async function POST(req) {
  const res = await fetch("https://api.anthropic.com/v1/messages", { method: "POST", body: JSON.stringify({ system: [{ type: "text", text: RULES${cache} }] }) });
  const data = await res.json();
  return Response.json(recordCost(data.usage.input_tokens, data.usage.output_tokens));
}
`;
const EPHEMERAL = `, cache_control: { type: "ephemeral" }`;

test("still fires: a cost helper fed net input by a cached Anthropic route in another file", () => {
  assert.deepEqual(project({ "lib/cost.ts": COST, "app/api/route.ts": ROUTE(EPHEMERAL) }), ["accounting.cache-read-never-read"]);
});

test("cause: the same helper, where the cached Anthropic call never reaches it", () => {
  const other = ROUTE(EPHEMERAL).replace(/recordCost/g, "saveReply").replace("lib/cost", "lib/reply");
  const gemini = `import { recordCost } from "@/lib/cost";\nexport const GET = async () => recordCost(u.promptTokenCount, u.candidatesTokenCount);\n`;
  assert.deepEqual(project({ "lib/cost.ts": COST, "app/a/route.ts": other, "app/b/route.ts": gemini }), []);
});

const HELPER = `export function cachedSystem(text) {
  return [{ type: "text", text, cache_control: { type: "ephemeral" } }];
}
export function cacheStats() { return stats; }
`;
const CLIENT = (system) => `import Anthropic from "@anthropic-ai/sdk";
import { cacheStats${system.startsWith("cachedSystem") ? ", cachedSystem" : ""} } from "./prompt-cache";
export class Claude {
  async chat(messages) {
    const r = await this.sdk.beta.prompts({ model: "claude-sonnet-4-5", system: ${system}, messages });
    return { totalTokens: r.usage.input_tokens + r.usage.output_tokens, stats: cacheStats() };
  }
}
`;

test("cause: a prompt-caching helper nothing calls does not turn caching on, even re-exported or used by a test", () => {
  const files = { "src/prompt-cache.ts": HELPER, "src/claude.ts": CLIENT("RULES"), "src/index.ts": `export { cachedSystem } from "./prompt-cache";\n`,
    "src/__tests__/cache.test.ts": `import { cachedSystem } from "../prompt-cache";\ncachedSystem("x");\n` };
  assert.deepEqual(project(files), []);
});

test("still fires: the same helper, called by the client that totals net input", () => {
  assert.deepEqual(project({ "src/prompt-cache.ts": HELPER, "src/claude.ts": CLIENT("cachedSystem(RULES)") }), ["accounting.cache-blind-total"]);
});

test("cause: cache writes are not ignored where the caching helper is never called; still fires where it is", () => {
  const reader = (use) => `import Anthropic from "@anthropic-ai/sdk";
import { cacheStats${use ? ", cachedSystem" : ""} } from "./prompt-cache";
export const read = (u) => ({ input: u.input_tokens, cacheRead: u.cache_read_input_tokens, s: cacheStats() });
${use}`;
  assert.deepEqual(project({ "src/prompt-cache.ts": HELPER, "src/usage.ts": reader("") }), []);
  const app = `import { read } from "./usage";\nread(u);\n`;
  assert.deepEqual(project({ "src/prompt-cache.ts": HELPER, "src/app.ts": app, "src/usage.ts": reader("export const system = cachedSystem(RULES);\n") }), ["accounting.cache-creation-ignored"]);
});

const PRICE_OF = `const PRICES = { "gpt-4o": 2.5 };\nexport function priceOf(model, tokens) {\n  return (PRICES[model] ?? 0) * tokens;\n}\nexport const label = (m) => m;\n`;
test("cause: a price lookup in a function nothing calls; still fires once a page or a Vue file uses it", () => {
  const lookup = PRICE_OF;
  const page = (name) => `import { ${name} } from "./price";\nexport default () => ${name}("gpt-4o", 10);\n`;
  assert.deepEqual(project({ "src/price.ts": lookup, "src/page.ts": page("label") }), []);
  assert.deepEqual(project({ "src/price.ts": lookup, "src/page.ts": page("priceOf") }), ["accounting.unknown-price-is-free"]);
  assert.deepEqual(project({ "src/price.ts": lookup, "src/page.ts": page("label"), "src/Cost.vue": `<script setup>\nimport { priceOf } from "./price";\n</script>\n` }), ["accounting.unknown-price-is-free"]);
  // Exported under another name, here or by an index file.
  assert.deepEqual(project({ "src/price.ts": lookup.replace("export function priceOf", "function priceOf") + "export { priceOf as cost };\n", "src/page.ts": page("cost") }), ["accounting.unknown-price-is-free"]);
  assert.deepEqual(project({ "src/price.ts": lookup, "src/index.ts": `export { priceOf as cost } from "./price";\n`, "src/page.ts": page("cost") }), ["accounting.unknown-price-is-free"]);
  // Called only through another function of its own file that is used.
  assert.deepEqual(project({ "src/price.ts": lookup + "export function bill(m, t) {\n  return priceOf(m, t);\n}\n", "src/page.ts": page("bill") }), ["accounting.unknown-price-is-free"]);
});

test("a python function counts as unused only where the project's files import each other", () => {
  const price = `PRICES = {"gpt-4o": 2.5}\ndef cost(model, tokens):\n    return PRICES.get(model, 0) * tokens\n\ndef label(m):\n    return m\n`;
  assert.deepEqual(project({ "price.py": price, "app.py": "from fastapi import FastAPI\n" }), ["accounting.unknown-price-is-free"]);
  assert.deepEqual(project({ "price.py": price, "app.py": "from price import label\nlabel(1)\n" }), []);
  assert.deepEqual(project({ "price.py": price, "app.py": "from price import cost\ncost(m, 1)\n" }), ["accounting.unknown-price-is-free"]);
  assert.deepEqual(project({ "price.py": price, "app.py": "import price\nprice.cost(m, 1)\n" }), ["accounting.unknown-price-is-free"]);
});

test("a gross count priced in full is reported as overstated; a ratio of the same count is not a cost", () => {
  const sdk = `import { recordCost } from "./cost";\nconst details = usage.inputTokenDetails;\nrecordCost(usage.inputTokens, usage.outputTokens);\n`;
  const run = (cost) => finishAccounting(Object.entries({ "src/cost.ts": cost, "src/llm.ts": sdk, "src/prompt-cache.ts": HELPER }).map(([rel, t]) => scanAccountingFile(rel, t)));
  const f = run(COST);
  assert.deepEqual(f.map((x) => x.ruleId), ["accounting.cache-read-never-read"]);
  assert.match(f[0].why, /higher than the bill/);
  assert.deepEqual(run("// claude context\nexport function recordCost(inputTokens, kept) {\n  return kept / inputTokens;\n}\n"), []);
});

test("masking: a finding never shows a string literal from the project", () => {
  const key = ["sk", "proj", "Zq7".repeat(16)].join("-"), word = "Tr0ub4dor" + "&3";
  const stream = `from openai import OpenAI\ns = OpenAI().chat.completions.create(api_key="${key}", user='${word}', model="m", stream=True)\nfor c in s:\n    n = c.usage\n`;
  const long = stream.replace("api_key=", "x=1, ".repeat(18) + "api_key=");
  const blind = `import anthropic\n${CACHED}t = call("${key}", \`${word}\`).input_tokens + u.output_tokens\n`;
  const price = `tokens = 1\nc = prices.get(model_of("${word}"), 0)\nd = usage_cost or 0 * rate("${key}")\n`;
  for (const [text, rule] of [[stream, "stream-usage-missing"], [long, "stream-usage-missing"], [blind, "cache-blind-total"], [price, "unknown-price-is-free"], [price, "fallback-swallows-math"]]) {
    const found = scanAccounting("svc/a.py", text);
    assert.ok(found.some((f) => f.ruleId === "accounting." + rule), rule);
    assert.ok(!JSON.stringify(found).includes(key.slice(0, 12)) && !JSON.stringify(found).includes(word.slice(0, 6)), rule);
  }
});

test("scanDir: a caller with too many names to list could use anything, so nothing counts as unused", () => {
  const root = mkdtempSync(path.join(tmpdir(), "caelo-refs-"));
  const count = () => scanDir(root, { candidates: "accounting" }).findings.filter((f) => f.ruleId === "accounting.unknown-price-is-free").length;
  try {
    writeFileSync(path.join(root, "price.ts"), PRICE_OF);
    writeFileSync(path.join(root, "page.ts"), `import { label } from "./price";\nlabel(1);\n`);
    assert.equal(count(), 0);
    writeFileSync(path.join(root, "big.ts"), Array.from({ length: 20100 }, (_, i) => `x.f${i}();`).join("\n"));
    assert.equal(count(), 1);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
