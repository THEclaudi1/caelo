import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { checkJourneys, checkPerformance, createJourneyChecker, isPublicAddress } from "../lib/guard/journeys.js";

const now = Date.parse("2026-12-17T12:00:00Z");
const generatedAt = new Date(now - 1000).toISOString();
const journey = () => ({ complete: true, generatedAt, journeys: [{ id: "test-checkout", expectedSteps: ["login", "checkout"], steps: [{ id: "login", status: "pass", durationMs: 50 }, { id: "checkout", status: "pass", durationMs: 100 }] }] });
const ctx = (data, config = {}, previous = null) => ({ now, config, previous, read: async () => structuredClone(data) });
function fakeNetwork({ status = 200, body = "ready", expires = "Jan 20 00:00:00 2027 GMT", hang = false } = {}) {
  const calls = [];
  const request = (url, options, callback) => {
    calls.push({ url, options });
    const req = new EventEmitter();
    req.destroy = () => { req.destroyed = true; };
    req.end = () => {
      if (hang) return;
      queueMicrotask(() => {
        const response = new EventEmitter();
        response.statusCode = status;
        response.socket = { getPeerCertificate: () => ({ valid_to: expires }) };
        callback(response);
        response.emit("data", Buffer.from(body));
        response.emit("end");
      });
    };
    return req;
  };
  return { request, calls, lookup: async () => [{ address: "93.184.216.34", family: 4 }] };
}
const live = (extra = {}) => ({ mode: "https", targets: [{ url: "https://monitor.example/ready", bodyIncludes: "ready" }], ...extra });

test("offline journeys require all declared ordered steps and fixed input filename", async () => {
  const data = journey();
  const input = ctx(data);
  input.read = async (filename) => { assert.equal(filename, "journeys.json"); return data; };
  const passed = await checkJourneys(input);
  assert.equal(passed.status, "pass");
  assert.equal(passed.metrics.steps, 2);
  for (const mutate of [
    (d) => d.journeys[0].steps.pop(),
    (d) => d.journeys[0].steps.reverse(),
    (d) => d.journeys[0].steps[0].status = "skipped",
    (d) => d.complete = false,
    (d) => d.generatedAt = "2026-01-01T00:00:00Z",
    (d) => d.generatedAt = "2099-01-01T00:00:00Z",
    (d) => d.journeys.push(d.journeys[0]),
  ]) {
    const changed = journey(); mutate(changed);
    assert.equal((await checkJourneys(ctx(changed))).status, "incomplete");
  }
});

test("journey failures, certificate expiry, absolute and relative latency are actionable", async () => {
  const data = journey();
  const baseline = await checkJourneys(ctx(data));
  data.journeys[0].steps[0].durationMs = 200;
  assert.equal((await checkJourneys(ctx(data, {}, baseline.metrics))).status, "review");
  data.journeys[0].steps[0].status = "fail";
  data.journeys[0].certificateExpiresAt = "2026-12-18T00:00:00Z";
  const answer = await checkJourneys(ctx(data, { maxLatencyMs: 100 }));
  assert.equal(answer.status, "review");
  assert.equal(answer.metrics.failures, 1);
  assert.equal(answer.metrics.certificateWarnings, 1);
  assert.equal(answer.metrics.latencyBreaches, 1);
  assert.equal(JSON.stringify(answer).includes("test-checkout"), false);
});

test("trusted expected journeys detect a missing entire journey", async () => {
  assert.equal((await checkJourneys(ctx(journey(), { expectedJourneys: ["test-checkout", "other"] }))).status, "incomplete");
});

test("public address policy rejects private, special and mapped addresses", () => {
  for (const address of ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.1.1", "0.0.0.0", "224.0.0.1", "198.18.1.1", "192.0.2.1", "::1", "::ffff:127.0.0.1", "fc00::1", "fe80::1", "2001:db8::1", "2002:7f00:1::", "garbage"]) assert.equal(isPublicAddress(address), false, address);
  for (const address of ["93.184.216.34", "8.8.8.8", "2606:4700:4700::1111"]) assert.equal(isPublicAddress(address), true, address);
});

test("live GET pins approved public DNS and keeps credentials out of results", async () => {
  const network = fakeNetwork();
  const check = createJourneyChecker(network);
  const config = live();
  config.targets[0].headersFromEnv = { Authorization: "CAELO_JOURNEY_TEST" };
  const answer = await check({ now, config, env: { CAELO_JOURNEY_TEST: "synthetic-only" } });
  assert.equal(answer.status, "pass");
  assert.equal(network.calls.length, 1);
  const { options } = network.calls[0];
  assert.equal(options.method, "GET");
  assert.equal(options.agent, false);
  assert.equal(options.rejectUnauthorized, true);
  options.lookup("rebind.example", {}, (error, address, family) => {
    assert.equal(error, null); assert.equal(address, "93.184.216.34"); assert.equal(family, 4);
  });
  options.lookup("rebind.example", { all: true }, (error, addresses) => {
    assert.equal(error, null);
    assert.deepEqual(addresses, [{ address: "93.184.216.34", family: 4 }]);
  });
  assert.equal(options.headers.authorization, "synthetic-only");
  assert.equal(/synthetic-only|monitor.example|ready/.test(JSON.stringify(answer)), false);
});

test("unsafe target policies and mixed private DNS never issue a request", async () => {
  for (const url of ["http://monitor.example", "https://user:secret@monitor.example", "https://monitor.example/?token=x", "https://monitor.example/#x", "https://127.0.0.1", "https://[::1]", "https://monitor.local", "https://monitor.example:8443"]) {
    const network = fakeNetwork();
    assert.equal((await createJourneyChecker(network)({ now, config: live({ targets: [{ url }] }) })).status, "incomplete", url);
    assert.equal(network.calls.length, 0);
  }
  const network = fakeNetwork();
  network.lookup = async () => [{ address: "93.184.216.34", family: 4 }, { address: "10.0.0.1", family: 4 }];
  assert.equal((await createJourneyChecker(network)({ now, config: live() })).status, "incomplete");
  assert.equal(network.calls.length, 0);
});

test("authentication cannot reuse runner secrets or arbitrary headers", async () => {
  for (const headersFromEnv of [{ Authorization: "CAELO_GUARD_TOKEN" }, { Cookie: "CAELO_JOURNEY_TEST" }, { Authorization: "CAELO_JOURNEY_MISSING" }]) {
    const network = fakeNetwork();
    assert.equal((await createJourneyChecker(network)({ now, config: live({ targets: [{ url: "https://monitor.example", headersFromEnv }] }), env: {} })).status, "incomplete");
    assert.equal(network.calls.length, 0);
  }
});

test("redirect is a failed expectation, never followed; expired TLS is flagged", async () => {
  const network = fakeNetwork({ status: 302, expires: "Dec 10 00:00:00 2026 GMT" });
  const answer = await createJourneyChecker(network)({ now, config: live() });
  assert.equal(answer.status, "review");
  assert.equal(answer.metrics.failures, 1);
  assert.equal(answer.metrics.certificateWarnings, 1);
  assert.equal(network.calls.length, 1);
});

test("HTTP and DNS deadlines and missing TLS evidence are incomplete", async () => {
  const network = fakeNetwork({ hang: true });
  assert.equal((await createJourneyChecker(network)({ now, config: live({ timeoutMs: 5 }) })).status, "incomplete");
  const dnsHang = fakeNetwork(); dnsHang.lookup = () => new Promise(() => {});
  assert.equal((await createJourneyChecker(dnsHang)({ now, config: live({ timeoutMs: 5 }) })).status, "incomplete");
  assert.equal(dnsHang.calls.length, 0);
  assert.equal((await createJourneyChecker(fakeNetwork({ expires: "invalid" }))({ now, config: live() })).status, "incomplete");
});

test("response content and size assertions are bounded", async () => {
  assert.equal((await createJourneyChecker(fakeNetwork({ body: "wrong" }))({ now, config: live() })).status, "review");
  assert.equal((await createJourneyChecker(fakeNetwork({ body: "a".repeat(262145) }))({ now, config: live() })).status, "incomplete");
});

test("unsupported policy fields and modes do not silently lose checks", async () => {
  for (const config of [{ mode: "browser" }, { mode: "offline", targets: [] }, { script: "ignored" }, { mode: "https", targets: [{ url: "https://monitor.example", method: "POST" }] }]) {
    const network = fakeNetwork();
    assert.equal((await createJourneyChecker(network)({ ...ctx(journey(), config) })).status, "incomplete");
    assert.equal(network.calls.length, 0);
  }
  const overflow = journey();
  overflow.journeys[0].steps.forEach((step) => step.durationMs = Number.MAX_VALUE);
  assert.equal((await checkJourneys(ctx(overflow))).status, "incomplete");
});

test("performance compares both absolute limits and matching baseline, without exporting metric names", async () => {
  const data = { complete: true, generatedAt, profile: "desktop-test", metrics: { lcpMs: 1000, responseMs: 200 } };
  const config = { limits: { lcpMs: 2500, responseMs: 500 }, maxRegressionPercent: 20 };
  const baseline = await checkPerformance(ctx(data, config));
  assert.equal(baseline.status, "pass");
  data.metrics.lcpMs = 3000;
  const answer = await checkPerformance(ctx(data, config, baseline.metrics));
  assert.equal(answer.status, "review");
  assert.equal(answer.metrics.absoluteBreaches, 1);
  assert.equal(answer.metrics.relativeBreaches, 1);
  assert.equal(/lcpMs|desktop-test/.test(JSON.stringify(answer)), false);
  data.metrics.lcpMs = 1500;
  data.profile = "mobile-test";
  assert.equal((await checkPerformance(ctx(data, config, baseline.metrics))).status, "incomplete");
  assert.equal((await checkPerformance(ctx(data, { ...config, profile: "mobile-test" }, baseline.metrics))).status, "pass");
});

test("trusted expectedSteps binds exact journey inventory and ordered steps on first run", async () => {
  const config = { expectedSteps: { "test-checkout": ["login", "checkout"] } };
  assert.equal((await checkJourneys(ctx(journey(), config))).status, "pass");
  for (const mutate of [
    (d) => { d.journeys[0].expectedSteps.pop(); d.journeys[0].steps.pop(); },
    (d) => { d.journeys[0].expectedSteps.reverse(); d.journeys[0].steps.reverse(); },
    (d) => { d.journeys[0].id = "replacement"; },
  ]) {
    const data = journey(); mutate(data);
    assert.equal((await checkJourneys(ctx(data, config))).status, "incomplete");
  }
  assert.equal((await checkJourneys(ctx(journey(), { expectedSteps: {} }))).status, "incomplete");
});

test("same-policy journey and step removal cannot reset prior failed coverage", async () => {
  const original = journey();
  original.journeys[0].steps[1].status = "fail";
  original.journeys.push({ id: "another", expectedSteps: ["ready"], steps: [{ id: "ready", status: "fail", durationMs: 100 }] });
  const baseline = await checkJourneys(ctx(original));
  assert.equal(baseline.status, "review");
  const removedJourney = structuredClone(original); removedJourney.journeys.pop();
  assert.equal((await checkJourneys(ctx(removedJourney, {}, baseline.metrics))).status, "incomplete");
  const removedStep = structuredClone(original);
  removedStep.journeys[0].expectedSteps.pop(); removedStep.journeys[0].steps.pop();
  assert.equal((await checkJourneys(ctx(removedStep, {}, baseline.metrics))).status, "incomplete");
  removedStep.journeys.pop();
  assert.equal((await checkJourneys(ctx(removedStep, { baselineRevision: "approved-scope-2" }, baseline.metrics))).status, "pass");
  const absentDuration = { ...baseline.metrics }; delete absentDuration.maxDurationMs;
  assert.equal((await checkJourneys(ctx(original, {}, absentDuration))).status, "incomplete");
});

test("same-policy performance removal, profile change and malformed baseline fail closed", async () => {
  const original = { complete: true, generatedAt, profile: "desktop", metrics: { lcp: 100, response: 100 } };
  const baseline = await checkPerformance(ctx(original));
  const removed = structuredClone(original); delete removed.metrics.response;
  assert.equal((await checkPerformance(ctx(removed, {}, baseline.metrics))).status, "incomplete");
  assert.equal((await checkPerformance(ctx(removed, { expectedMetrics: ["lcp"] }, baseline.metrics))).status, "pass");
  const profile = { ...original, profile: "mobile" };
  assert.equal((await checkPerformance(ctx(profile, {}, baseline.metrics))).status, "incomplete");
  assert.equal((await checkPerformance(ctx(profile, { profile: "mobile" }, baseline.metrics))).status, "pass");
  assert.equal((await checkPerformance(ctx(profile, { profile: "desktop" }))).status, "incomplete");
  assert.equal((await checkPerformance(ctx(removed, { expectedMetrics: ["lcp", "response"] }))).status, "incomplete");
  for (const change of [{ values: undefined }, { values: [100] }, { values: [NaN, 100] }, { inventory: undefined }]) {
    assert.equal((await checkPerformance(ctx(original, {}, { ...baseline.metrics, ...change }))).status, "incomplete");
  }
  assert.equal((await checkPerformance(ctx(original, {}, {}))).status, "incomplete");
});

test("policy key reordering and export journey reordering do not authorize a reset", async () => {
  const data = journey();
  data.journeys.push({ id: "another", expectedSteps: ["ready"], steps: [{ id: "ready", status: "pass", durationMs: 10 }] });
  const baseline = await checkJourneys(ctx(data, { maxLatencyMs: 1000, maxRegressionPercent: 20 }));
  data.journeys.reverse();
  data.journeys.find((j) => j.id === "test-checkout").steps[0].durationMs = 500;
  const answer = await checkJourneys(ctx(data, { maxRegressionPercent: 20, maxLatencyMs: 1000 }, baseline.metrics));
  assert.equal(answer.status, "review");
  assert.match(answer.messages.join(" "), /regressed/);
});

test("performance missing coverage, values or freshness fails closed", async () => {
  for (const data of [null, { complete: false, generatedAt, metrics: { lcp: 1 } }, { complete: true, generatedAt, metrics: {} }, { complete: true, generatedAt, metrics: { lcp: -1 } }, { complete: true, generatedAt: "old", metrics: { lcp: 1 } }]) assert.equal((await checkPerformance(ctx(data))).status, "incomplete");
  assert.equal((await checkPerformance(ctx({ complete: true, generatedAt, metrics: { lcp: 1 } }, { limits: { absent: 2 } }))).status, "incomplete");
  assert.equal((await checkJourneys({ read: async () => { throw new Error("sensitive detail"); } })).status, "incomplete");
});
