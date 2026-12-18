// Explicit allowlist mirrors the supported check groups in policy.js. Never
// serialize a receipt or interpolate source-provided labels, messages or metrics.
const CHECKS = {
  revenue: ["Revenue & access", "Reconcile payment and access evidence, then review any mismatch."],
  spend: ["AI spend", "Review cost movement and the approved budget against source exports."],
  journeys: ["Customer journeys", "Check the synthetic journey evidence and failed response expectations."],
  performance: ["Performance", "Review measured response times and performance regressions."],
  backups: ["Backup & recovery", "Inspect backup evidence and the latest isolated restore result."],
  dependencies: ["Dependencies", "Review dependency advisories and maintenance evidence."],
  migrations: ["Database changes", "Review migration compatibility and recovery evidence."],
  review: ["Code & repairs", "Review new findings and verify previously repaired issues."],
  configuration: ["Configuration", "Review expected settings and certificate evidence."],
  incidents: ["Incidents", "Review incident categories and the related change timeline."],
};
const STATES = { pass: "Pass", review: "Needs review", incomplete: "Unknown" };
const number = (v) => Number.isSafeInteger(v) && v >= 0 ? v : null;
const own = (v, key) => v && typeof v === "object" && Object.hasOwn(v, key);
const status = (v) => Object.hasOwn(STATES, v) ? v : "incomplete";
const date = (at) => new Date(at).toLocaleString("en-GB", { timeZone: "UTC", day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
const time = (at) => `<time datetime="${new Date(at).toISOString()}">${date(at)} UTC</time>`;
const badge = (state) => `<span class="badge ${state}"><i aria-hidden="true"></i>${STATES[state]}</span>`;
const count = (v) => number(v) === null ? "Unknown" : String(v);

/** Standalone owner digest. Only approved names, statuses, times and hex commits leave this boundary. */
export function weeklyHTML(week, rows, now = Date.now()) {
  if (!Number.isFinite(now) || Math.abs(now) > 8.64e15) throw new Error("Invalid digest time");
  const cutoff = now - 7 * 86400000;
  const safeRows = (Array.isArray(rows) ? rows : []).filter((row) => Number.isFinite(row?.at) && row.at >= cutoff && row.at <= now).sort((a, b) => b.at - a.at);
  const checks = Object.entries(CHECKS).filter(([name]) => own(week?.checks, name) || safeRows.some((row) => own(row.checks, name))).map(([name, [label, action]]) => {
    const bucket = own(week?.checks, name) ? week.checks[name] : null;
    // overview is the summary contract. A missing summary is unknown, even if a
    // row elsewhere happens to have passed.
    return { name, label, action, state: status(bucket?.latest), bucket };
  });
  const reviews = checks.filter((c) => c.state === "review");
  const unknown = checks.filter((c) => c.state === "incomplete");
  const current = week?.stale === false && safeRows.length > 0;
  const concern = reviews.length || unknown.length || !current || !checks.length;
  const shown = safeRows.slice(0, 20);
  const actions = [
    ...(!current ? [{ label: "Restore current coverage", text: "Check the trusted runner, its schedule and required input freshness. An overdue or incomplete run leaves coverage unknown." }] : []),
    ...reviews.map((c) => ({ label: c.label, text: c.action })),
    ...unknown.map((c) => ({ label: c.label, text: "Restore missing or incomplete source evidence, then rerun this check. Unknown coverage cannot establish a pass." })),
    ...(!checks.length ? [{ label: "Establish your first evidence", text: "Confirm the approved checks and complete a trusted run. No supported check results were available for this digest." }] : []),
  ];
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer"><title>Caelo Guard | Weekly owner digest</title>
<style>
:root{color-scheme:light;--navy:#081a48;--coral:#fe6c5e;--paper:#f7f8fc;--muted:#5e6880;--line:#e2e6ef;--green:#246b52}*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--navy);font:15px/1.6 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}main{max-width:1080px;margin:auto;padding:40px 32px 28px}.masthead{display:flex;justify-content:space-between;align-items:center;margin-bottom:36px}.brand{font-weight:760;letter-spacing:-.9px;font-size:26px;display:flex;gap:12px;align-items:center}.edition{font-size:11px;letter-spacing:1.7px;text-transform:uppercase;color:var(--muted)}.hero{position:relative;overflow:hidden;background:var(--navy);color:white;border-radius:20px;padding:44px 44px 36px}.hero:after{content:"";position:absolute;width:240px;height:240px;border:44px solid #ffffff07;border-radius:50%;right:-95px;top:-100px}.eyebrow{font-size:11px;font-weight:700;letter-spacing:2px;text-transform:uppercase;color:var(--coral);margin:0 0 14px}h1{font-weight:620;font-size:clamp(32px,5vw,48px);line-height:1.14;letter-spacing:-1.8px;max-width:650px;margin:0 0 18px}.hero p.description{color:#cbd3e7;max-width:610px;margin:0 0 28px}.range{font-size:12px;color:#cbd3e7;border-top:1px solid #ffffff26;padding-top:18px}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:20px 0 34px}.stat{background:white;border:1px solid var(--line);border-radius:12px;padding:20px}.stat strong{display:block;font-size:30px;line-height:1.1;font-weight:650;letter-spacing:-1px}.stat span{display:block;color:var(--muted);font-size:12px;margin-top:8px}.section-heading{display:flex;align-items:baseline;justify-content:space-between;gap:16px;margin:30px 0 14px}h2{font-size:20px;letter-spacing:-.5px;margin:0}h3{margin:0;font-size:15px;font-weight:650}.caption{color:var(--muted);font-size:12px;margin:0}.panel{background:white;border:1px solid var(--line);border-radius:14px;overflow:hidden}.actions{padding:8px 24px}.action{padding:18px 0;display:grid;grid-template-columns:26px 1fr;gap:12px}.action+.action{border-top:1px solid var(--line)}.index{color:#b24a3f;font-size:12px;padding-top:2px;font-weight:700}.action p{margin:4px 0 0;color:var(--muted);font-size:13px}.calm{padding:22px 24px;color:var(--muted);margin:0}.checks{display:grid;grid-template-columns:repeat(2,1fr);gap:14px}.check{background:white;border:1px solid var(--line);border-radius:12px;padding:20px}.check-top{display:flex;justify-content:space-between;align-items:flex-start;gap:12px}.badge{display:inline-flex;align-items:center;gap:6px;font-size:10px;font-weight:700;line-height:1.3;white-space:nowrap;border-radius:20px;padding:6px 9px;background:#f0f2f7;color:var(--muted)}.badge i{width:5px;height:5px;border-radius:50%;background:currentColor}.badge.pass{background:#edf6f0;color:var(--green)}.badge.review{background:#fff0eb;color:#a13c2f}.badge.incomplete{background:#f0f1f6;color:#596278}.check p{margin:16px 0 0;font-size:12px;color:var(--muted)}.timeline{list-style:none;margin:0;padding:0}.run{padding:18px 24px;display:grid;grid-template-columns:205px 1fr;gap:16px}.run+.run{border-top:1px solid var(--line)}.run time{font-size:12px;font-weight:600}.commit{font:11px ui-monospace,SFMono-Regular,Consolas,monospace;color:var(--muted);display:block;margin-top:3px}.run-checks{display:flex;gap:7px 12px;flex-wrap:wrap;align-items:center}.run-check{font-size:11px;display:inline-flex;align-items:center;gap:5px}.run-check .badge{font-size:9px;padding:4px 6px}.empty{padding:26px;color:var(--muted);margin:0}.note{font-size:11px;color:var(--muted);margin-top:12px}.footer{display:flex;justify-content:space-between;gap:24px;border-top:1px solid var(--line);padding-top:20px;margin-top:36px;color:var(--muted);font-size:11px}.footer strong{color:var(--navy)}@media(max-width:650px){main{padding:24px 16px}.masthead{margin-bottom:24px}.edition{font-size:9px;letter-spacing:1px}.hero{padding:30px 24px;border-radius:14px}.stats{grid-template-columns:repeat(2,1fr);gap:10px}.stat{padding:16px}.checks{grid-template-columns:1fr}.check-top{align-items:center}.section-heading{align-items:flex-start;flex-direction:column;gap:3px}.run{grid-template-columns:1fr;gap:10px;padding:16px 20px}.footer{flex-direction:column;gap:6px}.range{font-size:10px}}@media print{body{background:white;font-size:12px}main{padding:0;max-width:none}.hero{print-color-adjust:exact;-webkit-print-color-adjust:exact;padding:28px}.masthead{margin-bottom:20px}.stats{margin-bottom:20px}.stat,.check,.action,.run{break-inside:avoid}.section-heading{break-after:avoid}.panel{overflow:visible}.footer{margin-top:24px}.hero:after{display:none}}
</style></head><body><main>
<header class="masthead"><div class="brand"><svg width="40" height="40" aria-hidden="true" viewBox="0 0 24 24"><circle cx="12" cy="12" r="12" fill="#ffffff" stroke="none"/><g transform="translate(12 12) scale(1.18) translate(-12 -12)">
  <g transform="translate(1.2 -.195) scale(.9)" fill="none" stroke="#081A48" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
    <path d="M5 7.5 12 12 19 7.5"/>
    <path d="M7.3 12.6 12 15.4 16.7 12.6"/>
    <circle cx="12" cy="19" r="1.7" fill="#081A48" stroke="none"/>
  </g>
</g></svg>caelo<span style="font-size:12px;font-weight:500;letter-spacing:0;color:var(--muted);margin:5px 0 0 2px">Guard</span></div><div class="edition">The owner digest / 7 days</div></header>
<section class="hero" aria-labelledby="digest-title"><p class="eyebrow">Weekly operations review</p><h1 id="digest-title">${concern ? (reviews.length ? "Review " + reviews.map(c=>c.label).slice(0,2).join(" and ")+ "." : "Check your monitoring coverage.") : "Your latest checks<br>are passing."}</h1><p class="description">${concern ? "Start with the checks below. Restore missing evidence before relying on the latest results." : "The latest recorded result for each observed check is passing, with current coverage. Keep the schedule running and review the evidence below."}</p><div class="range">${time(cutoff)} &nbsp; to &nbsp; ${time(now)}</div></section>
<div class="stats" aria-label="Weekly overview"><div class="stat"><strong>${count(week?.runs)}</strong><span>Recorded runs this week</span></div><div class="stat"><strong>${reviews.length}</strong><span>Latest checks needing review</span></div><div class="stat"><strong>${unknown.length}</strong><span>Latest checks with unknown coverage</span></div><div class="stat"><strong>${count(week?.gaps)}</strong><span>Estimated missed intervals</span></div></div>
<div class="section-heading"><h2>Your next actions</h2><p class="caption">${current ? "Latest coverage is current" : "Coverage needs attention"}</p></div>
<section class="panel" aria-label="Next actions">${actions.length ? `<div class="actions">${actions.map((a, i) => `<article class="action"><span class="index">${String(i + 1).padStart(2, "0")}</span><div><h3>${a.label}</h3><p>${a.text}</p></div></article>`).join("")}</div>` : `<p class="calm">No unresolved review or incomplete status is recorded for the observed checks. Keep collecting scheduled evidence; a passing check covers only its approved scope.</p>`}</section>
<div class="section-heading"><h2>Check by check</h2><p class="caption">Latest status, with weekly context</p></div>
<section class="checks" aria-label="Observed checks">${checks.map((c) => `<article class="check"><div class="check-top"><h3>${c.label}</h3>${badge(c.state)}</div><p>${count(c.bucket?.pass)} pass &nbsp; / &nbsp; ${count(c.bucket?.review)} review &nbsp; / &nbsp; ${count(c.bucket?.incomplete)} incomplete runs</p></article>`).join("") || `<p class="empty">No supported check results were recorded.</p>`}</section>
<div class="section-heading"><h2>The evidence timeline</h2><p class="caption">${shown.length} most recent of ${safeRows.length} available runs this week</p></div>
<section class="panel" aria-label="Run timeline">${shown.length ? `<ol class="timeline">${shown.map((row) => {
    const commit = typeof row.commit === "string" && /^[a-f0-9]{7,64}$/i.test(row.commit) ? row.commit.slice(0, 8).toLowerCase() : null;
    const present = Object.entries(CHECKS).filter(([name]) => own(row.checks, name));
    return `<li class="run"><div>${time(row.at)}${commit ? `<span class="commit">Commit ${commit}</span>` : ""}</div><div class="run-checks">${present.map(([name, [label]]) => `<span class="run-check">${label} ${badge(status(row.checks[name]?.status))}</span>`).join("") || `<span class="caption">No supported check evidence in this run</span>`}</div></li>`;
  }).join("")}</ol>` : `<p class="empty">No run evidence is available within this seven-day window.</p>`}</section>
<p class="note">Estimated missed intervals come from the approved schedule and observed runs. They do not establish coverage before the first observed run. A later passing status does not by itself prove a repair.</p>
<footer class="footer"><div><strong>Caelo Guard</strong><br>Evidence for the decisions that stay yours.</div><div>Generated ${time(now)}<br>Offline digest. Only approved check statuses, times and short commit references.</div></footer>
</main></body></html>`;
}
