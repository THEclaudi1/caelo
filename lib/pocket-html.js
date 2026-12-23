// Static, local-only report. Accept only the reviewer's normalized fields.
const escape = value => String(value).replace(/[&<>"']/g, c => ({
  "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"
})[c]);
const labels = {fail:"Review required", partial:"Evidence incomplete", pass:"Supplied evidence passed"};
function title(id) {
  const titles = {
    twoFactor:"Organization two-factor authentication", protectedBranch:"Release branch protection",
    dependabotSecurityUpdates:"Dependabot security updates", branchReviews:"Required pull request reviews",
    codeOwners:"Code owner approval", statusChecks:"Required CI checks", pinnedActions:"Pinned GitHub Actions",
    readOnlyActions:"Read-only Actions token", appAccessReviewed:"App and token access",
    secretReports:"Secrets reports", supplyReports:"Supply chain reports", sourceReports:"Source code reports",
    ownerRead:"Record owner access", anonymousDenied:"Anonymous access denied", adminOnly:"Administrator access",
    reports:"Overall SARIF coverage", revision:"Expected commit", freshness:"Evidence collection time",
    ai_approval:"AI evaluation approval", ai_isolation:"AI evaluation isolation", cis_hardening:"CIS hardening",
    ci_governance:"CI governance", yara_governance:"YARA governance", promptfoo_evidence:"Promptfoo evidence",
    osquery_monitoring:"osquery monitoring", nativeReports:"Native report review"
  };
  if (Object.hasOwn(titles,id)) return titles[id];
  const name = id.replace(/_/g," ").replace(/[A-Z]/g, c => " " + c.toLowerCase());
  return name.charAt(0).toUpperCase() + name.slice(1);
}

export function renderReview(report, revision) {
  const checks = report.checks || [];
  const grouped = ["fail","partial","pass"].map(key => checks.filter(c => c.status === key));
  const sections = grouped.map((rows, i) => {
    if (!rows.length) return "";
    const heading = ["Needs attention","Missing or incomplete","Verified in this packet"][i];
    return '<section><h2>' + heading + ' (' + rows.length + ')</h2><ul>' +
      rows.map(row => '<li><strong>' + escape(title(row.id)) + '</strong>' +
        (row.next ? '<p>' + escape(row.next) + '</p>' : '') + '</li>').join("") +
      '</ul></section>';
  }).join("");
  const counts = ["Failed","Incomplete","Passed"].map((label,i) =>
    '<div><b>' + grouped[i].length + '</b>' + label + '</div>').join("");
  const reports = report.reports?.map(item =>
    '<li><strong>' + escape(item.tools.join(", ") || "Unverified report") + '</strong><p>' +
    escape(labels[item.status]) + ' (' + item.results + (item.results === 1 ? ' reported result' : ' reported results') + ')' + (item.excludedRuns ? ' | Excluded runs without matching revision evidence: ' + item.excludedRuns : '') + '</p></li>').join("");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Caelo Pocket | Evidence review</title>
<style>
*{box-sizing:border-box}body{background:#fef7f0;color:#081a48;margin:0;font:16px/1.5 system-ui,sans-serif}
main{margin:auto;max-width:850px;padding:clamp(16px,5vw,54px)}header{border-top:5px solid #fe6c5e;padding-top:20px}
h1{font-size:clamp(27px,5vw,46px);line-height:1.1;letter-spacing:-.035em;margin:20px 0 12px}
code{overflow-wrap:anywhere;font-size:.86rem}aside{display:flex;gap:16px;margin:24px 0;padding:20px 0;border-block:1px solid #c7c9ce}
aside div{flex:1;font-size:clamp(12px,3.5vw,15px)}b{display:block;font-size:28px}
h2{font-size:19px;margin:32px 0 10px}ul{list-style:none;margin:0;padding:0 18px;background:white;border:1px solid #e1dfdc;border-radius:12px}
li{padding:14px 0;break-inside:avoid}li+li{border-top:1px solid #e5e7ed}p{margin:4px 0;color:#41516a}
footer{border-top:1px solid #c7c9ce;margin-top:32px;padding-top:16px;font-size:14px}
@media print{body{background:white}main{padding:0}h2{break-after:avoid}}
</style></head><body><main><header><strong>Caelo Pocket</strong> / Offline review
<h1>${escape(labels[report.status])}</h1>
<code>Expected revision ${escape(revision)}</code></header>
${report.error ? '<p>' + escape(report.error) + '</p>' : '<aside>' + counts + '</aside>'}
${checks.length === 2 ? "<p>Revision or collection time could not be verified. Remaining checks were not evaluated.</p>" : ""}
${sections}
${reports ? '<section><h2>Report summaries</h2><ul>' + reports + '</ul></section>' : ''}
<footer>Only the supplied evidence was reviewed. Verify the original records, revision and coverage independently. No target was tested.</footer>
</main></body></html>`;
}
