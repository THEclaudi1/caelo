const intents = {
  revenue: /\b(?:revenue|payments?|paying|access|renewals?|refunds?|subscriptions?|cancellations?|cancelled)\b/i,
  spend: /\b(?:ai|model|token|api)\s+(?:costs?|usage|spend(?:ing)?|expenses?|budget)|\bbudget\b/i,
  journeys: /\b(?:sign[ -]?(?:in|up)|login|checkout|journeys?|uptime|certificate|password recovery)\b/i,
  performance: /\b(?:latency|speed|performance|load time|slow)\b/i,
  backups: /\b(?:backups?|restore|recovery drill)\b/i,
  dependencies: /\b(?:dependencies|dependency|packages?|advisories)\b/i,
  migrations: /\b(?:migrations?|schema|database changes)\b/i,
  review: /\b(?:code|release|regressions?|repairs?|pull requests?|changes)\b/i,
  configuration: /\b(?:drift|config(?:uration)?|settings?|environment variables?)\b/i,
  incidents: /\b(?:incidents?|errors?|outages?)\b/i,
};
export const record = x => !!x && typeof x === "object" && !Array.isArray(x);
export function fields(x, allowed) {
  if (!record(x) || !Object.keys(x).every(k=>allowed.includes(k))) throw new Error("Unexpected fields");
}
export function validate(policy, repo) {
  fields(policy, ["version","repository","intervalHours","checks"]);
  fields(policy.checks,Object.keys(intents));
  if (policy.version !== 1 || !repo || policy.repository !== repo || !Number.isInteger(policy.intervalHours) ||
      policy.intervalHours < 1 || policy.intervalHours > 168 || !Object.keys(policy.checks).length ||
      !Object.values(policy.checks).every(record)) throw new Error("Invalid Guard policy");
  return policy;
}
// This tool maps phrases to supported check groups. It never approves a rule or chooses a network target.
export function propose(request) {
  if (typeof request !== "string" || !request.trim() || request.length>2000) throw new Error();
  const checks={}, unsupported=[], recognized=[];
  const clauses=request.split(/(?:[.!?;,\n](?!\d)|\band\b)/i).filter(s=>s.trim());
  const singleAmount=(request.match(/\$/g)||[]).length===1;
  for (const [index,clause] of clauses.entries()) {
    const found=Object.keys(intents).filter(k=>intents[k].test(clause));
    const reasons=[];
    const negative=/\b(?:ignore|disable|without|skip|not|never|don't|exclude)\b/i.test(clause);
    if (!found.length) reasons.push("no matching check");
    if (negative) reasons.push("negation or exclusions");
    if (/\b(?:except|unless|only|trial|excluding|per|each|every|individual)\b/i.test(clause)) reasons.push("exceptions or per-customer rules");
    if (/\b(?:immediately|instantly|always|hourly|daily|weekly|monthly|minute[s]?|second[s]?)\b/i.test(clause)) reasons.push("timing and scheduling");
    const amount=/\b(?:below|under|limit(?:ed)? to|budget(?: of)?|at most|above|exceeds?)\s*\$(\d{1,12}(?:\.\d{1,6})?)(?:\s+(?:a month|a day))?\s*$/i.exec(clause);
    const budget=singleAmount && found.length===1 && found[0]==="spend" && amount && !reasons.length;
    if(!budget && /[\d$%<>]|\b(?:drops?|below|under|above|exceeds?|increase[sd]?)\b/i.test(clause)) reasons.push("custom thresholds");
    if(/\b(?:refund automatically|roll back|rollback|auto.?fix|shut down|charge|email|text me|block|stop spending)\b/i.test(clause))
      reasons.push("automatic actions or delivery instructions");
    if(!negative && found.length) {
      for(const name of found) checks[name] ??= {};
      if(budget) checks.spend.budgetUSD=amount[1];
      recognized.push({clause:index+1,groups:found,...(budget?{budgetUSD:amount[1]}:{})});
    }
    if(reasons.length) unsupported.push({clause:index+1,reason:reasons.join(", ")});
  }
  const draft=Object.keys(checks).length ? {version:1,repository:"REPLACE_WITH_OWNER/REPO",intervalHours:24,checks} : null;
  return {approved:false, draft, recognized, unsupported, unmatchedClauses:unsupported.map(x=>x.clause),
    limits:["Only the displayed check groups and explicit USD limit are proposed. Review every original clause, especially exceptions, dates and thresholds.",
      "Budget covers the supplied export window. Supply a matching window yourself. Add trusted data sources, configuration keys and any journey steps before activation.",
      "No checks have been enabled. Confirm the repository, checks and schedule before saving policy.json outside the project."]};
}
