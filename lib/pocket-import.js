// Offline, count-only adapters for supplied JSON-parsed defensive reports.
const TOOLS = new Set(['caelo', 'semgrep', 'gitleaks', 'trivy', 'checkov', 'trufflehog']);
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const text = value => typeof value === 'string' && value.trim().length > 0;
const list = value => Array.isArray(value) && value.length <= 10000;

/** Never authenticates a report, executes a producer, or returns report text. */
export function summarizeNative(tool, input) {
  const name = typeof tool === 'string' && tool.length <= 100 ? tool.trim().toLowerCase() : 'other';
  const summary = { status: 'partial', tools: [TOOLS.has(name) ? name : 'other'], results: 0, runs: 0 };
  if (!TOOLS.has(name)) return summary;
  function count(rows, valid) {
    if (!list(rows) || summary.results + rows.length > 10000) return;
    for (const row of rows) {
      if (object(row) && valid(row)) summary.results++;
    }
  }
  if (name === 'caelo') {
    if (!object(input) || !['completed','partial'].includes(input.status) ||
        !Number.isSafeInteger(input.examined) || input.examined < 0 || !list(input.hits) ||
        !object(input.gaps) || !input.hits.every(object)) return summary;
    summary.runs = 1;
    summary.coverage = input.status;
    summary.results = input.hits.length;
  } else if (name === 'gitleaks' || name === 'trufflehog') {
    if (!list(input)) return summary;
    summary.runs = 1;
    count(input, name === 'gitleaks'
      ? row => text(row.RuleID) && text(row.File)
      : row => text(row.DetectorName) && typeof row.Verified === 'boolean');
  } else if (name === 'semgrep') {
    if (!object(input) || !list(input.results)) return summary;
    summary.runs = 1;
    count(input.results, row => text(row.check_id) && text(row.path));
  } else if (name === 'trivy') {
    if (!object(input) || input.SchemaVersion !== 2 || !list(input.Results)) return summary;
    summary.runs = 1;
    for (const result of input.Results) {
      if (!object(result) || !text(result.Target)) continue;
      for (const [key, id] of [['Vulnerabilities', 'VulnerabilityID'], ['Secrets', 'RuleID']]) {
        if (result[key] !== undefined) count(result[key], row => text(row[id]));
      }
      if (result.Misconfigurations !== undefined) {
        if (list(result.Misconfigurations)) {
          const failed = [];
          for (const row of result.Misconfigurations) {
            if (object(row) && row.Status === 'FAIL' && text(row.ID)) failed.push(row);
          }
          count(failed, () => true);
        }
      }
      // Other categories are outside this subset and cannot establish a pass.
    }
  } else {
    const reports = Array.isArray(input) ? input : [input];
    if (!list(reports) || reports.length > 100) return summary;
    for (const report of reports) {
      if (!object(report) || !text(report.check_type) || !object(report.results) || !list(report.results.failed_checks)) {
        continue;
      }
      summary.runs++;
      count(report.results.failed_checks, row => text(row.check_id) &&
        (row.check_result === undefined || object(row.check_result) && row.check_result.result === 'FAILED'));
    }
  }
  if (summary.results > 0) summary.status = 'fail';
  return summary;
}
