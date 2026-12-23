// Offline attestations only. This module does not authenticate evidence or run tools.
const DAY = 86400000;
const controls = {
  wazuh_monitoring: 'Review locally retained Wazuh telemetry coverage and alert ownership.',
  sigma_governance: 'Review Sigma provenance, change approval and monitoring coverage evidence.',
  yara_governance: 'Review YARA provenance, change approval and handling policy evidence.',
  osquery_monitoring: 'Review osquery inventory coverage, access and retention evidence.',
  velociraptor_readiness: 'Review Velociraptor collection authorization, access and retention evidence.',
  incident_response: 'Review incident roles, communications, recovery and lessons learned evidence.',
  cis_hardening: 'Review the applicable CIS benchmark version, profile and approved exceptions.',
  ai_approval: 'Review explicit human approval and scope for AI evaluation evidence.',
  ai_isolation: 'Review isolated evaluation environment and data handling evidence.',
  promptfoo_evidence: 'Review locally retained Promptfoo evaluation evidence and limitations.',
  garak_evidence: 'Review locally retained Garak evaluation evidence and limitations.',
  source_review: 'Review human source approval, ownership and release revision evidence.',
  ci_governance: 'Review required CI results, workflow permissions and human release approval.'
};
const ids = Object.keys(controls);
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const own = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
const keysAllowed = (value, keys) => Object.keys(value).every(key => keys.includes(key));
const invalid = () => ({status:'fail', checks:[{id:'schema',status:'fail',next:'Use the fixed controls template schema.'}]});

export function controlsTemplate() {
  return {version:1, controls:Object.fromEntries(ids.map(id => [id, {
    evidence:false, reviewed:false, outcome:'unknown', date:null
  }]))};
}

export function reviewControls(input, now = Date.now()) {
  if (!Number.isFinite(now) || !Number.isFinite(new Date(now).getTime()) ||
      !object(input) || !keysAllowed(input, ['version','controls']) || input.version !== 1 ||
      (own(input,'controls') && (!object(input.controls) || !keysAllowed(input.controls,ids)))) return invalid();
  const checks = ids.map(id => {
    const row = input.controls && own(input.controls,id) ? input.controls[id] : undefined;
    const result = (status, next) => ({id,status,...(next ? {next} : {})});
    if (row === undefined) return result('partial', controls[id]);
    if (!object(row) || !keysAllowed(row,['evidence','reviewed','outcome','date']) ||
        (own(row,'evidence') && typeof row.evidence !== 'boolean') ||
        (own(row,'reviewed') && typeof row.reviewed !== 'boolean') ||
        (own(row,'outcome') && !['pass','fail','unknown'].includes(row.outcome))) {
      return result('fail','Use the fixed control attestation fields.');
    }
    let timestamp;
    if (row.date !== undefined && row.date !== null) {
      if (typeof row.date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(row.date)) return result('fail','Provide a valid UTC calendar date.');
      timestamp = Date.parse(row.date + 'T00:00:00.000Z');
      if (!Number.isFinite(timestamp) || new Date(timestamp).toISOString().slice(0,10) !== row.date || timestamp > now) return result('fail','Provide a valid UTC calendar date.');
    }
    if (row.outcome === 'fail') return result('fail',controls[id]);
    if (row.evidence !== true || row.reviewed !== true || row.outcome !== 'pass' || timestamp === undefined) return result('partial',controls[id]);
    if (now - timestamp > 90 * DAY) return result('partial','Refresh the human reviewed evidence within the local 90 day policy.');
    return result('pass');
  });
  return {status:checks.some(check => check.status === 'fail') ? 'fail' : checks.some(check => check.status === 'partial') ? 'partial' : 'pass',checks};
}
