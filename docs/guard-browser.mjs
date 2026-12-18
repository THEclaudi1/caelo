/**
 * Import only into your existing trusted synthetic browser suite. No file
 * loading, networking or code evaluation. The operator provides each callback.
 * A failed assertion stops that journey, and any unexecuted steps remain
 * missing rather than being synthesized as successes.
 */
export async function measureJourneys(scenarios) {
  if(!Array.isArray(scenarios)||!scenarios.length) throw new Error("Supply a trusted scenario list.");
  const ids=new Set();
  for(const scenario of scenarios) {
    if(typeof scenario.id!=="string" || !scenario.id || ids.has(scenario.id) ||
      !Array.isArray(scenario.steps) || !scenario.steps.length ||
      !scenario.steps.every(s=>typeof s.id==="string" && s.id && typeof s.run==="function") ||
      new Set(scenario.steps.map(s=>s.id)).size!==scenario.steps.length) throw new Error("Check journey and step definitions.");
    ids.add(scenario.id);
  }
  const journeys=[];
  let complete=true;
  for(const {id,steps} of scenarios) {
    const measured={id,expectedSteps:steps.map(s=>s.id),steps:[]};
    for(const step of steps) {
      const start=performance.now();
      let status="fail";
      try { if(await step.run()===true) status="pass"; } catch { /* Never copy browser errors into an export. */ }
      measured.steps.push({id:step.id,status,durationMs:Math.round(performance.now()-start)});
      if(status==="fail") break;
    }
    if(measured.steps.length!==steps.length) complete=false;
    journeys.push(measured);
  }
  return {generatedAt:new Date().toISOString(),complete,journeys};
}
