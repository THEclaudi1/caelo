// Exact, bounded versions only. Updates must target a stable release.
export function parseVersion(value) {
  if (typeof value !== 'string' || value.length > 256) return null;
  const [version,build,...extra]=value.split('+');
  const valid=id=>/^[a-zA-Z0-9-]+$/.test(id);
  if (extra.length || (build!==undefined && !build.split('.').every(valid))) return null;
  const dash=version.indexOf('-');
  const core=dash<0?version:version.slice(0,dash);
  if (!/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(core)) return null;
  const numbers=core.split('.').map(Number);
  if (!numbers.every(Number.isSafeInteger)) return null;
  if (dash>=0 && !version.slice(dash+1).split('.').every(id=>valid(id)&&!/^0\d+$/.test(id))) return null;
  return {numbers,prerelease:dash>=0};
}

export function newerStable(current,latest) {
  if (current===latest) return false;
  const a=parseVersion(current), b=parseVersion(latest);
  if (!a || !b || b.prerelease) throw new Error('Unsupported update target');
  for (let i=0;i<3;i++) {
    if (a.numbers[i]!==b.numbers[i]) return a.numbers[i]<b.numbers[i];
  }
  return a.prerelease;
}

export function packageIdentity(location,entry) {
  if (!/^(?:node_modules\/(?:@[^/]+\/)?[^/]+\/)*node_modules\/(?:@[^/]+\/)?[^/]+$/.test(location)) return null;
  const tail=location.slice(location.lastIndexOf('node_modules/')+13);
  const name=Object.hasOwn(entry,'name')?entry.name:tail;
  const valid=value=>typeof value==='string' && value.length<=214 && /^(?:@[a-z0-9_~-][a-z0-9_.~-]*\/)?[a-z0-9_~-][a-z0-9_.~-]*$/i.test(value);
  return valid(name)&&valid(tail)?{name,alias:name!==tail}:null;
}
