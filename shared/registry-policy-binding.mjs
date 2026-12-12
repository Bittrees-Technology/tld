// Both the predecessor and the candidate matter. Never infer enrollment from
// this inventory or drop a dependency because the candidate removed a scope.
export function registryProjects(currentDocument,candidateDocument,enabledProjects){
 if(!Array.isArray(enabledProjects))throw Error('Missing reviewed registry projects');
 const projects=new Set();
 const include=id=>{
  if(typeof id!=='string'||!/^[a-z0-9][a-z0-9-]*$/.test(id))throw Error('Invalid registry project');
  projects.add(id);
 };
 enabledProjects.forEach(include);
 for(const doc of [currentDocument,candidateDocument]){
  if(doc===null)continue; // explicitly absent predecessor or candidate
  if(!Array.isArray(doc?.scopes))throw Error('Missing policy scopes');
  for(const scope of doc.scopes){
   if(typeof scope?.id!=='string')throw Error('Invalid policy scope');
   if(scope.id.startsWith('ecosystem.'))include(scope.id.slice(10));
  }
 }
 return [...projects].sort();
}

// Pure comparison only. Call with verified latest AND finalized observations.
// Policy expiry is uint64 seconds, including the approved no-expiry marker.
export const bindingStatuses=Object.freeze(['current','policy-digest-mismatch',
 'policy-expiry-mismatch','policy-expired','registry-paused','project-disabled','unavailable']);
export function registryBindingStatus({policyDigest,expectedExpiry,digest,expiry,paused,enabled,now}={}){
 const seconds=v=>typeof v==='bigint'&&v>=0n&&v<2n**64n;
 if(typeof policyDigest!=='string'||!/^[a-f0-9]{64}$/.test(policyDigest)||
    typeof digest!=='string'||!/^0x[a-f0-9]{64}$/.test(digest)||
    !seconds(expiry)||!seconds(expectedExpiry)||typeof paused!=='boolean'||typeof enabled!=='boolean'||
    !Number.isSafeInteger(now)||now<0)return 'unavailable';
 if(digest!=='0x'+policyDigest)return 'policy-digest-mismatch';
 if(expiry!==expectedExpiry)return 'policy-expiry-mismatch';
 if(expiry*1000n<=BigInt(now))return 'policy-expired';
 if(paused)return 'registry-paused';
 if(!enabled)return 'project-disabled';
 return 'current';
}
