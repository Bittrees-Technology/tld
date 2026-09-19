import { readEns,observedEns,observedSafe,ethereumClient } from './live.mjs';
import { ROOT,SOURCES } from './policy.mjs';
export {ethereumClient};
const lastGood=new Map();
export async function membershipSources(){return Promise.all([{name:"bittrees.eth",label:"Root controller",address:ROOT},...SOURCES].map(async source=>{
 try{
 const ens=await observedEns(source.name);
 if(ens.resolution.address?.toLowerCase()!==source.address)throw Error('ENS destination changed; controller review required');
 const safe=await observedSafe(source.address);
 if(safe.status!=='observed')throw Error('Safe signer lookup unavailable');
 const result={...source,status:safe.proposers.status==='complete'?'verified':'partial',owners:safe.owners.map(v=>v.toLowerCase()),proposers:safe.proposers.status==='complete'?safe.proposers.delegates.filter(v=>v.status==='current').map(v=>({address:v.delegate.toLowerCase(),expiresAt:v.expiresAt,scope:v.scope,delegator:v.delegator.toLowerCase(),label:v.label})):[],checkedAt:safe.checkedAt,issue:safe.proposers.status==='complete'?null:'Proposers unavailable; signer access remains verified'};if(result.status==='verified')lastGood.set(source.name,result);return result;
 }catch(e){const old=lastGood.get(source.name);return {...source,status:'unavailable',owners:[],proposers:[],issue:e.message==='ENS destination changed; controller review required'?e.message:'Ethereum or Safe service temporarily unavailable. Refreshing automatically.',checkedAt:new Date().toISOString(),lastKnown:e.message!=='ENS destination changed; controller review required'&&old&&Date.now()-Date.parse(old.checkedAt)<300000?old:null};}
}));}
export function displaySources(sources){return sources.map(s=>s.status==='unavailable'&&s.lastKnown?{...s.lastKnown,status:'stale',issue:'Showing last verified data. Live verification is unavailable; cached membership does not grant access.',lastAttemptAt:s.checkedAt}:s);}
export function memberships(principal,sources,now=Date.now()){return sources.flatMap(s=>s.status==='stale'||s.status==='unavailable'?[]:[...(s.owners.includes(principal)?[{domain:s.name,role:'signer'}]:[]),...(s.proposers.some(p=>p.address===principal&&(!p.expiresAt||Date.parse(p.expiresAt)>now))?[{domain:s.name,role:'proposer'}]:[])]);}
export async function verifyRoot(){const ens=await readEns('bittrees.eth');if(ens.resolution.address?.toLowerCase()!==ROOT)throw Object.assign(Error('Controller ENS record changed. Access requires review.'),{status:503});}
