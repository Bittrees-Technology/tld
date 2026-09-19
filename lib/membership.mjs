import { readEns,readSafe,cachedObservation,ethereumClient } from './live.mjs';
import { ROOT,SOURCES } from './policy.mjs';
export {ethereumClient};
export async function membershipSources(){return Promise.all([{name:"bittrees.eth",label:"Root controller",address:ROOT},...SOURCES].map(source=>cachedObservation('membership:'+source.name,async()=>{
 try{
 const ens=await readEns(source.name);
 if(ens.resolution.address?.toLowerCase()!==source.address)throw Error('ENS destination changed; controller review required');
 const safe=await readSafe(source.address);
 if(safe.status!=='observed')throw Error('Safe signer lookup unavailable');
 return {...source,status:safe.proposers.status==='complete'?'verified':'partial',owners:safe.owners.map(v=>v.toLowerCase()),proposers:safe.proposers.status==='complete'?safe.proposers.delegates.filter(v=>v.status==='current').map(v=>({address:v.delegate.toLowerCase(),expiresAt:v.expiresAt,scope:v.scope,delegator:v.delegator.toLowerCase(),label:v.label})):[],checkedAt:safe.checkedAt,issue:safe.proposers.status==='complete'?null:'Proposers unavailable; signer access remains verified'};
 }catch(e){return {...source,status:'unavailable',owners:[],proposers:[],issue:e.message,checkedAt:new Date().toISOString()};}
})));}
export function memberships(principal,sources,now=Date.now()){return sources.flatMap(s=>[...(s.owners.includes(principal)?[{domain:s.name,role:'signer'}]:[]),...(s.proposers.some(p=>p.address===principal&&(!p.expiresAt||Date.parse(p.expiresAt)>now))?[{domain:s.name,role:'proposer'}]:[])]);}
export async function verifyRoot(){const ens=await readEns('bittrees.eth');if(ens.resolution.address?.toLowerCase()!==ROOT)throw Object.assign(Error('Controller ENS record changed. Access requires review.'),{status:503});}
