import {readEns,readSafe,cachedObservation} from './live.mjs';
export async function observeProject(project,chainId,{resolve=readEns,inspect=readSafe,cache=cachedObservation}={}){
 if(!project.ens)return {status:'not-configured',checkedAt:new Date().toISOString(),address:null};
 try{
  const ens=await cache('project-observation:ens:'+project.ens,()=>resolve(project.ens,{allowExternal:true}),Date.now(),300000);
  if(ens.status==='unavailable'||ens.resolution.status==='unavailable')return {status:'unavailable',checkedAt:ens.checkedAt,address:null};
  const address=ens.resolution.address?.toLowerCase()||null;
  if(!address)return {status:'no-address',checkedAt:ens.checkedAt,address:null,ensOwner:ens.registryOwner};
  const safe=await cache(`project-observation:safe:${chainId}:${address}`,()=>inspect(address,{chainId,includeProposers:false}),Date.now(),300000);
  const isSafe=safe.status==='observed'&&!!safe.version&&safe.nonce!==null;
  return {status:isSafe?'safe-found':safe.status==='no-contract'?'wallet-address':'unverified-contract',checkedAt:safe.checkedAt,address,ensOwner:ens.registryOwner,threshold:isSafe?safe.threshold:null,owners:isSafe?safe.owners:null,version:isSafe?safe.version:null,matchesAssignment:project.safe?address===project.safe.address.toLowerCase():null};
 }catch{return {status:'unavailable',checkedAt:new Date().toISOString(),address:null,message:'On-chain check unavailable. Existing assignments are unchanged.'}}
}
