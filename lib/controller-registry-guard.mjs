import {keccak256,toBytes,parseAbi} from 'viem';
import {registryProjects,registryBindingStatus} from '../shared/registry-policy-binding.mjs';
import release from '../shared/controller-registry-release.json' with {type:'json'};
import {policyExpirySeconds} from '../shared/policy-expiry.mjs';
import {ROOT,fail} from './policy.mjs';
import {policyDigest} from './shared-authority.mjs';
import {ethereumClient} from './membership.mjs';
import {verifyRegistryTransition} from './registry-transition.mjs';

const slot='0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
const adminSlot='0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103';
const adminAbi=parseAbi(['function owner() view returns(address)']);
const hash=value=>typeof value==='string'&&/^0x[a-f0-9]{64}$/i.test(value)&&!/^0x0{64}$/.test(value);
const abi=parseAbi(['function ROOT() view returns(address)','function policyDigest() view returns(bytes32)','function policyExpiresAt() view returns(uint64)','function paused() view returns(bool)','function projects(bytes32) view returns(bytes32,uint64,bool)']);
const failures=new WeakSet();
const reject=reason=>{const error=fail('Controller registry verification failed ('+reason+'). Inspect the recorded approval and independently reviewed recovery; no policy was changed.',409);failures.add(error);throw error;};

// V1 omits operational continuity; V2 is specific to CryptoDirectory. Neither
// proves a complete all-project roster. Do not manufacture a generic acceptance
// path or retrofit a nonce onto an already recorded approval.
export function requireCompleteControllerContinuity(){
 throw fail('New policy digests require a separately reviewed complete registry continuity package covering all projects, operational issuers and parent appointments. Generic continuity preparation is not available; V1/V2 and ordinary nonces are insufficient. No proposal or policy was changed.',409);
}

export async function verifyControllerPolicyRegistry(document,transition,digest,options={}){
 const binding=await verifyControllerRegistry(document,digest,options);
 const linked=await verifyRegistryTransition(document,transition,digest,options);
 return {...(linked||{}),binding};
}

// Fresh authority observation, never a cache or an implicit source grant.
export async function verifyControllerRegistry(document,digest,options={}){
 try{return await observeControllerRegistry(document,digest,options);}catch(error){
  if(failures.has(error))throw error;
  // Provider status codes (e.g. 429) must not expose configured RPC URLs/keys
  // through the API or MCP error path.
  throw fail('Controller registry verification is unavailable. No policy was changed.',503);
 }
}
async function observeControllerRegistry(document,digest,{
 candidate=null,client=ethereumClient(),pins=release,now=()=>Date.now(),
}={}){
 if(!document||policyDigest(document)!==digest)reject('policy-document-mismatch');
 let projects;try{projects=registryProjects(document,candidate,pins.enabledProjects);}catch{reject('unavailable');}
 if(!projects.length)reject('missing-reviewed-projects');
 if(projects.some(p=>!pins.enabledProjects.includes(p)))reject('unreviewed-project');
 const started=now(),expectedExpiry=policyExpirySeconds(document.expiresAt);
 if(await client.getChainId()!==1)reject('chain-mismatch');
 const [final,latest]=await Promise.all([client.getBlock({blockTag:'finalized'}),client.getBlock({blockTag:'latest'})]);
 if(!hash(final.hash)||!hash(latest.hash)||typeof final.number!=='bigint'||typeof latest.number!=='bigint'||typeof latest.timestamp!=='bigint'||final.number<BigInt(pins.deploymentBlock)||final.number>latest.number||Math.abs(started-Number(latest.timestamp)*1000)>60000)reject('stale-chain');
 let projectState;
 for(const blockNumber of [...new Set([final.number,latest.number])]){
  const contracts=['ROOT','policyDigest','policyExpiresAt','paused'].map(functionName=>({address:pins.address,abi,functionName}));
  contracts.push({address:pins.proxyAdmin,abi:adminAbi,functionName:'owner'});
  contracts.push(...projects.map(p=>({address:pins.address,abi,functionName:'projects',args:[keccak256(toBytes('bittrees.project.'+p+'.v1'))]})));
  const [proxy,implementation,code,admin,adminCode,values]=await Promise.all([
   client.getCode({address:pins.address,blockNumber}),client.getStorageAt({address:pins.address,slot,blockNumber}),
   client.getCode({address:pins.implementation,blockNumber}),client.getStorageAt({address:pins.address,slot:adminSlot,blockNumber}),
   client.getCode({address:pins.proxyAdmin,blockNumber}),client.multicall({contracts,blockNumber,allowFailure:false,batchSize:8000}),
  ]);
  if(!proxy||keccak256(proxy)!==pins.runtimeCodeHash||!code||keccak256(code)!==pins.implementationCodeHash||
   implementation?.slice(-40).toLowerCase()!==pins.implementation.slice(2).toLowerCase()||values[0]?.toLowerCase()!==ROOT||
   admin?.slice(-40).toLowerCase()!==pins.proxyAdmin.slice(2).toLowerCase()||!adminCode||keccak256(adminCode)!==pins.proxyAdminCodeHash||values[4]?.toLowerCase()!==ROOT)reject('deployment-mismatch');
  if(values.length!==5+projects.length)reject('incomplete-observation');
  const rows=values.slice(5);
  if(rows.some(row=>!hash(row?.[0])||typeof row[1]!=='bigint'||row[1]<1n||row[1]>=2n**64n)||
   (projectState&&rows.some((row,i)=>row[0]!==projectState[i][0]||row[1]!==projectState[i][1])))reject('project-state-not-final');
  projectState=rows;
  for(let i=0;i<projects.length;i++){
   const status=registryBindingStatus({policyDigest:digest,expectedExpiry,digest:values[1],expiry:values[2],paused:values[3],enabled:rows[i]?.[2],now:now()});
   if(status!=='current')reject(projects[i]+':'+status);
  }
 }
 const [finalAgain,latestAgain]=await Promise.all([client.getBlock({blockNumber:final.number}),client.getBlock({blockNumber:latest.number})]);
 // Acceptance age only: the existing HTTP transport bounds each request to 8s,
 // retryCount=0, with no automatic alternate-provider/paid fallback.
 if(finalAgain.hash!==final.hash||latestAgain.hash!==latest.hash||now()-started>8000)reject('changed-or-expired-observation');
 return {version:1,policyDigest:digest,projects,finalizedBlockNumber:String(final.number),latestBlockNumber:String(latest.number),checkedAt:now(),appointmentContinuityVerified:false,grantsAuthority:false};
}
