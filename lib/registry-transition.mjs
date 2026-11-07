import {createHash} from 'node:crypto';
import {z} from 'zod';
import {keccak256,toBytes,parseAbi} from 'viem';
import {canonical} from '../shared/signed-action.mjs';
import {policyExpirySeconds} from '../shared/policy-expiry.mjs';
import {ROOT,fail} from './policy.mjs';
import {ethereumClient} from './membership.mjs';
import {
 definitionTransitionSchema, validateDefinitionTransition, definitionTransitionCommitment,
 requireReviewedContinuity, definitionAbi, definitionChecks,
} from './registry-transition-v2.mjs';
export const TRANSITION_PREFIX='b17e01';
export const REGISTRY_RELEASE={"address":"0x08BFBbB5eA8e8a2CE10011dF30f4FC880Cd931FC","runtimeCodeHash":"0xbe0e62570c5f9e16864e688ca27714a81913ca90af89dd19781855dd3e855c08","implementation":"0x41A9edc4aBb67dEA4644194f95b4e71f5e875569","implementationCodeHash":"0x8bdb5a5d975b4857de2874c7c035ecd7d1b6f6dcd34c050da466f081228d7734"};
const id=z.string().regex(/^[a-z][a-z0-9-]{0,47}$/),address=z.string().regex(/^0x[a-fA-F0-9]{40}$/).transform(v=>v.toLowerCase()),hash=z.string().regex(/^0x[a-f0-9]{64}$/i).transform(v=>v.toLowerCase()),expiry=z.string().regex(/^[1-9][0-9]{0,19}$/).refine(v=>BigInt(v)<=2n**64n-1n);
const schema=z.object({version:z.literal(1),chainId:z.literal(1),registry:address,previousPolicyDigest:z.string().regex(/^[a-f0-9]{64}$/),projects:z.array(z.object({id,manifest:hash,enabled:z.literal(true)}).strict()).min(1).max(64),appointments:z.array(z.object({project:id,wallet:address,role:z.enum(['superadmin','admin']),expiresAt:expiry,parent:address.optional()}).strict()).min(1).max(128),absentAdmins:z.array(z.object({project:id,wallet:address}).strict()).max(64)}).strict();
const schemaV2=definitionTransitionSchema(schema);
export function parseRegistryTransition(input){
 const r=(input?.version===2?schemaV2:schema).parse(input),projects=new Set(r.projects.map(p=>p.id)),appointments=new Set(r.appointments.map(a=>[a.project,a.wallet,a.role].join(':'))),absent=new Set(r.absentAdmins.map(a=>a.project+':'+a.wallet));
 if(r.registry!==REGISTRY_RELEASE.address.toLowerCase()||projects.size!==r.projects.length||appointments.size!==r.appointments.length||absent.size!==r.absentAdmins.length||r.appointments.some(a=>!projects.has(a.project)||(a.role==='admin')!==Boolean(a.parent))||r.absentAdmins.some(a=>!projects.has(a.project)||appointments.has([a.project,a.wallet,'admin'].join(':'))))throw fail('Invalid registry activation requirements',400);
 if(r.version===2)validateDefinitionTransition(r,projects);
 return r;
}
// A reserved signed policy nonce commits to the complete safety requirements.
// Removing requirements cannot turn this policy into an ordinary auto-activation.
export function registryTransitionNonce(input){const r=parseRegistryTransition(input);const digest=r.version===2?definitionTransitionCommitment(r):createHash('sha256').update('Bittrees registry transition v1\n'+canonical(r)).digest('hex');return TRANSITION_PREFIX+digest.slice(TRANSITION_PREFIX.length);}
export function requireRegistryTransition(policy,input){
 if(typeof policy?.nonce!=='string')throw fail('Stored policy nonce is invalid',409);
 if(!policy.nonce.startsWith(TRANSITION_PREFIX)){if(input!==undefined&&input!==null)throw fail('Registry requirements must be committed by the policy nonce',409);return null;}
 if(!input)throw fail('This policy requires its signed registry activation requirements',409);
 const r=parseRegistryTransition(input);if(registryTransitionNonce(r)!==policy.nonce||r.previousPolicyDigest!==policy.previousDigest)throw fail('Registry activation requirements do not match the signed policy',409);
 if(r.version===2)requireReviewedContinuity(r);
 return r;
}
const abi=parseAbi(['function ROOT() view returns(address)','function policyDigest() view returns(bytes32)','function policyExpiresAt() view returns(uint64)','function paused() view returns(bool)','function projects(bytes32) view returns(bytes32,uint64,bool)','function isSuperadmin(bytes32,address) view returns(bool)','function isAdmin(bytes32,address) view returns(bool)','function superadmins(bytes32,address) view returns(uint64,uint64,uint64,uint64,uint64)','function administrators(bytes32,address) view returns(address,uint64,uint64,uint64,uint64,uint64)']);
const abiV2=[...abi,...definitionAbi];
const projectKey=id=>keccak256(toBytes('bittrees.project.'+id+'.v1')),slot='0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
export async function verifyRegistryTransition(policy,input,digest,{client=ethereumClient(),release=REGISTRY_RELEASE}={}){
 const r=requireRegistryTransition(policy,input);if(!r)return null;
 const check=v=>{if(!v)throw fail('Linked registry changes are incomplete, not finalized or no longer current. The policy remains pending.',409);};
 check(await client.getChainId()===1);const [final,latest]=await Promise.all([client.getBlock({blockTag:'finalized'}),client.getBlock({blockTag:'latest'})]);check(final.number<=latest.number&&Math.abs(Date.now()-Number(latest.timestamp)*1000)<60000);
 for(const blockNumber of [...new Set([final.number,latest.number])]){
  const read=(functionName,args=[])=>client.readContract({address:r.registry,abi:r.version===2?abiV2:abi,functionName,args,blockNumber});
  const [proxy,implementation,code,root,head,expires,paused]=await Promise.all([client.getCode({address:r.registry,blockNumber}),client.getStorageAt({address:r.registry,slot,blockNumber}),client.getCode({address:release.implementation,blockNumber}),read('ROOT'),read('policyDigest'),read('policyExpiresAt'),read('paused')]);
  check(proxy&&keccak256(proxy)===release.runtimeCodeHash&&implementation&&('0x'+implementation.slice(-40)).toLowerCase()===release.implementation.toLowerCase()&&code&&keccak256(code)===release.implementationCodeHash&&root.toLowerCase()===ROOT&&head.toLowerCase()==='0x'+digest&&expires===policyExpirySeconds(policy.expiresAt)&&!paused);
  const tasks=[...r.projects.map(p=>async()=>{const state=await read('projects',[projectKey(p.id)]);check(state[0]===p.manifest&&state[2]&&(r.version===1||state[1]===BigInt(p.epoch)));}),...r.appointments.map(a=>async()=>{const args=[projectKey(a.project),a.wallet],superadmin=a.role==='superadmin';const [active,raw]=await Promise.all([read(superadmin?'isSuperadmin':'isAdmin',args),read(superadmin?'superadmins':'administrators',args)]);check(active&&String(raw[superadmin?0:2])===a.expiresAt&&(superadmin||raw[0].toLowerCase()===a.parent));
  if(r.version===2){
   const project=r.projects.find(p=>p.id===a.project);
   check(raw[superadmin?3:4]===BigInt(r.previousEpoch)+1n&&raw[superadmin?4:5]===BigInt(project.epoch));
  }}),...r.absentAdmins.map(a=>async()=>check(!await read('isAdmin',[projectKey(a.project),a.wallet])))];
  if(r.version===2)tasks.push(...definitionChecks(r,projectKey,read,check));
  for(let i=0;i<tasks.length;i+=8)await Promise.all(tasks.slice(i,i+8).map(f=>f()));
 }
 check((await client.getBlock({blockNumber:final.number})).hash===final.hash);check((await client.getBlock({blockNumber:latest.number})).hash===latest.hash);
 return {registry:r.registry,finalizedBlockNumber:String(final.number),latestBlockNumber:String(latest.number),projects:r.projects.length,appointments:r.appointments.length,absentAdmins:r.absentAdmins.length,requirementsNonce:policy.nonce,...(r.version===2?{version:2,definitions:r.definitions.length,operationalAppointments:r.operationalAppointments.length,continuityCommitment:definitionTransitionCommitment(r)}:{})};
}
