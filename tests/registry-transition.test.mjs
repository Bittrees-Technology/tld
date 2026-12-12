import {registryFixture} from './helpers/controller-registry-fixture.mjs';
import test from 'node:test';import assert from 'node:assert/strict';import {keccak256,toBytes} from 'viem';
import {parseRegistryTransition,registryTransitionNonce,requireRegistryTransition,verifyRegistryTransition,REGISTRY_RELEASE} from '../lib/registry-transition.mjs';
import {policyExpirySeconds} from '../shared/policy-expiry.mjs';import {ROOT} from '../lib/policy.mjs';
import {activateController} from '../lib/controller.mjs';import {parsePolicy,policyMessage,policyDigest} from '../lib/shared-authority.mjs';
const wallet='0x'+'2'.repeat(40),zero='0x'+'0'.repeat(40),absent='0x'+'3'.repeat(40),manifest='0x'+'1'.repeat(64),digest='a'.repeat(64),expires='18446744073709551615';
const transition=()=>({version:1,chainId:1,registry:REGISTRY_RELEASE.address,previousPolicyDigest:'b'.repeat(64),projects:[{id:'calendar',manifest,enabled:true}],appointments:[{project:'calendar',wallet,role:'superadmin',expiresAt:expires},{project:'calendar',wallet,role:'admin',parent:zero,expiresAt:expires}],absentAdmins:[{project:'calendar',wallet:absent}]});
const policy=r=>({nonce:registryTransitionNonce(r),previousDigest:r.previousPolicyDigest,expiresAt:'9999-12-31T23:59:59.999Z'});
function fixture(){const r=transition(),p=policy(r),code='0x6000',hash='0x'+'4'.repeat(64),release={...REGISTRY_RELEASE,runtimeCodeHash:keccak256(code),implementationCodeHash:keccak256(code)},client={getChainId:async()=>1,getCode:async()=>code,getStorageAt:async()=> '0x'+'0'.repeat(24)+REGISTRY_RELEASE.implementation.slice(2),getBlock:async({blockTag,blockNumber}={})=>({number:blockTag==='finalized'||blockNumber===90n?90n:100n,hash,timestamp:BigInt(Math.floor(Date.now()/1000))}),readContract:async({functionName,args})=>({ROOT,policyDigest:'0x'+digest,policyExpiresAt:policyExpirySeconds(p.expiresAt),paused:false,projects:[manifest,1n,true],isSuperadmin:true,isAdmin:args?.[1]!==absent,superadmins:[BigInt(expires),1n,1n,1n,1n],administrators:[zero,0n,BigInt(expires),1n,1n,1n]})[functionName]};return {r,p,client,release};}
test('signed reserved nonce commits to complete activation requirements and cannot be downgraded',()=>{const r=transition(),p=policy(r);assert.equal(p.nonce.length,64);assert(requireRegistryTransition(p,r));assert.throws(()=>requireRegistryTransition(p));assert.throws(()=>requireRegistryTransition(p,{...r,absentAdmins:[]}));assert.throws(()=>requireRegistryTransition({...p,previousDigest:'c'.repeat(64)},r));assert.equal(requireRegistryTransition({nonce:'a'.repeat(64)},undefined),null);assert.throws(()=>requireRegistryTransition({nonce:'a'.repeat(64)},r));});
test('unknown chains, registries, duplicates, wrong projects and contradictory requirements are rejected',()=>{const r=transition();for(const patch of [{chainId:8453},{registry:wallet},{projects:[...r.projects,...r.projects]},{appointments:[...r.appointments,...r.appointments]},{appointments:[{...r.appointments[0],project:'other'}]},{appointments:[{...r.appointments[0],parent:zero}]},{absentAdmins:[{project:'calendar',wallet}]}])assert.throws(()=>parseRegistryTransition({...r,...patch}));});
test('activation requires finalized and latest pinned registry state, current roles and exact expiries',async()=>{const {r,p,client,release}=fixture();const proof=await verifyRegistryTransition(p,r,digest,{client,release});assert.equal(proof.appointments,2);assert.equal(proof.projects,1);assert.equal(proof.absentAdmins,1);assert.equal(proof.requirementsNonce,p.nonce);});
test('partial rollout, loss of eligibility, revocation, incorrect expiry, changed lineage and private extra Admins hold activation',async()=>{for(const mutation of [{policyDigest:'0x'+'9'.repeat(64)},{paused:true},{projects:[manifest,1n,false]},{isSuperadmin:false},{superadmins:[1n,1n,1n,1n,1n]},{administrators:[wallet,0n,BigInt(expires),1n,1n,1n]},{isAdmin:true}]){const {r,p,client,release}=fixture(),read=client.readContract;client.readContract=async a=>Object.hasOwn(mutation,a.functionName)?mutation[a.functionName]:read(a);await assert.rejects(()=>verifyRegistryTransition(p,r,digest,{client,release}),e=>e.status===409);}});
test('latest revocation, nonfinal appointment, wrong chain/code/implementation and reorgs fail closed',async()=>{for(const mode of ['latest-revocation','not-final','chain','code','implementation','reorg']){const {r,p,client,release}=fixture();if(mode==='chain')client.getChainId=async()=>8453;else if(mode==='code')client.getCode=async()=> '0x6001';else if(mode==='implementation')client.getStorageAt=async()=> '0x'+'0'.repeat(64);else if(mode==='reorg'){const block=client.getBlock;client.getBlock=async a=>({...await block(a),...(a.blockNumber?{hash:'0x'+'5'.repeat(64)}:{})});}else{const read=client.readContract;client.readContract=async a=>a.functionName==='isSuperadmin'&&a.blockNumber===(mode==='latest-revocation'?100n:90n)?false:read(a);}await assert.rejects(()=>verifyRegistryTransition(p,r,digest,{client,release}),e=>e.status===409);}});
test('real controller activation cannot write the policy head before registry verification passes',async()=>{
 const r=transition(),document=parsePolicy({version:1,audience:'https://roles.bittrees.org',chainId:1,revision:2,previousDigest:r.previousPolicyDigest,issuedAt:new Date().toISOString(),expiresAt:'9999-12-31T23:59:59.999Z',nonce:registryTransitionNonce(r),scopes:[{id:'roles',domain:'roles.bittrees.eth',mode:'roles-authoritative'}],roles:[{id:'roles.viewer',scope:'roles',authentication:'wallet',actions:['directory.read']}],grants:[],suspensions:[]}),proposal={id:'proposal',status:'prepared',payload:{kind:'shared-policy',document,registryTransition:r},message:policyMessage(document)};let writes=0,verified=0;
 const sql=async parts=>{const text=parts.join('?');if(text.includes('SELECT * FROM tld_proposals'))return [proposal];if(text.includes('SELECT revision,digest'))return [{revision:1,digest:r.previousPolicyDigest}];if(text.includes('SELECT revision,document'))return [{revision:1,document:{}}];if(text.includes('WITH advanced')){writes++;return [{revision:2}];}throw Error('Unexpected query');};
 const verify=async()=>({transactionHash:'0x'+'8'.repeat(64),finalizedBlockNumber:'100'});
 await assert.rejects(()=>activateController(sql,'proposal','0x'+'8'.repeat(64),{...registryFixture,verify,verifyRegistry:async()=>{verified++;throw Object.assign(Error('Registry incomplete'),{status:409});}}),e=>e.status===409);assert.equal(writes,0);assert.equal(verified,1);
 const result=await activateController(sql,'proposal','0x'+'8'.repeat(64),{...registryFixture,verify,verifyRegistry:async()=>({projects:1,appointments:2})});assert.equal(writes,1);assert.equal(result.status,'activated');assert.equal(result.proof.registryTransition.appointments,2);
 delete proposal.payload.registryTransition;await assert.rejects(()=>activateController(sql,'proposal','0x'+'8'.repeat(64),{...registryFixture,verify,verifyRegistry:async()=>{throw Error('Must not reach verification');}}),e=>e.status===409);assert.equal(writes,1);
});
test('active-policy web recheck repeats the full approval and registry guards without writing',async()=>{
 const r=transition(),document=parsePolicy({version:1,audience:'https://roles.bittrees.org',chainId:1,revision:2,previousDigest:r.previousPolicyDigest,issuedAt:new Date().toISOString(),expiresAt:'9999-12-31T23:59:59.999Z',nonce:registryTransitionNonce(r),scopes:[{id:'roles',domain:'roles.bittrees.eth',mode:'roles-authoritative'}],roles:[{id:'roles.viewer',scope:'roles',authentication:'wallet',actions:['directory.read']}],grants:[],suspensions:[]}),hash='0x'+'8'.repeat(64),proposal={id:'approved',status:'activated',payload:{kind:'shared-policy',document,registryTransition:r},message:policyMessage(document),proof:{transactionHash:hash}};
 let writes=0,verified=0,registryChecks=0;const head={revision:2,digest:policyDigest(document)};
 const sql=async parts=>{const query=parts.join('?');if(query.includes('SELECT * FROM tld_proposals'))return [proposal];if(query.includes('SELECT revision,digest'))return [head];writes++;throw Error('Recheck must not write');};
 const options={recheck:true,verify:async(p,h)=>{verified++;assert.equal(h,hash);return {transactionHash:h};},verifyRegistry:async()=>{registryChecks++;return {appointments:2};}};
 const result=await activateController(sql,'approved',hash,options);assert.equal(result.verified,true);assert.equal(result.revision,2);assert.equal(verified,1);assert.equal(registryChecks,1);assert.equal(writes,0);
 await assert.rejects(()=>activateController(sql,'approved','0x'+'9'.repeat(64),options),e=>e.status===409);
 head.digest='wrong';await assert.rejects(()=>activateController(sql,'approved',hash,options),e=>e.status===409);head.digest=policyDigest(document);
 await assert.rejects(()=>activateController(sql,'approved',hash,{...options,verifyRegistry:async()=>{throw Object.assign(Error('Incomplete'),{status:409});}}),e=>e.status===409);
 await assert.rejects(()=>activateController(sql,'approved',hash,{...options,verify:async()=>{throw Object.assign(Error('Not finalized'),{status:409});}}),e=>e.status===409);
 await assert.rejects(()=>activateController(sql,'approved',hash,{...options,verifyRegistry:async()=>{head.digest='advanced';return {appointments:2};}}),e=>e.status===409);head.digest=policyDigest(document);
 delete proposal.payload.registryTransition;await assert.rejects(()=>activateController(sql,'approved',hash,options),e=>e.status===409);assert.equal(writes,0);
});

function definitionFixture() {
 const {client,release}=fixture();
 const operationalRole='0x'+'7'.repeat(64);
 const r={
  ...transition(),
  version:2,
  previousEpoch:'1',
  projects:[{id:'crypto-directory',manifest,enabled:true,epoch:'2'}],
  appointments:transition().appointments.map(a=>({...a,project:'crypto-directory'})),
  absentAdmins:[{project:'crypto-directory',wallet:absent}],
  definitions:['editor','reviewer'].map((role,i)=>({
   role,capabilities:'0x'+String(i+5).repeat(64),version:'1',adminAssignable:true,enabled:true,
  })),
  operationalAppointments:[{
   project:'crypto-directory',subject:'0x'+'8'.repeat(64),role:operationalRole,
   issuer:ROOT,authority:1,expiresAt:expires,definitionVersion:'2',
  }],
 };
 const p=policy(r),read=client.readContract;
 const reviewerKey=keccak256(toBytes('bittrees.project.crypto-directory.role.reviewer.v1'));
 client.readContract=async a=>{
  switch(a.functionName){
   case 'policyEpoch':return 2n;
   case 'projects':return [manifest,2n,true];
   case 'superadmins':return [BigInt(expires),1n,1n,2n,2n];
   case 'administrators':return [zero,0n,BigInt(expires),1n,2n,2n];
   case 'definitions':return [r.definitions[a.args[1]===reviewerKey?1:0].capabilities,1n,true,true];
   case 'hasRole':return true;
   case 'assignments':return [ROOT,1,0n,BigInt(expires),2n,2n,2n];
   default:return read(a);
  }
 };
 return {r,p,client,release};
}

test('v2 requires a separately reviewed roster and binds operational appointments to both commitments',async t=>{
 const {definitionTransitionCommitment}=await import('../lib/registry-transition-v2.mjs');
 const pin='TLD_REVIEWED_REGISTRY_TRANSITION_V2';
 const {r,p,client,release}=definitionFixture();
 t.mock.method(client,'getChainId',async()=>1);
 const saved=process.env[pin];
 t.after(()=>{if(saved===undefined)delete process.env[pin];else process.env[pin]=saved;});
 delete process.env[pin];
 await assert.rejects(()=>verifyRegistryTransition(p,r,digest,{client,release}),/reviewed complete registry roster/);
 assert.equal(client.getChainId.mock.callCount(),0);
 process.env[pin]=definitionTransitionCommitment(parseRegistryTransition(r));
 const omitted={...r,operationalAppointments:[]};
 assert.throws(()=>requireRegistryTransition(p,omitted),/do not match the signed policy/);
 assert.throws(()=>requireRegistryTransition(policy(omitted),omitted),/reviewed complete registry roster/);
 const proof=await verifyRegistryTransition(p,r,digest,{client,release});
 assert.equal(proof.definitions,2);
 assert.equal(proof.operationalAppointments,1);
 assert.equal(proof.continuityCommitment,process.env[pin]);
});

test('v2 rejects wrong definitions, expired or reissued operational assignments and epoch changes at either head',async t=>{
 const {definitionTransitionCommitment}=await import('../lib/registry-transition-v2.mjs');
 const pin='TLD_REVIEWED_REGISTRY_TRANSITION_V2',saved=process.env[pin];
 t.after(()=>{if(saved===undefined)delete process.env[pin];else process.env[pin]=saved;});
 const mutations=[
  ['definitions',['0x'+'9'.repeat(64),1n,true,true]],
  ['definitions',['0x'+'5'.repeat(64),2n,true,true]],
  ['hasRole',false],
  ['assignments',[wallet,2,1n,BigInt(expires),2n,2n,2n]],
  ['assignments',[ROOT,1,0n,BigInt(expires),1n,2n,2n]],
  ['assignments',[ROOT,1,0n,BigInt(expires),2n,2n,1n]],
  ['administrators',[zero,0n,BigInt(expires),1n,1n,2n]],
  ['projects',[manifest,1n,true]],
  ['policyEpoch',3n],
 ];
 for(const blockNumber of [90n,100n])for(const [name,value] of mutations){
  const {r,p,client,release}=definitionFixture(),read=client.readContract;
  process.env[pin]=definitionTransitionCommitment(parseRegistryTransition(r));
  client.readContract=async a=>a.functionName===name&&a.blockNumber===blockNumber?value:read(a);
  await assert.rejects(()=>verifyRegistryTransition(p,r,digest,{client,release}),e=>e.status===409);
 }
});
