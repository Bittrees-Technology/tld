import test from 'node:test';
import assert from 'node:assert/strict';
import {encodeAbiParameters,hashMessage,parseAbiParameters,hashTypedData} from 'viem';
import {
 READ_CAPSULE_KIND,READ_CAPSULE_REVOCATION_KIND,readAdmissionCapsuleRecipe,
 readAdmissionRevocationRecipe,readAdmissionCapsuleLifecycle,activateReadAdmissionCapsule,
} from '../lib/read-admission-capsule.mjs';
import {verifyExecution} from '../lib/controller.mjs';
import {ROOT} from '../lib/policy.mjs';
import {NO_POLICY_EXPIRY} from '../shared/policy-expiry.mjs';
import {readAdmissionCapsuleMessage} from '../shared/read-admission.mjs';
import {parseReadAdmissionCapsule} from '../lib/read-admission-capsule-schema.mjs';

const now=Date.parse('2026-11-22T12:00:00Z'),digest='a'.repeat(64),hash='0x'+'b'.repeat(64);
const tx='0x'+'c'.repeat(64),blockHash='0x'+'d'.repeat(64);
const initial={revision:0,digest:null,generation:0,status:'empty'};
function fixture() {
 const capsule={
  version:1,kind:'bittrees.read-admission.capsule',revision:1,previousDigest:null,
  issuedAt:new Date(now).toISOString(),nonce:'1'.repeat(64),
  controller:{revision:30,digest,expiresAt:NO_POLICY_EXPIRY},
  chain:{chainId:1,registry:'0x'+'2'.repeat(40),deploymentDigest:'3'.repeat(64),
   registryPolicyDigest:digest,registryPolicyEpoch:'24',root:ROOT,rootConfigurationDigest:'4'.repeat(64)},
  watch:{version:1,digest:'5'.repeat(64),mode:'address-wide-invalidation',fullReconcileMs:900000,maxEventLagMs:90000},
  consumer:{project:'insights',audience:'insights.bittrees.org',sourceKeyDigest:'8'.repeat(64),emailCodeEligibility:'disabled',purposes:['admission','read'],
   capabilities:['insights.dashboard.read','insights.analytics.read'],
   resource:'insights:current-nonarchived-products:analytics',eligibility:'registry-project-admin-or-superadmin-v1'},
  aliasAdmission:'verified-profile-read-only',mutationAuthority:'fresh-existing-proof-only',
  grantsWalletAuthority:false,grantsSigningAuthority:false,rollback:'monotonic-root-approved-revisions-only',
 };
 const recipe=readAdmissionCapsuleRecipe({capsule,expectedHead:initial},{now});
 let context={verified:true,checkedAt:now,guard:'6'.repeat(64),
  controller:recipe.document.controller,chain:recipe.document.chain,
  watch:{...recipe.document.watch,health:'healthy',contiguous:true,generation:1,healthyUntil:now+90000},
  capsuleHead:structuredClone(initial)};
 const proposal={id:'8ebdb2dd-8b39-4815-a5d2-02bce9f343e1',status:'prepared',safe_tx_hash:hash,
  message:recipe.message,digest:recipe.digest,
  payload:{kind:READ_CAPSULE_KIND,document:recipe.document,expectedHead:recipe.expectedHead}};
 const proof={transactionHash:tx,blockNumber:'90',blockHash,finalizedBlockNumber:'100',mode:'safe-1.4.1-recorded-message-v1',
  safeTxHash:hash,safeMessageHash:hashTypedData({domain:{chainId:1,verifyingContract:ROOT},primaryType:'SafeMessage',
   types:{SafeMessage:[{name:'message',type:'bytes'}]},message:{message:hashMessage(recipe.message)}}),rootConfigurationDigest:capsule.chain.rootConfigurationDigest};
 const writes=[];
 const deps={
  readContext:async()=>structuredClone(context),
  verifyExecution:async()=>proof,
  compareAndSwapHead:async request=>{
   if(JSON.stringify(request.expectedHead)!==JSON.stringify(context.capsuleHead)||request.guard!==context.guard)return false;
   assert.equal(request.expectedProposal.status,'prepared');
   assert.equal(request.expectedProposal.message,request.approval.message);
   assert.equal(request.expectedProposal.safeTxHash,request.approval.safeTxHash);
   writes.push(request);
   context.capsuleHead=structuredClone(request.next);
   return true;
  },
 };
 return {capsule,recipe,proposal,proof,deps,writes,get context(){return context;},set context(c){context=c;}};
}
const activate=f=>activateReadAdmissionCapsule(f.proposal,tx,f.deps,{now:()=>now});

test('capsule recipe signs parsed canonical default expiry and stays separate from global policy',()=>{
 const f=fixture();
 assert.equal(f.recipe.kind,READ_CAPSULE_KIND);
 assert.equal(f.recipe.document.expiresAt,NO_POLICY_EXPIRY);
 assert.equal(f.recipe.message,readAdmissionCapsuleMessage(parseReadAdmissionCapsule(f.capsule,now)));
 assert(f.recipe.unsigned);
 assert(f.recipe.missingEvidence.includes('execution fee coverage'));
 for(const change of [
  {grantsWalletAuthority:true},{watch:{...f.capsule.watch,fullReconcileMs:900001}},
  {consumer:{...f.capsule.consumer,capabilities:['project.admin']}},
  {unknown:true},{chain:{...f.capsule.chain,root:'0x'+'9'.repeat(40)}},
 ])assert.throws(()=>readAdmissionCapsuleRecipe({capsule:{...f.capsule,...change},expectedHead:initial},{now}));
});

test('all adapters are explicitly required; missing proof and generic proposal kinds cannot publish',async()=>{
 const f=fixture();
 await assert.rejects(()=>activateReadAdmissionCapsule(f.proposal,tx,{}, {now:()=>now}),e=>e.status===503);
 for(const kind of ['shared-policy','workspace-action','project-package']){
  f.proposal.payload.kind=kind;
  await assert.rejects(()=>activate(f));
 }
 assert.equal(f.writes.length,0);
});

test('activation atomically advances only independent head and records exact root proof',async()=>{
 const f=fixture(),result=await activate(f);
 assert.equal(result.status,'active');
 assert.deepEqual(f.context.capsuleHead,{revision:1,digest:f.recipe.digest,generation:1,status:'active'});
 assert.equal(f.writes[0].approval.message,f.recipe.message);
 assert.equal(f.writes[0].approval.safeTxHash,hash);
 assert.equal(f.writes[0].audit.actor,ROOT);
 assert.equal(f.context.controller.digest,digest);
 assert.equal(f.context.chain.registryPolicyEpoch,'24');
 assert.deepEqual(readAdmissionCapsuleLifecycle({...f.proposal,status:'activated'},f.context,{now}),{status:'active',actionable:false});
 await assert.rejects(()=>activate(f));
 assert.equal(f.writes.length,1);
});

test('two concurrent activations produce only one publication',async()=>{
 const f=fixture();
 const result=await Promise.allSettled([activate(f),activate(f)]);
 assert.equal(result.filter(x=>x.status==='fulfilled').length,1);
 assert.equal(f.writes.length,1);
});

test('dependency expiry, head changes, changed root, monitor gaps and invalid messages fail before publication',async()=>{
 for(const mutate of [
  f=>f.context.verified=false,
  f=>f.context.checkedAt=now-5000,
  f=>f.context.controller.digest='e'.repeat(64),
  f=>f.context.chain.rootConfigurationDigest='e'.repeat(64),
  f=>f.context.watch.health='unavailable',
  f=>f.context.watch.contiguous=false,
  f=>f.context.watch.healthyUntil=now,
  f=>f.proposal.message+='changed',
  f=>f.proposal.digest='e'.repeat(64),
  f=>f.proposal.safe_tx_hash='invalid',
 ]){
  const f=fixture();mutate(f);
  await assert.rejects(()=>activate(f));
  assert.equal(f.writes.length,0);
 }
 const f=fixture();
 f.deps.verifyExecution=async()=>{
  f.context.guard='e'.repeat(64);
  return f.proof;
 };
 await assert.rejects(()=>activate(f),/changed during/);
 assert.equal(f.writes.length,0);
});

test('existing exact-message finalized Safe verifier gates capsule publication',async()=>{
 const f=fixture();let rootChecks=0;
 const receipt={transactionHash:tx,status:'success',blockNumber:90n,blockHash,logs:[{
  address:ROOT,topics:['0x442e715f626346e8c54381002da614f62bee8d27386535b2521ec8540898556e'],
  data:encodeAbiParameters(parseAbiParameters('bytes32,uint256'),[hash,0n]),
 }]};
 let approvedHash=hashMessage(f.proposal.message);
 const client={
  getTransactionReceipt:async()=>receipt,
  getBlock:async args=>({number:args.blockTag==='finalized'?100n:90n,hash:blockHash,transactions:[tx]}),
  readContract:async args=>args.args[0]===approvedHash?'0x1626ba7e':'0xffffffff',
 };
 f.deps.verifyExecution=async(proposal,transactionHash)=>({...f.proof,...await verifyExecution(proposal,transactionHash,{
  client,verify:async()=>{rootChecks++;},receiptFallback:client,
 })});
 approvedHash=hashMessage('wrong message');
 await assert.rejects(()=>activate(f),e=>e.status===403);
 assert.equal(f.writes.length,0);
 approvedHash=hashMessage(f.proposal.message);
 await activate(f);
 assert.equal(f.writes.length,1);
 assert.equal(rootChecks,2);
});

test('root-approved revocation has a distinct message and monotonic head, denying resurrection',async()=>{
 const f=fixture();
 await activate(f);
 const active=structuredClone(f.context.capsuleHead);
 const revoke=readAdmissionRevocationRecipe({
  expectedHead:active,revocation:{
   version:1,kind:'bittrees.read-admission.revocation',revision:2,previousDigest:active.digest,
   issuedAt:new Date(now).toISOString(),nonce:'7'.repeat(64),chainId:1,root:ROOT,
   consumer:'insights.bittrees.org',controllerDigest:digest,targetRevision:1,targetDigest:active.digest,
  },
 },{now});
 const proposal={...f.proposal,message:revoke.message,digest:revoke.digest,
  payload:{kind:READ_CAPSULE_REVOCATION_KIND,document:revoke.document,expectedHead:active}};
 f.deps.verifyExecution=async()=>({...f.proof,safeMessageHash:hashTypedData({domain:{chainId:1,verifyingContract:ROOT},primaryType:'SafeMessage',
  types:{SafeMessage:[{name:'message',type:'bytes'}]},message:{message:hashMessage(revoke.message)}})});
 const result=await activateReadAdmissionCapsule(proposal,tx,f.deps,{now:()=>now});
 assert.equal(result.status,'revoked');
 assert.equal(result.generation,2);
 assert.equal(f.context.capsuleHead.revision,2);
 await assert.rejects(()=>activate(f));
 assert.equal(f.writes.length,2);
 const replacement={...f.capsule,revision:3,previousDigest:revoke.digest};
 assert.equal(readAdmissionCapsuleRecipe({capsule:replacement,expectedHead:f.context.capsuleHead},{now}).document.revision,3);
});


test('email delivery eligibility and source key are explicit signed scope, never implicit access',()=>{
 const f=fixture();
 for(const key of ['sourceKeyDigest','emailCodeEligibility']) {
  const document=structuredClone(f.capsule);delete document.consumer[key];
  assert.throws(()=>parseReadAdmissionCapsule(document,now));
 }
 const document=structuredClone(f.capsule);
 document.consumer.emailCodeEligibility='verified-profile-candidate-only-v1';
 const recipe=readAdmissionCapsuleRecipe({capsule:document,expectedHead:initial},{now});
 assert.notEqual(recipe.digest,f.recipe.digest);
 assert(recipe.message.includes('verified-profile-candidate-only-v1'));
 assert.deepEqual(recipe.document.consumer.capabilities,f.recipe.document.consumer.capabilities);
 assert.equal(recipe.document.grantsWalletAuthority,false);
 assert.equal(recipe.document.grantsSigningAuthority,false);
 document.consumer.emailCodeEligibility='grant-access';
 assert.throws(()=>parseReadAdmissionCapsule(document,now));
 document.consumer.emailCodeEligibility='disabled';document.chain.registryPolicyDigest='9'.repeat(64);
 assert.throws(()=>parseReadAdmissionCapsule(document,now));
});


test('generic, mismatched specialized proof and malformed head generation cannot publish',async()=>{
 for(const mutate of [
  f=>delete f.proof.mode,
  f=>f.proof.safeMessageHash='0x'+'9'.repeat(64),
  f=>f.proof.safeTxHash='0x'+'9'.repeat(64),
  f=>f.proof.rootConfigurationDigest='9'.repeat(64),
  f=>f.context.capsuleHead.generation=1,
 ]) { const f=fixture();mutate(f);await assert.rejects(()=>activate(f));assert.equal(f.writes.length,0); }
});
