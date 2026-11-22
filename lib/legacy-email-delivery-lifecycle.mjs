// Dormant independent supplemental email-delivery lifecycle. This module has no routes, SQL or RPC.
// Dependencies are trusted server adapters, never values from an HTTP request.
import {z} from 'zod';
import {hashMessage,hashTypedData} from 'viem';
import {ROOT,fail} from './policy.mjs';
import {canonical} from '../shared/signed-action.mjs';
import {READ_ENVELOPE_MS} from '../shared/read-admission.mjs';
import {legacyEmailDeliveryMessage,parseLegacyEmailDeliveryPolicy} from './legacy-email-delivery-schema.mjs';
import {readAdmissionDigest} from './read-admission-capsule-schema.mjs';
import {policyDeadline} from '../shared/policy-expiry.mjs';

export const EMAIL_DELIVERY_PROOF_MODE='safe-1.4.1-recorded-message-v1';
export const EMAIL_DELIVERY_KIND='legacy-email-delivery-policy';
export const EMAIL_DELIVERY_REVOCATION_KIND='legacy-email-delivery-revocation';
const digest=z.string().regex(/^[a-f0-9]{64}$/);
const headSchema=z.object({
 revision:z.int().nonnegative(),digest:digest.nullable(),generation:z.int().nonnegative(),
 status:z.enum(['empty','active','revoked']),
}).strict().superRefine((h,ctx)=>{
 if((h.revision===0)!==(h.status==='empty')||(h.digest===null)!==(h.status==='empty')||(h.generation===0)!==(h.status==='empty'))
  ctx.addIssue({code:'custom',message:'Invalid capsule head'});
});
const revocationSchema=z.object({
 version:z.literal(1),kind:z.literal('bittrees.legacy-email-delivery.revocation'),
 revision:z.int().positive(),previousDigest:digest,issuedAt:z.iso.datetime(),nonce:digest,
 chainId:z.literal(1),root:z.literal(ROOT),consumer:z.literal('insights.bittrees.org'),
 controllerDigest:digest,targetRevision:z.int().positive(),targetDigest:digest,
}).strict();
const check=(ok,message)=>{if(!ok)throw fail(message,409);};
const equal=(a,b)=>canonical(a)===canonical(b);

function nextRevision(document,head) {
 check(document.revision===head.revision+1&&document.previousDigest===head.digest,
  'Capsule head changed. Review a new revision.');
}

function assertFreshContext(context,now) {
 check(context?.verified===true&&Number.isSafeInteger(context.checkedAt)&&
  context.checkedAt<=now&&now-context.checkedAt<READ_ENVELOPE_MS,'Current capsule dependencies are unavailable');
 check(typeof context.guard==='string'&&/^[a-f0-9]{64}$/.test(context.guard),
  'Capsule publication guard is unavailable');
}
function assertContext(policy,context,now) {
 assertFreshContext(context,now);
 check(equal(context.controller,policy.controller)&&policyDeadline(policy.controller.expiresAt)>now,'Controller policy changed');
 check(context.chain?.chainId===1&&context.chain.root===policy.root.address&&context.chain.rootConfigurationDigest===policy.root.configurationDigest,'Root configuration changed');
 const c=context.readCapsule,w=context.watch,s=context.source;
 check(c?.digest===policy.dependency.readCapsuleDigest&&c.status==='active'&&Number.isSafeInteger(c.generation)&&c.generation>0&&c.approved===true,'Current approved V2 capsule required');
 check(w?.digest===policy.dependency.watchDigest&&w.health==='healthy'&&w.contiguous===true&&w.dependenciesReviewed===true&&w.healthyUntil>now,'Healthy reviewed watch required');
 check(s?.keyDigest===policy.source.keyDigest&&s.enabled===true&&s.revoked===false&&s.notAfter>now,'Active pinned source required');
 return headSchema.parse(context.deliveryHead);
}

function adapters(deps) {
 for(const name of ['readContext','verifyExecution','compareAndSwapHead'])
  if(typeof deps?.[name]!=='function')throw fail('Capsule support is not connected',503);
}

export function legacyEmailDeliveryRecipe({policy,expectedHead},{now=Date.now()}={}) {
 const document=parseLegacyEmailDeliveryPolicy(policy,now),head=headSchema.parse(expectedHead);
 check(document.root.address===ROOT&&document.root.chainId===1,
  'Capsule must bind the controller Safe and current registry policy');
 nextRevision(document,head);
 return {kind:EMAIL_DELIVERY_KIND,document,digest:readAdmissionDigest(document),
  message:legacyEmailDeliveryMessage(document),expectedHead:head,
  approvalMethod:'root-safe-sign-message',unsigned:true,
  missingEvidence:['verified current dependency closure','fresh Safe nonce and exact transaction',
   'current pending proposal review','execution fee coverage','durable publication adapter']};
}

export function legacyEmailDeliveryRevocationRecipe({revocation,expectedHead},{now=Date.now()}={}) {
 const document=revocationSchema.parse(revocation),head=headSchema.parse(expectedHead);
 check(Date.parse(document.issuedAt)<=now+30000&&head.status==='active'&&
  document.targetRevision===head.revision&&document.targetDigest===head.digest,
  'Revocation does not target the current active capsule');
 nextRevision(document,head);
 return {kind:EMAIL_DELIVERY_REVOCATION_KIND,document,digest:readAdmissionDigest(document),
  message:'Bittrees legacy email delivery revocation v1\n'+canonical(document),
  expectedHead:head,unsigned:true,approvalMethod:'root-safe-sign-message'};
}

export function legacyEmailDeliveryStoredRecipe(proposal,now) {
 const payload=proposal?.payload;
 check(payload&&[EMAIL_DELIVERY_KIND,EMAIL_DELIVERY_REVOCATION_KIND].includes(payload.kind),
  'Distinct capsule proposal required');
 const recipe=payload.kind===EMAIL_DELIVERY_KIND?
  legacyEmailDeliveryRecipe({policy:payload.document,expectedHead:payload.expectedHead},{now}):
  legacyEmailDeliveryRevocationRecipe({revocation:payload.document,expectedHead:payload.expectedHead},{now});
 check(proposal.message===recipe.message&&proposal.digest===recipe.digest,
  'Stored capsule message or digest does not match');
 check(z.uuid().safeParse(proposal.id).success&&
  /^0x[a-f0-9]{64}$/i.test(proposal.safe_tx_hash??''),'Exact saved Safe proposal required');
 return recipe;
}

export function legacyEmailDeliveryLifecycle(proposal,context,{now=Date.now()}={}) {
 const recipe=legacyEmailDeliveryStoredRecipe(proposal,now);
 const head=headSchema.parse(context.deliveryHead);
 if(proposal.status==='activated') {
  const status=recipe.kind===EMAIL_DELIVERY_KIND?'active':'revoked';
  const current=head.revision===recipe.document.revision&&head.digest===recipe.digest&&head.status===status;
  return {status:current?status:'superseded',actionable:false};
 }
 check(proposal.status==='prepared','Capsule proposal is not prepared');
 nextRevision(recipe.document,head);
 if(recipe.kind===EMAIL_DELIVERY_KIND)assertContext(recipe.document,context,now);
 else {
  assertFreshContext(context,now);
  check(context.controller?.digest===recipe.document.controllerDigest&&context.chain?.chainId===1&&context.chain?.root===ROOT&&
   /^[a-f0-9]{64}$/.test(context.chain.rootConfigurationDigest??''),
   'Controller policy or root changed after revocation review');
 }
 return {status:'prepared',actionable:true};
}

function afterProofRoot(context,recipe) {
 return recipe.kind===EMAIL_DELIVERY_KIND?recipe.document.root.configurationDigest:context.chain?.rootConfigurationDigest;
}

// compareAndSwapHead must atomically compare controller/watch/root guard, expected
// independent head and prepared proposal, and save next head, approval and audit.
// It must not update V2, its source binding, global controller, registry or grants.
export async function activateLegacyEmailDelivery(proposal,transactionHash,deps,{now=Date.now}={}) {
 adapters(deps);
 check(/^0x[a-f0-9]{64}$/i.test(transactionHash??''),'Execution transaction hash required');
 // Durable read-only reconciliation precedes positive eligibility/expiry checks.
 // The trusted adapter checks immutable stored identity, approval and audit.
 if(typeof deps.reconcile==='function') {
  const receipt=await deps.reconcile(proposal,transactionHash);
  if(receipt)return receipt;
 }
 const recipe=legacyEmailDeliveryStoredRecipe(proposal,now()),before=await deps.readContext(proposal);
 legacyEmailDeliveryLifecycle(proposal,before,{now:now()});
 // Rechecks must not manufacture a new approval revision or restart evidence.
 check(proposal.status==='prepared','Use the current stored capsule approval for a recheck');
 const proof=await deps.verifyExecution(proposal,transactionHash);
 check(proof?.transactionHash?.toLowerCase()===transactionHash.toLowerCase()&&
  proof.mode===EMAIL_DELIVERY_PROOF_MODE&&proof.safeTxHash?.toLowerCase()===proposal.safe_tx_hash.toLowerCase()&&
  proof.safeMessageHash===hashTypedData({domain:{chainId:1,verifyingContract:ROOT},primaryType:'SafeMessage',
   types:{SafeMessage:[{name:'message',type:'bytes'}]},message:{message:hashMessage(proposal.message)}})&&
  proof.rootConfigurationDigest===afterProofRoot(before,recipe)&&
  typeof proof.blockNumber==='string'&&/^[0-9]+$/.test(proof.blockNumber)&&
  typeof proof.finalizedBlockNumber==='string'&&/^[0-9]+$/.test(proof.finalizedBlockNumber)&&
  BigInt(proof.blockNumber)<=BigInt(proof.finalizedBlockNumber)&&
  /^0x[a-f0-9]{64}$/i.test(proof.blockHash??''),'Finalized exact-message Safe approval required');
 const after=await deps.readContext(proposal);
 legacyEmailDeliveryLifecycle(proposal,after,{now:now()});
 check(equal(before.deliveryHead,after.deliveryHead)&&before.guard===after.guard,
  'Capsule dependencies changed during approval verification');
 const next={revision:recipe.document.revision,digest:recipe.digest,
  generation:recipe.expectedHead.generation+1,
  status:recipe.kind===EMAIL_DELIVERY_KIND?'active':'revoked'};
 const saved=await deps.compareAndSwapHead({
  expectedHead:recipe.expectedHead,guard:after.guard,next,
  ...(after.publicationEvidence?{publicationEvidence:after.publicationEvidence}:{}),
  expectedProposal:{id:proposal.id,status:'prepared',message:proposal.message,
   digest:proposal.digest,safeTxHash:proposal.safe_tx_hash,payload:proposal.payload,transactionData:proposal.transaction_data},
  approval:{kind:recipe.kind,document:recipe.document,message:recipe.message,digest:recipe.digest,
   safeTxHash:proposal.safe_tx_hash,proof},
  audit:{actor:ROOT,action:recipe.kind,revision:next.revision,digest:next.digest},
 });
 check(saved===true,'Capsule publication lost a concurrent update. Reconcile the stored approval.');
 return {status:next.status,revision:next.revision,digest:next.digest,generation:next.generation,proof};
}
