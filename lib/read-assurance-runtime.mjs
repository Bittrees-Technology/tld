import {preverifyReadPublication,verifyAndFreezeReadPublication} from './read-publication-preverify.mjs';
import {consumeRecordedNativeProof} from './recorded-native-message-proof.mjs';
import {readTldNativeEntry} from './tld-read-native-entry.mjs';
// Actual deployment-side wiring, disabled by default. No sibling imports or HTTP callbacks.
import {readFile} from 'node:fs/promises';
import {randomUUID,createHash} from 'node:crypto';
import {ROOT,fail} from './policy.mjs';
import {canonical} from '../shared/signed-action.mjs';
import {createTldReadPublicationOutbox} from './tld-read-publication-outbox.mjs';
import {parseReadPublicationCommand,readPublicationCommandDigest} from './read-publication-contract.mjs';
import {readEns} from './live.mjs';
import {approverDatabase,approverJob,inspectApproverDatabase,inspectTldPublicationDatabase} from './read-assurance-database.mjs';
import {createRecordedProofOperation} from './recorded-proof-operation.mjs';
import {activateReadAdmissionOperation} from './read-admission-operation.mjs';
import {activateLegacyEmailDeliveryOperation} from './legacy-email-delivery-operation.mjs';
import {createLegacyEmailDeliveryStore} from './legacy-email-delivery-store.mjs';
import {activateLegacyEmailDelivery,EMAIL_DELIVERY_KIND,EMAIL_DELIVERY_REVOCATION_KIND,legacyEmailDeliveryRecipe,legacyEmailDeliveryRevocationRecipe} from './legacy-email-delivery-lifecycle.mjs';
import {verifyLegacyEmailDeliveryExecution} from './legacy-email-delivery-proof.mjs';
import {readAdmissionCapsuleRecipe,readAdmissionRevocationRecipe,READ_CAPSULE_KIND,READ_CAPSULE_REVOCATION_KIND} from './read-admission-capsule.mjs';
import {recordedTransactionHash} from './recorded-native-message-proof.mjs';
const kinds=new Map([[READ_CAPSULE_KIND,'roles_read_capsule_head'],[READ_CAPSULE_REVOCATION_KIND,'roles_read_capsule_head'],
 [EMAIL_DELIVERY_KIND,'roles_email_delivery_head'],[EMAIL_DELIVERY_REVOCATION_KIND,'roles_email_delivery_head']]);
export const isReadAssuranceKind=kind=>kinds.has(kind);
export function readAssuranceConfigured(env=process.env){return env.TLD_READ_ASSURANCE_ADMIN_ENABLED==='1'&&!!env.TLD_ROLES_CONTROLLER_LOCK_OWNER&&!!env.TLD_ROLES_APPROVER_DATABASE_URL&&!!env.TLD_READ_ASSURANCE_RPC_URL&&!!env.TLD_READ_ASSURANCE_VENDOR_DIGEST;}
async function loadVendor(env) {
 const [bytes,metaText]=await Promise.all([readFile(new URL('./roles-read-assurance-vendor.mjs',import.meta.url)),readFile(new URL('./roles-read-assurance-vendor.source.json',import.meta.url),'utf8')]);
 const meta=JSON.parse(metaText);
 if(meta.dirty||meta.sourceTreeDigest!==env.TLD_READ_ASSURANCE_VENDOR_DIGEST||createHash('sha256').update(bytes).digest('hex')!==meta.bundleSha256)throw fail('Reviewed collector source is not configured',503);
 return import('./roles-read-assurance-vendor.mjs');
}
export async function createReadAssuranceRuntime({principal,authenticatedAt,sessionHash,tldDb,env=process.env,dbFactory=approverDatabase,vendorLoader=loadVendor,startedAt=Date.now()}={}) {
 if(env.TLD_READ_ASSURANCE_ADMIN_ENABLED!=='1')throw fail('Not found',404);
 const authenticatedMs=authenticatedAt instanceof Date?authenticatedAt.getTime():Date.parse(authenticatedAt);
 if(principal!==ROOT||!Number.isFinite(authenticatedMs)||authenticatedMs>Date.now())throw fail('Native controller sign-in required',403);
 if(!readAssuranceConfigured(env)||typeof tldDb?.query!=='function'||!/^[a-f0-9]{64}$/.test(sessionHash??''))throw fail('Read approval service is not configured',503);
 const local=approverJob(tldDb,{startedAt});let db,op,base,vendor;
 const readNativeEntry=()=>readTldNativeEntry(local,{sessionHash,authenticatedAt});

 try{
  await inspectTldPublicationDatabase(local);await readNativeEntry();
  db=approverJob(dbFactory(env.TLD_ROLES_APPROVER_DATABASE_URL),{startedAt});
  await inspectApproverDatabase(db,{controllerLockOwner:env.TLD_ROLES_CONTROLLER_LOCK_OWNER});
  vendor=await vendorLoader(env);base=vendor.createReadAdmissionTransport({env:{BGOV_RPC_MODE:'configured',BGOV_RPC_URL:env.TLD_READ_ASSURANCE_RPC_URL},signal:db.signal,deadlineMs:Math.min(12000,db.remaining())});
  op=createRecordedProofOperation(base);
 }catch(e){op?.close();db?.close();local.close();throw e;}
 const outbox=createTldReadPublicationOutbox({db:local,parseCommand:parseReadPublicationCommand,commandDigest:readPublicationCommandDigest});
 const rootReview={version:vendor.RECORDED_ROOT_MODE,...vendor.RECORDED_ROOT_PINS};
 const rootConfiguration=(client,block)=>vendor.readRootClosure(client,block,rootReview);
 const query=(text,params=[])=>db.query(text,params);
 async function head(kind){const table=kinds.get(kind);if(!table)throw fail('Unknown approval type',400);const r=(await query(`SELECT revision,digest,generation,status FROM public.${table} WHERE singleton=true`)).rows[0];if(!r)throw fail('Approval storage is not initialized',503);return {...r,revision:Number(r.revision),generation:Number(r.generation)};}
 function recipe(kind,document,expectedHead,now=Date.now()) {
  const options={now};
  if(kind===READ_CAPSULE_KIND)return readAdmissionCapsuleRecipe({capsule:document,expectedHead},options);
  if(kind===READ_CAPSULE_REVOCATION_KIND)return readAdmissionRevocationRecipe({revocation:document,expectedHead},options);
  if(kind===EMAIL_DELIVERY_KIND)return legacyEmailDeliveryRecipe({policy:document,expectedHead},options);
  if(kind===EMAIL_DELIVERY_REVOCATION_KIND)return legacyEmailDeliveryRevocationRecipe({revocation:document,expectedHead},options);
  throw fail('Unknown approval type',400);
 }
 async function review(body){const h=await head(body.kind),r=recipe(body.kind,body.document,h);return {...r,nonce:null,safeTransactionHash:null,staged:false};}
 async function record(body) {
  if(!/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(body.requestId??''))throw fail('Review identifier required',400);
  const [existing]=(await local.query('SELECT * FROM public.tld_proposals WHERE id=$1::uuid',[body.requestId])).rows;
  if(existing){
   if(existing.actor!==ROOT||existing.payload.kind!==body.kind||canonical(existing.payload.document)!==canonical(body.document)||canonical(existing.transaction_data)!==canonical(body.transactionData))throw fail('Saved review differs; use a new review identifier',409);
   return {id:existing.id,status:existing.status,message:existing.message,digest:existing.digest,safeTxHash:existing.safe_tx_hash,staged:false};
  }
  const r=await review(body),safeTxHash=recordedTransactionHash(body.transactionData,r.message),payload={kind:body.kind,document:r.document,expectedHead:r.expectedHead};
  const result=await local.query(`INSERT INTO public.tld_proposals(id,actor,payload,message,digest,safe_tx_hash,transaction_data)
   VALUES($1::uuid,$2,$3::jsonb,$4,$5,$6,$7::jsonb) ON CONFLICT DO NOTHING RETURNING id`,
   [body.requestId,ROOT,JSON.stringify(payload),r.message,r.digest,safeTxHash,JSON.stringify(body.transactionData)]);
  if(result.rows.length!==1)throw fail('Review was saved concurrently; reconcile its identifier',409);
  return {id:body.requestId,status:'prepared',message:r.message,digest:r.digest,safeTxHash,staged:false};
 }

 async function activate(body) {
  if(!/^[a-f0-9-]{36}$/.test(body.id??'')||!/^0x[a-fA-F0-9]{64}$/.test(body.transactionHash??''))throw fail('Original saved review and execution hash required',400);
  const saved=(await local.query('SELECT * FROM public.tld_proposals WHERE id=$1::uuid',[body.id])).rows[0];
  if(!saved||saved.actor!==ROOT||!kinds.has(saved.payload.kind))throw fail('Approval not found',404);
  let frozen=await outbox.load(saved.id);
  if(frozen&&frozen.command.transactionHash!==body.transactionHash.toLowerCase())throw fail('Reconcile the original execution hash',409);
  let command=frozen?.command,existing=command?await vendor.readPublicationIntent(db,command):null;
  const observedAt=Date.now(),scope=Object.freeze({}),negative=saved.payload.kind.endsWith('revocation');
  let initialDependency,verifiedExecution;
  if(existing?.status!=='activated'){
   const currentHead=await head(saved.payload.kind);
   if(canonical(currentHead)!==canonical(saved.payload.expectedHead))throw fail('Approval head changed; review the current revision',409);
   const proposal=command?.proposal??Object.fromEntries(['id','payload','message','digest','safe_tx_hash','transaction_data'].map(k=>[k,saved[k]]));
   if(negative)initialDependency=await vendor.collectReadAdmissionRootDependencies({transport:op,rootReview,now:observedAt});
   const expectedRootConfigurationDigest=negative?initialDependency.chain.rootConfigurationDigest:
    proposal.payload.kind===READ_CAPSULE_KIND?proposal.payload.document.chain.rootConfigurationDigest:proposal.payload.document.root.configurationDigest;
   const proofDeps={client:op.client,operationScope:scope,readRootConfiguration:rootConfiguration,expectedRootConfigurationDigest,
    verifyRoot:async()=>{const ens=await readEns('bittrees.eth',{client:op.client});if(ens.resolution.address?.toLowerCase()!==ROOT)throw fail('Controller changed',403);}};
   if(!frozen){
    const controller=(await query('SELECT h.revision,h.digest FROM public.roles_authority_head h WHERE h.singleton=true')).rows[0];
    command={version:1,kind:'roles-read-publication-command',source:'bittrees-tld.vercel.app',target:'roles-read-publication-intents-v1',
     operationId:randomUUID(),fence:1,frozenAt:new Date().toISOString(),authentication:{principal:ROOT,authenticatedAt:new Date(authenticatedAt).toISOString()},
     controller:{revision:Number(controller?.revision),digest:controller?.digest},transactionHash:body.transactionHash.toLowerCase(),proposal};
    const checked=await verifyAndFreezeReadPublication({command,outbox,deps:proofDeps,authenticationProofDigest:(await readNativeEntry()).proofDigest});
    frozen=checked.frozen;verifiedExecution=checked.verifiedExecution;
   }else verifiedExecution=await preverifyReadPublication(proposal,command.transactionHash,proofDeps);
  }
  const atNormalCapacity=async()=>Number((await query('SELECT count(*) AS count FROM public.roles_read_publication_intents')).rows[0].count)>=1022;
  if(!existing&&(!negative||!await atNormalCapacity())){
   try{await vendor.registerReadPublicationIntent(db,command);}catch(e){
    if(!negative||!String(e.message).includes('Publication history capacity exhausted')||!await atNormalCapacity())throw e;
   }
  }
  const p=vendor.readPublicationProposal(command);
  const policy=(await query('SELECT p.document FROM public.roles_authority_head h JOIN public.roles_authority_policies p ON p.digest=h.digest AND p.revision=h.revision WHERE h.singleton=true')).rows[0]?.document;
  const baseOptions={db,proposal:p,transactionHash:command.transactionHash,transport:op,verifiedExecution,initialDependency,observedAt,publicationCommand:command,readNativeEntry,readRootConfiguration:rootConfiguration};
  let result;
  const publish=async()=>{
  const rootCollect=({transport,now})=>vendor.collectReadAdmissionRootDependencies({transport,rootReview,now});
  if(p.payload.kind===READ_CAPSULE_KIND||p.payload.kind===READ_CAPSULE_REVOCATION_KIND)return activateReadAdmissionOperation({...baseOptions,policy,rootReview,
   collectDependencies:({transport,now})=>vendor.collectReadAdmissionDependencies({transport,capsule:p.payload.document,policy,rootReview,now}),
   collectRootDependencies:rootCollect,collectBootstrap:vendor.collectReadAdmissionBootstrap,initializeBootstrap:vendor.initializeReadAdmissionBootstrap});
  if(p.payload.kind===EMAIL_DELIVERY_KIND){
   const capsule=(await query('SELECT c.document FROM public.roles_read_capsule_head h JOIN public.roles_read_capsules c ON c.digest=h.digest WHERE h.singleton=true')).rows[0]?.document;
   return activateLegacyEmailDeliveryOperation({...baseOptions,collectDependencies:({transport,now})=>vendor.collectLegacyEmailDeliveryDependencies({transport,deliveryPolicy:p.payload.document,capsule,policy,rootReview,now})});
  }
  let witness=initialDependency;const collect=async()=>rootCollect({transport:op,now:observedAt});
  const store=createLegacyEmailDeliveryStore({db,readNativeEntry,publicationCommand:command,readRootDependencies:async()=>witness??(witness=await collect())});
  return activateLegacyEmailDelivery(p,command.transactionHash,{...store,verifyExecution:async(candidate,hash)=>{
   const proof=verifiedExecution?consumeRecordedNativeProof(verifiedExecution,candidate,hash,{chain:witness}):await verifyLegacyEmailDeliveryExecution(candidate,hash,{client:op.client,readRootConfiguration:rootConfiguration,
    expectedRootConfigurationDigest:witness.chain.rootConfigurationDigest,verifyRoot:async()=>{const ens=await readEns('bittrees.eth',{client:op.client});if(ens.resolution.address?.toLowerCase()!==ROOT)throw fail('Controller changed',403);}});
   witness=await collect();return proof;
  }});
  };
  result=await publish();
  const committed=await vendor.readPublicationIntent(db,command);
  if(committed?.status!=='activated'||!committed.receipt)throw fail('Publication outcome is uncertain. Reconcile the original review.',503);
  await readNativeEntry();
  await outbox.complete(command,committed.receipt);
  return {...result,operationId:command.operationId,receipt:committed.receipt};
 }
 return {review,record,activate,close:()=>{op.close();db.close();local.close();},state:async()=>({read:await head(READ_CAPSULE_KIND),email:await head(EMAIL_DELIVERY_KIND),
  proposals:(await local.query("SELECT p.id,p.payload,p.message,p.digest,p.safe_tx_hash,p.status,p.proof,p.created_at,o.state AS publication_state,o.operation_id,o.command->>'transactionHash' AS original_execution_hash FROM public.tld_proposals p LEFT JOIN public.tld_read_publication_outbox o ON o.proposal_id=p.id WHERE p.payload->>'kind'=ANY($1::text[]) ORDER BY p.created_at DESC LIMIT 50",[[...kinds.keys()]])).rows,stagingAvailable:false})};
}
