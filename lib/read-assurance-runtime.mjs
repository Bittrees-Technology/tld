// Actual deployment-side wiring, disabled by default. No sibling imports or HTTP callbacks.
import {readFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {ROOT,fail} from './policy.mjs';
import {canonical} from '../shared/signed-action.mjs';
import {readEns} from './live.mjs';
import {approverDatabase,approverJob,inspectApproverDatabase} from './read-assurance-database.mjs';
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
export async function createReadAssuranceRuntime({principal,authenticatedAt,env=process.env,dbFactory=approverDatabase,vendorLoader=loadVendor,startedAt=Date.now()}={}) {
 if(env.TLD_READ_ASSURANCE_ADMIN_ENABLED!=='1')throw fail('Not found',404);
 if(principal!==ROOT||!Number.isFinite(Date.parse(authenticatedAt))||Date.parse(authenticatedAt)>Date.now())throw fail('Native controller sign-in required',403);
 if(!readAssuranceConfigured(env))throw fail('Read approval service is not configured',503);
 const db=approverJob(dbFactory(env.TLD_ROLES_APPROVER_DATABASE_URL),{startedAt});
 try{await inspectApproverDatabase(db,{controllerLockOwner:env.TLD_ROLES_CONTROLLER_LOCK_OWNER});}catch(e){db.close();throw e;}
 let vendor,base;try{vendor=await vendorLoader(env);base=vendor.createReadAdmissionTransport({env:{BGOV_RPC_MODE:'configured',BGOV_RPC_URL:env.TLD_READ_ASSURANCE_RPC_URL},signal:db.signal,deadlineMs:Math.min(12000,db.remaining())});}catch(e){db.close();throw e;}
 const op=createRecordedProofOperation(base);
 try{const ens=await readEns('bittrees.eth',{client:op.client});if(ens.resolution.address?.toLowerCase()!==ROOT)throw fail('Controller authority changed',403);}catch(e){op.close();db.close();throw e;}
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
  const [existing]=(await query('SELECT * FROM public.tld_proposals WHERE id=$1::uuid',[body.requestId])).rows;
  if(existing){
   if(existing.payload.kind!==body.kind||canonical(existing.payload.document)!==canonical(body.document)||canonical(existing.transaction_data)!==canonical(body.transactionData))throw fail('Saved review differs; use a new review identifier',409);
   return {id:existing.id,status:existing.status,message:existing.message,digest:existing.digest,safeTxHash:existing.safe_tx_hash,staged:false};
  }
  const r=await review(body),safeTxHash=recordedTransactionHash(body.transactionData,r.message),payload={kind:body.kind,document:r.document,expectedHead:r.expectedHead};
  const table=kinds.get(body.kind);
  const result=await query(`WITH h AS MATERIALIZED (SELECT * FROM public.${table} WHERE singleton=true FOR UPDATE),written AS (
   INSERT INTO public.tld_proposals(id,actor,payload,message,digest,safe_tx_hash,transaction_data)
   SELECT $1::uuid,$2,$3::jsonb,$4,$5,$6,$7::jsonb FROM h WHERE h.revision=$8 AND h.digest IS NOT DISTINCT FROM $9
   AND h.generation=$10 AND h.status=$11 RETURNING id
  ),audit AS(INSERT INTO public.roles_audit(id,actor,action) SELECT pg_catalog.gen_random_uuid(),$2,'tld_read_review:'||$1 FROM written RETURNING id)
  SELECT id FROM written WHERE EXISTS(SELECT 1 FROM audit)`,[body.requestId,ROOT,JSON.stringify(payload),r.message,r.digest,safeTxHash,JSON.stringify(body.transactionData),r.expectedHead.revision,r.expectedHead.digest,r.expectedHead.generation,r.expectedHead.status]);
  if(result.rows.length!==1)throw fail('Approval head changed; review again',409);
  return {id:body.requestId,status:'prepared',message:r.message,digest:r.digest,safeTxHash,staged:false};
 }
 async function activate(body) {
  const p=(await query('SELECT * FROM public.tld_proposals WHERE id=$1::uuid',[body.id])).rows[0];
  if(!p||!kinds.has(p.payload.kind))throw fail('Approval not found',404);
  const policy=(await query('SELECT p.document FROM public.roles_authority_head h JOIN public.roles_authority_policies p ON p.digest=h.digest AND p.revision=h.revision WHERE h.singleton=true')).rows[0]?.document;
  const baseOptions={db,proposal:p,transactionHash:body.transactionHash,transport:op,readRootConfiguration:rootConfiguration};
  const rootCollect=({transport,now})=>vendor.collectReadAdmissionRootDependencies({transport,rootReview,now});
  if(p.payload.kind===READ_CAPSULE_KIND||p.payload.kind===READ_CAPSULE_REVOCATION_KIND)return activateReadAdmissionOperation({...baseOptions,policy,rootReview,
   collectDependencies:({transport,now})=>vendor.collectReadAdmissionDependencies({transport,capsule:p.payload.document,policy,rootReview,now}),
   collectRootDependencies:rootCollect,collectBootstrap:vendor.collectReadAdmissionBootstrap,initializeBootstrap:vendor.initializeReadAdmissionBootstrap});
  if(p.payload.kind===EMAIL_DELIVERY_KIND){
   const capsule=(await query('SELECT c.document FROM public.roles_read_capsule_head h JOIN public.roles_read_capsules c ON c.digest=h.digest WHERE h.singleton=true')).rows[0]?.document;
   return activateLegacyEmailDeliveryOperation({...baseOptions,collectDependencies:({transport,now})=>vendor.collectLegacyEmailDeliveryDependencies({transport,deliveryPolicy:p.payload.document,capsule,policy,rootReview,now})});
  }
  let witness;const observedAt=Date.now();const collect=async()=>rootCollect({transport:op,now:observedAt});
  const store=createLegacyEmailDeliveryStore({db,readRootDependencies:async()=>witness??(witness=await collect())});
  return activateLegacyEmailDelivery(p,body.transactionHash,{...store,verifyExecution:async(candidate,hash)=>{
   const proof=await verifyLegacyEmailDeliveryExecution(candidate,hash,{client:op.client,readRootConfiguration:rootConfiguration,
    expectedRootConfigurationDigest:witness.chain.rootConfigurationDigest,verifyRoot:async()=>{const ens=await readEns('bittrees.eth',{client:op.client});if(ens.resolution.address?.toLowerCase()!==ROOT)throw fail('Controller changed',403);}});
   witness=await collect();return proof;
  }});
 }
 return {review,record,activate,close:()=>{op.close();db.close();},state:async()=>({read:await head(READ_CAPSULE_KIND),email:await head(EMAIL_DELIVERY_KIND),
  proposals:(await query("SELECT id,payload,message,digest,safe_tx_hash,status,proof,created_at FROM public.tld_proposals WHERE payload->>'kind'=ANY($1::text[]) ORDER BY created_at DESC LIMIT 50",[[...kinds.keys()]])).rows,stagingAvailable:false})};
}
