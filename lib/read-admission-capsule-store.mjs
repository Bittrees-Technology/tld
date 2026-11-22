// Dormant publication adapter. Existing explicitly supplied Roles DB only.
// No connections, migrations, routes, environment variables or background work.
import {createHash} from 'node:crypto';
import {ROOT,fail} from './policy.mjs';
import {READ_ENVELOPE_MS} from '../shared/read-admission.mjs';
import {canonical} from '../shared/signed-action.mjs';
import {activateReadAdmissionCapsule,recipeFor,READ_CAPSULE_KIND,READ_CAPSULE_REVOCATION_KIND} from './read-admission-capsule.mjs';
import {recordedSafeMessageHash,RECORDED_MESSAGE_MODE} from './read-admission-capsule-proof.mjs';
import {parseReadAdmissionCapsule} from './read-admission-capsule-schema.mjs';
const unavailable=()=>{throw fail('Existing local Roles publication storage is unavailable',503);};
const relations=['roles_authority_head','roles_authority_policies','roles_read_capsule_head','roles_read_capsules',
 'roles_read_sync_state','roles_read_source_bindings','roles_audit','tld_proposals'];
// Lock order is fixed across both snapshots and publication. The current controller
// head is read/locked only; it is never advanced by this independent read capsule.
const locked=`controller AS MATERIALIZED (SELECT * FROM public.roles_read_lock_controller()),
 a AS MATERIALIZED (SELECT (pg_catalog.jsonb_populate_record(NULL::public.roles_authority_head,controller.authority)).* FROM controller),
 p AS MATERIALIZED (SELECT (pg_catalog.jsonb_populate_record(NULL::public.roles_authority_policies,controller.policy)).* FROM controller),
 h AS MATERIALIZED (SELECT * FROM public.roles_read_capsule_head WHERE singleton=true FOR UPDATE),
 c AS MATERIALIZED (SELECT c.* FROM public.roles_read_capsules c,h WHERE c.digest=h.digest FOR UPDATE OF c),
 s AS MATERIALIZED (SELECT * FROM public.roles_read_sync_state WHERE watch_digest=coalesce($1,(SELECT document->'watch'->>'digest' FROM c)) FOR UPDATE),
 b AS MATERIALIZED (SELECT * FROM public.roles_read_source_bindings WHERE project='insights' FOR UPDATE),
 snapshot AS MATERIALIZED (SELECT pg_catalog.to_jsonb(a) AS authority,pg_catalog.to_jsonb(p) AS policy,pg_catalog.to_jsonb(h) AS head,
 pg_catalog.to_jsonb(c) AS current_capsule,pg_catalog.to_jsonb(s) AS sync,pg_catalog.to_jsonb(b) AS source,
 pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.jsonb_build_object('authority',pg_catalog.to_jsonb(a),'policy',pg_catalog.to_jsonb(p),'head',pg_catalog.to_jsonb(h),
 'capsule',pg_catalog.to_jsonb(c),'sync',pg_catalog.to_jsonb(s),'source',pg_catalog.to_jsonb(b))::text,'UTF8')),'hex') AS guard
 FROM a,p,h LEFT JOIN c ON true LEFT JOIN s ON true LEFT JOIN b ON true)`;

export function createReadAdmissionPublicationStore({db,capsule,readDependencies,readRootDependencies,now=Date.now}={}) {
 if(typeof db?.query!=='function'||(typeof readDependencies!=='function'&&typeof readRootDependencies!=='function'))unavailable();
 const query=async(text,params)=>{
  const result=typeof db==='function'?await db.query(text,params,{fullResults:true}):await db.query(text,params);
  const normalized=Array.isArray(result)?{rows:result}:result;
  if(!Array.isArray(normalized?.rows))unavailable();
  return normalized;
 };
 async function requireLocalRelations() {
  const result=await query(`SELECT c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
   WHERE n.nspname='public' AND c.relname=ANY($1::text[]) AND c.relkind='r'`,[relations]);
  if(result.rows.length!==relations.length)unavailable();
 }
 async function storedProposal(candidate,{allowActivated=false}={}) {
  if(!candidate||!/^[-a-f0-9]{36}$/i.test(candidate.id??''))unavailable();
  await requireLocalRelations();
  const row=(await query('SELECT * FROM public.tld_proposals WHERE id=$1::uuid',[candidate.id])).rows[0];
  if(!row||(!allowActivated&&row.status!=='prepared'))unavailable();
  for(const key of ['id','payload','message','digest','safe_tx_hash','transaction_data'])
   if(canonical(row[key])!==canonical(candidate[key]))unavailable();
  return row;
 }
 async function readContext(candidate) {
  const stored=await storedProposal(candidate),negative=stored.payload.kind===READ_CAPSULE_REVOCATION_KIND;
  if(!negative&&stored.payload.kind!==READ_CAPSULE_KIND)unavailable();
  const recipe=recipeFor(stored,now());
  const document=negative?null:parseReadAdmissionCapsule(stored.payload.document,now());
  if(document&&capsule&&canonical(document)!==canonical(parseReadAdmissionCapsule(capsule,now())))unavailable();
  const reader=negative?readRootDependencies:readDependencies;
  if(typeof reader!=='function')unavailable();
  // Current native Root recovery is independent of positive service eligibility.
  // Both trusted readers run before DB locks and retain original observation time.
  const dependency=structuredClone(await reader());
  if(dependency?.verified!==true||!Number.isSafeInteger(dependency.checkedAt)||dependency.checkedAt>now()||
   now()-dependency.checkedAt>=READ_ENVELOPE_MS||!Number.isSafeInteger(dependency.expiresAt)||
   dependency.expiresAt>dependency.checkedAt+READ_ENVELOPE_MS||dependency.expiresAt<=now()||
   dependency.chain?.chainId!==1||dependency.chain.root!==ROOT||!/^[a-f0-9]{64}$/.test(dependency.chain.rootConfigurationDigest??''))unavailable();
  if(!negative&&canonical(dependency.chain)!==canonical(document.chain))unavailable();
  for(const anchor of [{number:dependency.latestBlock,hash:dependency.latestBlockHash},{number:dependency.finalizedBlock,hash:dependency.finalizedBlockHash}])
   if(typeof anchor.number!=='string'||!/^(0|[1-9][0-9]*)$/.test(anchor.number)||!/^0x[a-f0-9]{64}$/.test(anchor.hash??''))unavailable();
  if(BigInt(dependency.finalizedBlock)>BigInt(dependency.latestBlock))unavailable();
  const {rows}=await query(`WITH ${locked} SELECT * FROM snapshot`,[document?.watch.digest??null]);
  const row=rows[0];if(!row)unavailable();
  const a=row.authority,p=row.policy.document,s=row.sync,b=row.source;
  const policyDigest=createHash('sha256').update('Bittrees Roles policy approval v1\n'+canonical(p)).digest('hex');
  if(a.digest!==policyDigest||p.revision!==a.revision||
   (negative&&a.digest!==recipe.document.controllerDigest))unavailable();
  const controller={revision:a.revision,digest:a.digest,expiresAt:p.expiresAt};
  if(!negative&&(a.revision!==document.controller.revision||a.digest!==document.controller.digest||
   p.expiresAt!==document.controller.expiresAt||Date.parse(p.expiresAt)<=now()||
   !s||!b||String(s.latest_block)!==dependency.latestBlock||s.latest_block_hash!==dependency.latestBlockHash||
   String(s.finalized_block)!==dependency.finalizedBlock||s.finalized_block_hash!==dependency.finalizedBlockHash||
   s.chain_id!==1||s.policy_digest!==a.digest||s.root_configuration_digest!==document.chain.rootConfigurationDigest||
   b.key_digest!==document.consumer.sourceKeyDigest||Date.parse(b.expires_at)<=now()))unavailable();
  if(now()-dependency.checkedAt>=READ_ENVELOPE_MS||dependency.expiresAt<=now())unavailable();
  const publicationEvidence={databaseGuard:row.guard,dependency};
  const guard=createHash('sha256').update(canonical(publicationEvidence)).digest('hex');
  return {verified:true,checkedAt:dependency.checkedAt,guard,publicationEvidence,controller,chain:dependency.chain,
   watch:document?{...document.watch,health:s.health,contiguous:s.contiguous&&s.dependencies_reviewed,
    generation:Number(s.generation),healthyUntil:Date.parse(s.last_event_poll_at)+document.watch.maxEventLagMs}:null,
   capsuleHead:{revision:Number(row.head.revision),digest:row.head.digest,generation:Number(row.head.generation),status:row.head.status}};
 }
 async function reconcile(candidate,transactionHash) {
  const proposal=await storedProposal(candidate,{allowActivated:true});
  if(proposal.status!=='activated')return null;
  // Historical receipt validation never refreshes authority or grants access.
  const recipe=recipeFor(proposal,Date.parse(proposal.payload.document.issuedAt));
  const result=await query(`SELECT c.*,pg_catalog.to_jsonb(h) AS head,
   EXISTS(SELECT 1 FROM public.roles_audit WHERE actor=$2 AND action='tld_read_capsule:'||
    pg_catalog.jsonb_build_object('actor',$2::text,'action',$3::text,'revision',c.revision,'digest',c.digest)::text) AS audited
   FROM public.roles_read_capsules c CROSS JOIN public.roles_read_capsule_head h
   WHERE c.digest=$1 AND h.singleton=true`,[proposal.digest,ROOT,proposal.payload.kind]);
  const row=result.rows[0],proof=proposal.proof,approval=row?.approval;
  if(!row||!row.audited||Number(row.revision)!==recipe.document.revision||
   canonical(row.document)!==canonical(recipe.document)||approval.kind!==recipe.kind||
   approval.digest!==recipe.digest||approval.message!==recipe.message||approval.safeTxHash!==proposal.safe_tx_hash||
   canonical(approval.document)!==canonical(recipe.document)||canonical(approval.proof)!==canonical(proof)||
   proof?.mode!==RECORDED_MESSAGE_MODE||proof.safeTxHash!==proposal.safe_tx_hash||
   proof.safeMessageHash!==recordedSafeMessageHash(recipe.message).hash||
   proof.rootConfigurationDigest!==approval.publicationEvidence?.dependency?.chain?.rootConfigurationDigest||
   !/^0x[a-f0-9]{64}$/i.test(proof.transactionHash??'')||proof.transactionHash.toLowerCase()!==transactionHash?.toLowerCase()||
   !/^0x[a-f0-9]{64}$/i.test(proof.blockHash??'')||!/^\d+$/.test(proof.blockNumber??'')||
   !/^\d+$/.test(proof.finalizedBlockNumber??'')||BigInt(proof.blockNumber)>BigInt(proof.finalizedBlockNumber))unavailable();
  const appliedStatus=recipe.kind===READ_CAPSULE_KIND?'active':'revoked',generation=recipe.expectedHead.generation+1;
  const current=row.head.digest===recipe.digest&&Number(row.head.revision)===recipe.document.revision&&
   Number(row.head.generation)===generation&&row.head.status===appliedStatus;
  return {reconciled:true,status:current?appliedStatus:'superseded',appliedStatus,
   revision:recipe.document.revision,digest:recipe.digest,generation,proof};
 }
 async function compareAndSwapHead(request) {
  // Validate the complete publication request through the same canonical recipe
  // and specialized proof checks. These callbacks perform no external operation.
  const saved=request?.expectedProposal;
  if(!saved)return false;
  const proposal={id:saved.id,status:saved.status,message:saved.message,digest:saved.digest,safe_tx_hash:saved.safeTxHash,
   payload:saved.payload,transaction_data:saved.transactionData};
  const context=await readContext(proposal),negative=proposal.payload.kind===READ_CAPSULE_REVOCATION_KIND;
  let valid=false;
  await activateReadAdmissionCapsule(proposal,request.approval?.proof?.transactionHash,{
   readContext:async()=>context,verifyExecution:async()=>request.approval.proof,
   compareAndSwapHead:async expected=>{valid=canonical(expected)===canonical(request);return valid;},
  },{now});
  if(!valid)return false;
  const params=[negative?null:proposal.payload.document.watch.digest,JSON.stringify(request),saved.id,JSON.stringify(context.publicationEvidence),context.guard];
  const result=await query(`WITH ${locked},proposal AS MATERIALIZED (
   SELECT * FROM public.tld_proposals WHERE id=$3::uuid FOR UPDATE
  ),eligible AS MATERIALIZED (
   SELECT snapshot.* FROM snapshot,proposal WHERE snapshot.guard=$4::jsonb->>'databaseGuard'
   AND pg_catalog.to_timestamp(($4::jsonb->'dependency'->>'expiresAt')::double precision/1000)>pg_catalog.clock_timestamp()
   AND $2::jsonb->'publicationEvidence'=$4::jsonb AND $2::jsonb->>'guard'=$5
   AND pg_catalog.to_timestamp(($4::jsonb->'dependency'->>'checkedAt')::double precision/1000)>pg_catalog.clock_timestamp()-interval '5 seconds'
   AND pg_catalog.to_timestamp(($4::jsonb->'dependency'->>'checkedAt')::double precision/1000)<=pg_catalog.clock_timestamp()
   AND (proposal.payload->>'kind'='read-admission-capsule-revocation' OR (
    snapshot.sync->>'latest_block'=$4::jsonb->'dependency'->>'latestBlock'
   AND snapshot.sync->>'latest_block_hash'=$4::jsonb->'dependency'->>'latestBlockHash'
   AND snapshot.sync->>'finalized_block'=$4::jsonb->'dependency'->>'finalizedBlock'
   AND snapshot.sync->>'finalized_block_hash'=$4::jsonb->'dependency'->>'finalizedBlockHash'
   ))
   AND (snapshot.head->>'revision')::bigint=($2::jsonb->'expectedHead'->>'revision')::bigint
   AND snapshot.head->>'digest' IS NOT DISTINCT FROM $2::jsonb->'expectedHead'->>'digest'
   AND (snapshot.head->>'generation')::bigint=($2::jsonb->'expectedHead'->>'generation')::bigint
   AND snapshot.head->>'status'=$2::jsonb->'expectedHead'->>'status'
   AND proposal.status='prepared' AND proposal.message=$2::jsonb->'expectedProposal'->>'message'
   AND proposal.digest=$2::jsonb->'expectedProposal'->>'digest'
   AND proposal.safe_tx_hash=$2::jsonb->'expectedProposal'->>'safeTxHash'
   AND proposal.payload=$2::jsonb->'expectedProposal'->'payload'
   AND proposal.transaction_data=$2::jsonb->'expectedProposal'->'transactionData'
   AND (proposal.payload->>'kind'='read-admission-capsule-revocation' OR (
    (snapshot.policy->'document'->>'expiresAt')::timestamptz>pg_catalog.clock_timestamp()
   AND ($2::jsonb->'next'->>'status'='revoked' OR ($2::jsonb->'approval'->'document'->>'expiresAt')::timestamptz>pg_catalog.clock_timestamp())
   AND (snapshot.source->>'expires_at')::timestamptz>pg_catalog.clock_timestamp()
   AND snapshot.sync->>'health'='healthy' AND (snapshot.sync->>'contiguous')::boolean
   AND (snapshot.sync->>'dependencies_reviewed')::boolean
   AND (snapshot.sync->>'last_event_poll_at')::timestamptz>pg_catalog.clock_timestamp()-interval '90 seconds'
   ))
  ),written AS (
   INSERT INTO public.roles_read_capsules(digest,revision,previous_digest,document,approval,status,approved_at,revoked_at)
   SELECT $2::jsonb->'next'->>'digest',($2::jsonb->'next'->>'revision')::bigint,$2::jsonb->'expectedHead'->>'digest',
   $2::jsonb->'approval'->'document',$2::jsonb->'approval'||pg_catalog.jsonb_build_object('publicationEvidence',$4::jsonb),$2::jsonb->'next'->>'status',pg_catalog.clock_timestamp(),
   CASE WHEN $2::jsonb->'next'->>'status'='revoked' THEN pg_catalog.clock_timestamp() ELSE NULL END FROM eligible RETURNING digest,revision,status
  ),advanced AS (
   UPDATE public.roles_read_capsule_head h SET revision=w.revision,digest=w.digest,generation=($2::jsonb->'next'->>'generation')::bigint,status=w.status
   FROM written w WHERE h.singleton=true RETURNING h.digest
  ),source_changed AS (
   UPDATE public.roles_read_source_bindings SET enabled=($2::jsonb->'next'->>'status'='active'),generation=generation+1,
   revoked_at=CASE WHEN $2::jsonb->'next'->>'status'='revoked' THEN pg_catalog.clock_timestamp() ELSE NULL END
   WHERE project='insights' AND EXISTS(SELECT 1 FROM advanced) RETURNING project
  ),retired AS (
   UPDATE public.roles_read_capsules SET status='revoked',revoked_at=pg_catalog.clock_timestamp()
   WHERE digest=$2::jsonb->'expectedHead'->>'digest' AND $2::jsonb->'next'->>'status'='revoked'
   AND EXISTS(SELECT 1 FROM advanced) RETURNING digest
  ),audited AS (
   INSERT INTO public.roles_audit(id,actor,action) SELECT pg_catalog.gen_random_uuid(),'${ROOT}',
   'tld_read_capsule:'||($2::jsonb->'audit')::text FROM advanced WHERE $2::jsonb->'next'->>'status'='revoked' OR EXISTS(SELECT 1 FROM source_changed) RETURNING id
  ) UPDATE public.tld_proposals SET status='activated',proof=$2::jsonb->'approval'->'proof'
  WHERE id=$3::uuid AND status='prepared' AND EXISTS(SELECT 1 FROM audited) RETURNING id`,params);
  return result.rows.length===1;
 }
 return {readContext,compareAndSwapHead,reconcile};
}
