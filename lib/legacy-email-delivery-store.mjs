import {parseReadPublicationCommand,readPublicationCommandDigest,readPublicationProposal} from './read-publication-contract.mjs';
import {verifyReadPublicationReceipt} from './read-publication-receipt.mjs';
// Dormant publication adapter. Existing explicitly supplied Roles DB only.
// No connections, migrations, routes, environment variables or background work.
import {createHash} from 'node:crypto';
import {ROOT,fail} from './policy.mjs';
import {READ_ENVELOPE_MS} from '../shared/read-admission.mjs';
import {canonical} from '../shared/signed-action.mjs';
import {activateLegacyEmailDelivery,legacyEmailDeliveryStoredRecipe,EMAIL_DELIVERY_KIND,EMAIL_DELIVERY_REVOCATION_KIND} from './legacy-email-delivery-lifecycle.mjs';
import {recordedSafeMessageHash,RECORDED_MESSAGE_MODE} from './read-admission-capsule-proof.mjs';
import {parseReadAdmissionCapsule,readAdmissionDigest} from './read-admission-capsule-schema.mjs';
import {parseLegacyEmailDeliveryPolicy} from './legacy-email-delivery-schema.mjs';
import {readAdmissionCapsuleMessage} from '../shared/read-admission.mjs';
const unavailable=()=>{throw fail('Existing local Roles publication storage is unavailable',503);};
const relations=['roles_authority_head','roles_authority_policies','roles_email_delivery_head','roles_email_delivery_policies','roles_read_capsule_head','roles_read_capsules',
 'roles_read_sync_state','roles_read_source_bindings','roles_audit','roles_read_publication_intents'];
// Lock order is fixed across both snapshots and publication. The current controller
// head is read/locked only; it is never advanced by this independent read capsule.
const locked=`controller AS MATERIALIZED (SELECT * FROM public.roles_read_lock_controller()),
 a AS MATERIALIZED (SELECT (pg_catalog.jsonb_populate_record(NULL::public.roles_authority_head,controller.authority)).* FROM controller),
 p AS MATERIALIZED (SELECT (pg_catalog.jsonb_populate_record(NULL::public.roles_authority_policies,controller.policy)).* FROM controller),
 h AS MATERIALIZED (SELECT h.* FROM public.roles_email_delivery_head h,controller WHERE h.singleton=true FOR UPDATE OF h),
 e AS MATERIALIZED (SELECT e.* FROM public.roles_email_delivery_policies e,h WHERE e.digest=h.digest FOR UPDATE OF e),
 vh AS MATERIALIZED (SELECT * FROM public.roles_read_capsule_head WHERE singleton=true FOR UPDATE),
 v AS MATERIALIZED (SELECT v.* FROM public.roles_read_capsules v,vh WHERE v.digest=vh.digest FOR UPDATE OF v),
 s AS MATERIALIZED (SELECT * FROM public.roles_read_sync_state WHERE watch_digest=coalesce($1,(SELECT document->'watch'->>'digest' FROM v)) FOR UPDATE),
 b AS MATERIALIZED (SELECT * FROM public.roles_read_source_bindings WHERE project='insights' FOR UPDATE),
 snapshot AS MATERIALIZED (SELECT pg_catalog.to_jsonb(a) AS authority,pg_catalog.to_jsonb(p) AS policy,pg_catalog.to_jsonb(h) AS head,
 pg_catalog.to_jsonb(e) AS current_policy,pg_catalog.to_jsonb(vh) AS read_head,pg_catalog.to_jsonb(v) AS read_capsule,
 pg_catalog.to_jsonb(s) AS sync,pg_catalog.to_jsonb(b) AS source,
 pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.jsonb_build_object('authority',pg_catalog.to_jsonb(a),'policy',pg_catalog.to_jsonb(p),'head',pg_catalog.to_jsonb(h),
 'delivery',pg_catalog.to_jsonb(e),'readHead',pg_catalog.to_jsonb(vh),'readCapsule',pg_catalog.to_jsonb(v),'sync',pg_catalog.to_jsonb(s),'source',pg_catalog.to_jsonb(b))::text,'UTF8')),'hex') AS guard
 FROM a,p,h LEFT JOIN e ON true LEFT JOIN vh ON true LEFT JOIN v ON true LEFT JOIN s ON true LEFT JOIN b ON true)`;

export function createLegacyEmailDeliveryStore({db,policy,readDependencies,readRootDependencies,readNativeEntry,publicationCommand,now=Date.now}={}) {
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
  let row=(await query('SELECT * FROM public.roles_read_publication_intents WHERE id=$1::uuid',[candidate.id])).rows[0];
  if(!row&&publicationCommand&&candidate.payload?.kind?.endsWith('revocation')){
   const command=parseReadPublicationCommand(publicationCommand);
   row={...readPublicationProposal(command),operation_id:command.operationId,command,command_digest:readPublicationCommandDigest(command)};
  }
  if(row&&publicationCommand&&canonical(row.command)!==canonical(parseReadPublicationCommand(publicationCommand)))unavailable();
  if(!row||(!allowActivated&&row.status!=='prepared'))unavailable();
  const command=parseReadPublicationCommand(row.command);
  if(readPublicationCommandDigest(command)!==row.command_digest||canonical(command.proposal)!==canonical(Object.fromEntries(['id','payload','message','digest','safe_tx_hash','transaction_data'].map(k=>[k,row[k]]))))unavailable();
  for(const key of ['id','payload','message','digest','safe_tx_hash','transaction_data'])
   if(canonical(row[key])!==canonical(candidate[key]))unavailable();
  return row;
 }
 async function readContext(candidate) {
  const stored=await storedProposal(candidate),negative=stored.payload.kind===EMAIL_DELIVERY_REVOCATION_KIND;
  if(!negative&&stored.payload.kind!==EMAIL_DELIVERY_KIND)unavailable();
  const recipe=legacyEmailDeliveryStoredRecipe(stored,now());
  const document=negative?null:parseLegacyEmailDeliveryPolicy(stored.payload.document,now());
  if(document&&policy&&canonical(document)!==canonical(parseLegacyEmailDeliveryPolicy(policy,now())))unavailable();
  const reader=negative?readRootDependencies:readDependencies;
  if(typeof reader!=='function')unavailable();
  // Current native Root recovery is independent of positive service eligibility.
  // Both trusted readers run before DB locks and retain original observation time.
  const dependency=structuredClone(await reader());
  if(dependency?.verified!==true||!Number.isSafeInteger(dependency.checkedAt)||dependency.checkedAt>now()||
   now()-dependency.checkedAt>=READ_ENVELOPE_MS||!Number.isSafeInteger(dependency.expiresAt)||
   dependency.expiresAt>dependency.checkedAt+READ_ENVELOPE_MS||dependency.expiresAt<=now()||
   dependency.chain?.chainId!==1||dependency.chain.root!==ROOT||!/^[a-f0-9]{64}$/.test(dependency.chain.rootConfigurationDigest??''))unavailable();
  
  for(const anchor of [{number:dependency.latestBlock,hash:dependency.latestBlockHash},{number:dependency.finalizedBlock,hash:dependency.finalizedBlockHash}])
   if(typeof anchor.number!=='string'||!/^(0|[1-9][0-9]*)$/.test(anchor.number)||!/^0x[a-f0-9]{64}$/.test(anchor.hash??''))unavailable();
  if(BigInt(dependency.finalizedBlock)>BigInt(dependency.latestBlock))unavailable();
  const {rows}=await query(`WITH ${locked} SELECT * FROM snapshot`,[document?.dependency.watchDigest??null]);
  const row=rows[0];if(!row)unavailable();
  const a=row.authority,p=row.policy.document,s=row.sync,b=row.source;
  if(stored.command.controller.digest!==a.digest||stored.command.controller.revision!==Number(a.revision))unavailable();
  const current=row.read_capsule,head=row.read_head;
  let readCapsule=null;
  const policyDigest=createHash('sha256').update('Bittrees Roles policy approval v1\n'+canonical(p)).digest('hex');
  if(a.digest!==policyDigest||p.revision!==a.revision||
   (negative&&a.digest!==recipe.document.controllerDigest))unavailable();
  const controller={revision:a.revision,digest:a.digest,expiresAt:p.expiresAt};
  if(!negative) {
   if(!current||!head||head.digest!==document.dependency.readCapsuleDigest||head.status!=='active'||Number(head.generation)<=0||
    current.status!=='active'||current.revoked_at!==null||current.revision!==Number(head.revision)||!s||!b)unavailable();
   const v2=parseReadAdmissionCapsule(current.document,now()),approval=current.approval,v2message=readAdmissionCapsuleMessage(v2),proof=approval.proof;
   if(v2.revision!==Number(head.revision)||readAdmissionDigest(v2)!==head.digest||canonical(approval.document)!==canonical(v2)||
    !/^0x[a-f0-9]{64}$/.test(approval.safeTxHash??'')||approval.kind!=='read-admission-capsule'||approval.digest!==head.digest||approval.message!==v2message||
    proof?.mode!==RECORDED_MESSAGE_MODE||proof.safeMessageHash!==recordedSafeMessageHash(v2message).hash||proof.safeTxHash!==approval.safeTxHash||
    proof.rootConfigurationDigest!==v2.chain.rootConfigurationDigest||!/^0x[a-f0-9]{64}$/.test(proof.transactionHash??'')||
    !/^0x[a-f0-9]{64}$/.test(proof.blockHash??'')||!/^\d+$/.test(proof.blockNumber??'')||!/^\d+$/.test(proof.finalizedBlockNumber??'')||
    BigInt(proof.blockNumber)>BigInt(proof.finalizedBlockNumber)||canonical(dependency.chain)!==canonical(v2.chain)||
    canonical(v2.controller)!==canonical(document.controller)||v2.watch.digest!==document.dependency.watchDigest||
    v2.consumer.sourceKeyDigest!==document.source.keyDigest||v2.chain.rootConfigurationDigest!==document.root.configurationDigest||
    a.revision!==document.controller.revision||a.digest!==document.controller.digest||p.expiresAt!==document.controller.expiresAt||Date.parse(p.expiresAt)<=now()||
    String(s.latest_block)!==dependency.latestBlock||s.latest_block_hash!==dependency.latestBlockHash||
    String(s.finalized_block)!==dependency.finalizedBlock||s.finalized_block_hash!==dependency.finalizedBlockHash||
    s.chain_id!==1||s.policy_digest!==a.digest||s.root_configuration_digest!==document.root.configurationDigest||
    b.key_digest!==document.source.keyDigest||b.enabled!==true||b.revoked_at!==null||Date.parse(b.expires_at)<=now())unavailable();
   // Active V2 approval must still be recorded at both current pinned blocks.
   const recorded=dependency.readCapsuleApproval;
   if(recorded?.digest!==head.digest)unavailable();
   for(const [key,block] of [['finalized',dependency.finalizedBlock],['latest',dependency.latestBlock]])
    if(recorded[key]?.mode!==RECORDED_MESSAGE_MODE||recorded[key]?.messageHash!==proof.safeMessageHash||recorded[key]?.block!==block)unavailable();
   readCapsule={digest:head.digest,generation:Number(head.generation),status:head.status,approved:true};
  }
  if(now()-dependency.checkedAt>=READ_ENVELOPE_MS||dependency.expiresAt<=now())unavailable();
  const publicationEvidence={databaseGuard:row.guard,dependency};
  const guard=createHash('sha256').update(canonical(publicationEvidence)).digest('hex');
  return {verified:true,checkedAt:dependency.checkedAt,guard,publicationEvidence,controller,chain:dependency.chain,
   readCapsule,
   watch:document?{digest:document.dependency.watchDigest,health:s.health,contiguous:s.contiguous,dependenciesReviewed:s.dependencies_reviewed,
    healthyUntil:Date.parse(s.last_event_poll_at)+90000}:null,
   source:document?{keyDigest:b.key_digest,enabled:b.enabled,revoked:b.revoked_at!==null,notAfter:Date.parse(b.expires_at)}:null,
   deliveryHead:{revision:Number(row.head.revision),digest:row.head.digest,generation:Number(row.head.generation),status:row.head.status}};
 }
 async function reconcile(candidate,transactionHash) {
  const proposal=await storedProposal(candidate,{allowActivated:true});
  if(proposal.status!=='activated')return null;
  // Historical receipt validation never refreshes authority or grants access.
  const recipe=legacyEmailDeliveryStoredRecipe(proposal,Date.parse(proposal.payload.document.issuedAt));
  const result=await query(`SELECT c.*,pg_catalog.to_jsonb(h) AS head,
   (SELECT id::text FROM public.roles_audit WHERE actor=$2 AND action='tld_email_delivery:'||
    pg_catalog.jsonb_build_object('actor',$2::text,'action',$3::text,'revision',c.revision,'digest',c.digest)::text LIMIT 1) AS audit_id
   FROM public.roles_email_delivery_policies c CROSS JOIN public.roles_email_delivery_head h
   WHERE c.digest=$1 AND h.singleton=true`,[proposal.digest,ROOT,proposal.payload.kind]);
  const row=result.rows[0],proof=proposal.proof,approval=row?.approval;
  if(!row||!row.audit_id||Number(row.revision)!==recipe.document.revision||
   canonical(row.document)!==canonical(recipe.document)||approval.kind!==recipe.kind||
   approval.digest!==recipe.digest||approval.message!==recipe.message||approval.safeTxHash!==proposal.safe_tx_hash||
   canonical(approval.document)!==canonical(recipe.document)||canonical(approval.proof)!==canonical(proof)||
   proof?.mode!==RECORDED_MESSAGE_MODE||proof.safeTxHash!==proposal.safe_tx_hash||
   proof.safeMessageHash!==recordedSafeMessageHash(recipe.message).hash||
   proof.rootConfigurationDigest!==approval.publicationEvidence?.dependency?.chain?.rootConfigurationDigest||
   !/^0x[a-f0-9]{64}$/i.test(proof.transactionHash??'')||proof.transactionHash.toLowerCase()!==transactionHash?.toLowerCase()||
   !/^0x[a-f0-9]{64}$/i.test(proof.blockHash??'')||!/^\d+$/.test(proof.blockNumber??'')||
   !/^\d+$/.test(proof.finalizedBlockNumber??'')||BigInt(proof.blockNumber)>BigInt(proof.finalizedBlockNumber))unavailable();
  const receipt=verifyReadPublicationReceipt(proposal.receipt,proposal.command,{proof,now:now()});
  if(receipt.auditId!==row.audit_id)unavailable();
  const appliedStatus=recipe.kind===EMAIL_DELIVERY_KIND?'active':'revoked',generation=recipe.expectedHead.generation+1;
  const current=row.head.digest===recipe.digest&&Number(row.head.revision)===recipe.document.revision&&
   Number(row.head.generation)===generation&&row.head.status===appliedStatus;
  return {reconciled:true,status:current?appliedStatus:'superseded',appliedStatus,
   revision:recipe.document.revision,digest:recipe.digest,generation,proof,receipt};
 }
 async function compareAndSwapHead(request) {
  // Validate the complete publication request through the same canonical recipe
  // and specialized proof checks. These callbacks perform no external operation.
  const saved=request?.expectedProposal;
  if(!saved)return false;
  const proposal={id:saved.id,status:saved.status,message:saved.message,digest:saved.digest,safe_tx_hash:saved.safeTxHash,
   payload:saved.payload,transaction_data:saved.transactionData};
  const context=await readContext(proposal),negative=proposal.payload.kind===EMAIL_DELIVERY_REVOCATION_KIND;
  let valid=false;
  await activateLegacyEmailDelivery(proposal,request.approval?.proof?.transactionHash,{
   readContext:async()=>context,verifyExecution:async()=>request.approval.proof,
   compareAndSwapHead:async expected=>{valid=canonical(expected)===canonical(request);return valid;},
  },{now});
  if(!valid)return false;
  if(typeof readNativeEntry!=='function')unavailable();
  const nativeEntry=await readNativeEntry();
  if(nativeEntry?.principal!==ROOT||!Number.isSafeInteger(nativeEntry.checkedAt)||nativeEntry.checkedAt>now()||
   now()-nativeEntry.checkedAt>=5000||!Number.isSafeInteger(nativeEntry.expiresAt)||nativeEntry.expiresAt<=now())unavailable();
  const params=[negative?null:proposal.payload.document.dependency.watchDigest,JSON.stringify(request),saved.id,JSON.stringify(context.publicationEvidence),context.guard,JSON.stringify({principal:nativeEntry.principal,checkedAt:nativeEntry.checkedAt,expiresAt:nativeEntry.expiresAt}),JSON.stringify(await storedProposal(proposal))];
  const result=await query(`WITH ${locked},existing_intent AS MATERIALIZED (
   SELECT * FROM public.roles_read_publication_intents WHERE id=$3::uuid FOR UPDATE
  ),proposal AS MATERIALIZED (
   SELECT * FROM existing_intent UNION ALL
   SELECT (pg_catalog.jsonb_populate_record(NULL::public.roles_read_publication_intents,$7::jsonb)).*
   WHERE NOT EXISTS(SELECT 1 FROM existing_intent) AND $7::jsonb->'payload'->>'kind' LIKE '%revocation'
  ),eligible AS MATERIALIZED (
   SELECT snapshot.* FROM snapshot,proposal WHERE $6::jsonb->>'principal'='${ROOT}'
   AND pg_catalog.to_timestamp(($6::jsonb->>'checkedAt')::double precision/1000)>pg_catalog.clock_timestamp()-interval '5 seconds'
   AND pg_catalog.to_timestamp(($6::jsonb->>'checkedAt')::double precision/1000)<=pg_catalog.clock_timestamp()
   AND pg_catalog.to_timestamp(($6::jsonb->>'expiresAt')::double precision/1000)>pg_catalog.clock_timestamp()
   AND snapshot.guard=$4::jsonb->>'databaseGuard'
   AND pg_catalog.to_timestamp(($4::jsonb->'dependency'->>'expiresAt')::double precision/1000)>pg_catalog.clock_timestamp()
   AND $2::jsonb->'publicationEvidence'=$4::jsonb AND $2::jsonb->>'guard'=$5
   AND pg_catalog.to_timestamp(($4::jsonb->'dependency'->>'checkedAt')::double precision/1000)>pg_catalog.clock_timestamp()-interval '5 seconds'
   AND pg_catalog.to_timestamp(($4::jsonb->'dependency'->>'checkedAt')::double precision/1000)<=pg_catalog.clock_timestamp()
   AND (proposal.payload->>'kind'='legacy-email-delivery-revocation' OR (
    snapshot.sync->>'latest_block'=$4::jsonb->'dependency'->>'latestBlock'
   AND snapshot.sync->>'latest_block_hash'=$4::jsonb->'dependency'->>'latestBlockHash'
   AND snapshot.sync->>'finalized_block'=$4::jsonb->'dependency'->>'finalizedBlock'
   AND snapshot.sync->>'finalized_block_hash'=$4::jsonb->'dependency'->>'finalizedBlockHash'
   ))
   AND (snapshot.head->>'revision')::bigint=($2::jsonb->'expectedHead'->>'revision')::bigint
   AND snapshot.head->>'digest' IS NOT DISTINCT FROM $2::jsonb->'expectedHead'->>'digest'
   AND (snapshot.head->>'generation')::bigint=($2::jsonb->'expectedHead'->>'generation')::bigint
   AND snapshot.head->>'status'=$2::jsonb->'expectedHead'->>'status'
   AND (SELECT count(*) FROM public.roles_email_delivery_policies)<CASE WHEN proposal.payload->>'kind'='legacy-email-delivery-revocation' THEN 1024 ELSE 1023 END
   AND proposal.command->>'transactionHash'=$2::jsonb->'approval'->'proof'->>'transactionHash'
   AND proposal.command->'controller'->>'digest'=snapshot.authority->>'digest'
   AND (proposal.command->'controller'->>'revision')::bigint=(snapshot.authority->>'revision')::bigint
   AND proposal.status='prepared' AND proposal.message=$2::jsonb->'expectedProposal'->>'message'
   AND proposal.digest=$2::jsonb->'expectedProposal'->>'digest'
   AND proposal.safe_tx_hash=$2::jsonb->'expectedProposal'->>'safeTxHash'
   AND proposal.payload=$2::jsonb->'expectedProposal'->'payload'
   AND proposal.transaction_data=$2::jsonb->'expectedProposal'->'transactionData'
   AND (proposal.payload->>'kind'='legacy-email-delivery-revocation' OR (
    (snapshot.policy->'document'->>'expiresAt')::timestamptz>pg_catalog.clock_timestamp()
   AND ($2::jsonb->'next'->>'status'='revoked' OR ($2::jsonb->'approval'->'document'->>'expiresAt')::timestamptz>pg_catalog.clock_timestamp())
   AND (snapshot.source->>'expires_at')::timestamptz>pg_catalog.clock_timestamp()
   AND (snapshot.source->>'enabled')::boolean AND snapshot.source->>'revoked_at' IS NULL
   AND snapshot.read_head->>'status'='active' AND snapshot.read_capsule->>'status'='active' AND snapshot.read_capsule->>'revoked_at' IS NULL
   AND snapshot.read_head->>'digest'=$2::jsonb->'approval'->'document'->'dependency'->>'readCapsuleDigest'
   AND (snapshot.read_capsule->'document'->>'expiresAt')::timestamptz>pg_catalog.clock_timestamp()
   AND snapshot.sync->>'health'='healthy' AND (snapshot.sync->>'contiguous')::boolean
   AND (snapshot.sync->>'dependencies_reviewed')::boolean
   AND (snapshot.sync->>'last_event_poll_at')::timestamptz>pg_catalog.clock_timestamp()-interval '90 seconds'
   ))
  ),written AS (
   INSERT INTO public.roles_email_delivery_policies(digest,revision,previous_digest,document,approval,status,approved_at,revoked_at)
   SELECT $2::jsonb->'next'->>'digest',($2::jsonb->'next'->>'revision')::bigint,$2::jsonb->'expectedHead'->>'digest',
   $2::jsonb->'approval'->'document',$2::jsonb->'approval'||pg_catalog.jsonb_build_object('publicationEvidence',$4::jsonb),$2::jsonb->'next'->>'status',pg_catalog.clock_timestamp(),
   CASE WHEN $2::jsonb->'next'->>'status'='revoked' THEN pg_catalog.clock_timestamp() ELSE NULL END FROM eligible RETURNING digest,revision,status
  ),advanced AS (
   UPDATE public.roles_email_delivery_head h SET revision=w.revision,digest=w.digest,generation=($2::jsonb->'next'->>'generation')::bigint,status=w.status
   FROM written w WHERE h.singleton=true RETURNING h.digest
  ),retired AS (
   UPDATE public.roles_email_delivery_policies SET status='revoked',revoked_at=pg_catalog.clock_timestamp()
   WHERE digest=$2::jsonb->'expectedHead'->>'digest' AND $2::jsonb->'next'->>'status'='revoked'
   AND EXISTS(SELECT 1 FROM advanced) RETURNING digest
  ),audited AS (
   INSERT INTO public.roles_audit(id,actor,action) SELECT pg_catalog.gen_random_uuid(),'${ROOT}',
   'tld_email_delivery:'||($2::jsonb->'audit')::text FROM advanced RETURNING id
  ) SELECT public.roles_read_finalize_publication_intent(proposal.command_digest,proposal.command,
   $2::jsonb->'approval'->'proof',pg_catalog.jsonb_build_object('version',1,'kind','roles-read-publication-receipt',
    'operationId',proposal.operation_id::text,'commandDigest',proposal.command_digest,'proposalId',proposal.id::text,
    'action',proposal.payload->>'kind','transactionHash',proposal.command->>'transactionHash','applied',$2::jsonb->'next',
    'proof',$2::jsonb->'approval'->'proof','auditId',audited.id::text,
    'committedAt',pg_catalog.to_char(pg_catalog.clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))) AS id
   FROM proposal,audited`,params);
  return result.rows.length===1;
 }
 return {readContext,compareAndSwapHead,reconcile};
}
