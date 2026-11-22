// Dormant publication adapter. Existing explicitly supplied Roles DB only.
// No connections, migrations, routes, environment variables or background work.
import {createHash} from 'node:crypto';
import {ROOT,fail} from './policy.mjs';
import {canonical} from '../shared/signed-action.mjs';
import {activateReadAdmissionCapsule} from './read-admission-capsule.mjs';
import {parseReadAdmissionCapsule} from './read-admission-capsule-schema.mjs';
const unavailable=()=>{throw fail('Existing local Roles publication storage is unavailable',503);};
const relations=['roles_authority_head','roles_authority_policies','roles_read_capsule_head','roles_read_capsules',
 'roles_read_sync_state','roles_read_source_bindings','roles_audit','tld_proposals'];
// Lock order is fixed across both snapshots and publication. The current controller
// head is read/locked only; it is never advanced by this independent read capsule.
const locked=`a AS MATERIALIZED (SELECT * FROM roles_authority_head WHERE singleton=true FOR UPDATE),
 p AS MATERIALIZED (SELECT p.* FROM roles_authority_policies p,a WHERE p.digest=a.digest AND p.revision=a.revision FOR UPDATE OF p),
 h AS MATERIALIZED (SELECT * FROM roles_read_capsule_head WHERE singleton=true FOR UPDATE),
 s AS MATERIALIZED (SELECT * FROM roles_read_sync_state WHERE watch_digest=$1 FOR UPDATE),
 b AS MATERIALIZED (SELECT * FROM roles_read_source_bindings WHERE project='insights' FOR UPDATE),
 snapshot AS MATERIALIZED (SELECT to_jsonb(a) AS authority,to_jsonb(p) AS policy,to_jsonb(h) AS head,
 to_jsonb(s) AS sync,to_jsonb(b) AS source,
 encode(sha256(convert_to(jsonb_build_object('authority',to_jsonb(a),'policy',to_jsonb(p),'head',to_jsonb(h),
 'sync',to_jsonb(s),'source',to_jsonb(b))::text,'UTF8')),'hex') AS guard
 FROM a,p,h,s,b)`;

export function createReadAdmissionPublicationStore({db,capsule,now=Date.now}={}) {
 if(typeof db?.query!=='function')unavailable();
 const document=parseReadAdmissionCapsule(capsule,now());
 async function requireLocalRelations() {
  const result=await db.query(`SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
   WHERE n.nspname=current_schema() AND c.relname=ANY($1::text[]) AND c.relkind='r'`,[relations]);
  if(result.rows.length!==relations.length)unavailable();
 }
 async function readContext() {
  await requireLocalRelations();
  const {rows}=await db.query(`WITH ${locked} SELECT * FROM snapshot`,[document.watch.digest]);
  const row=rows[0];if(!row)unavailable();
  const a=row.authority,p=row.policy.document,s=row.sync,b=row.source;
  const policyDigest=createHash('sha256').update('Bittrees Roles policy approval v1\n'+canonical(p)).digest('hex');
  if(a.digest!==policyDigest||a.revision!==document.controller.revision||a.digest!==document.controller.digest||
   p.expiresAt!==document.controller.expiresAt||Date.parse(p.expiresAt)<=now()||
   s.chain_id!==1||s.policy_digest!==a.digest||s.root_configuration_digest!==document.chain.rootConfigurationDigest||
   b.key_digest!==document.consumer.sourceKeyDigest||b.revoked_at!==null||Date.parse(b.expires_at)<=now())unavailable();
  const healthyUntil=Date.parse(s.last_event_poll_at)+document.watch.maxEventLagMs;
  return {verified:true,checkedAt:now(),guard:row.guard,controller:document.controller,chain:document.chain,
   watch:{...document.watch,health:s.health,contiguous:s.contiguous&&s.dependencies_reviewed,
    generation:Number(s.generation),healthyUntil},
   capsuleHead:{revision:Number(row.head.revision),digest:row.head.digest,generation:Number(row.head.generation),status:row.head.status}};
 }
 async function compareAndSwapHead(request) {
  // Validate the complete publication request through the same canonical recipe
  // and specialized proof checks. These callbacks perform no external operation.
  const context=await readContext(),saved=request?.expectedProposal;
  if(!saved)return false;
  const proposal={id:saved.id,status:saved.status,message:saved.message,digest:saved.digest,safe_tx_hash:saved.safeTxHash,
   payload:saved.payload,transaction_data:saved.transactionData};
  let valid=false;
  await activateReadAdmissionCapsule(proposal,request.approval?.proof?.transactionHash,{
   readContext:async()=>context,verifyExecution:async()=>request.approval.proof,
   compareAndSwapHead:async expected=>{valid=canonical(expected)===canonical(request);return valid;},
  },{now});
  if(!valid)return false;
  const params=[document.watch.digest,JSON.stringify(request),saved.id];
  const result=await db.query(`WITH ${locked},proposal AS MATERIALIZED (
   SELECT * FROM tld_proposals WHERE id=$3::uuid FOR UPDATE
  ),eligible AS MATERIALIZED (
   SELECT snapshot.* FROM snapshot,proposal WHERE snapshot.guard=$2::jsonb->>'guard'
   AND (snapshot.head->>'revision')::bigint=($2::jsonb->'expectedHead'->>'revision')::bigint
   AND snapshot.head->>'digest' IS NOT DISTINCT FROM $2::jsonb->'expectedHead'->>'digest'
   AND (snapshot.head->>'generation')::bigint=($2::jsonb->'expectedHead'->>'generation')::bigint
   AND snapshot.head->>'status'=$2::jsonb->'expectedHead'->>'status'
   AND proposal.status='prepared' AND proposal.message=$2::jsonb->'expectedProposal'->>'message'
   AND proposal.digest=$2::jsonb->'expectedProposal'->>'digest'
   AND proposal.safe_tx_hash=$2::jsonb->'expectedProposal'->>'safeTxHash'
   AND proposal.payload=$2::jsonb->'expectedProposal'->'payload'
   AND proposal.transaction_data=$2::jsonb->'expectedProposal'->'transactionData'
   AND (snapshot.policy->'document'->>'expiresAt')::timestamptz>clock_timestamp()
   AND ($2::jsonb->'next'->>'status'='revoked' OR ($2::jsonb->'approval'->'document'->>'expiresAt')::timestamptz>clock_timestamp())
   AND (snapshot.source->>'expires_at')::timestamptz>clock_timestamp() AND snapshot.source->>'revoked_at' IS NULL
   AND snapshot.sync->>'health'='healthy' AND (snapshot.sync->>'contiguous')::boolean
   AND (snapshot.sync->>'dependencies_reviewed')::boolean
   AND (snapshot.sync->>'last_event_poll_at')::timestamptz>clock_timestamp()-interval '90 seconds'
  ),written AS (
   INSERT INTO roles_read_capsules(digest,revision,previous_digest,document,approval,status,approved_at,revoked_at)
   SELECT $2::jsonb->'next'->>'digest',($2::jsonb->'next'->>'revision')::bigint,$2::jsonb->'expectedHead'->>'digest',
   $2::jsonb->'approval'->'document',$2::jsonb->'approval',$2::jsonb->'next'->>'status',clock_timestamp(),
   CASE WHEN $2::jsonb->'next'->>'status'='revoked' THEN clock_timestamp() ELSE NULL END FROM eligible RETURNING digest,revision,status
  ),advanced AS (
   UPDATE roles_read_capsule_head h SET revision=w.revision,digest=w.digest,generation=($2::jsonb->'next'->>'generation')::bigint,status=w.status
   FROM written w WHERE h.singleton=true RETURNING h.digest
  ),retired AS (
   UPDATE roles_read_capsules SET status='revoked',revoked_at=clock_timestamp()
   WHERE digest=$2::jsonb->'expectedHead'->>'digest' AND $2::jsonb->'next'->>'status'='revoked'
   AND EXISTS(SELECT 1 FROM advanced) RETURNING digest
  ),audited AS (
   INSERT INTO roles_audit(id,actor,action) SELECT gen_random_uuid(),'${ROOT}',
   'tld_read_capsule:'||($2::jsonb->'audit')::text FROM advanced RETURNING id
  ) UPDATE tld_proposals SET status='activated',proof=$2::jsonb->'approval'->'proof'
  WHERE id=$3::uuid AND status='prepared' AND EXISTS(SELECT 1 FROM audited) RETURNING id`,params);
  return result.rows.length===1;
 }
 return {readContext,compareAndSwapHead};
}
