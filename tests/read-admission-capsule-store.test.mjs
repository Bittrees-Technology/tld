import {registerFixtureIntent,nativeFixtureEntry} from './read-publication-intent-fixture.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {PGlite} from '@electric-sql/pglite';
import {fixture} from './read-admission-capsule-fixture.mjs';
import {canonical} from '../shared/signed-action.mjs';
import {ROOT} from '../lib/policy.mjs';
import {createReadAdmissionPublicationStore} from '../lib/read-admission-capsule-store.mjs';
import {activateReadAdmissionCapsule,readAdmissionCapsuleRecipe,readAdmissionRevocationRecipe} from '../lib/read-admission-capsule.mjs';
import {verifyRecordedCapsuleExecution} from '../lib/read-admission-capsule-proof.mjs';
async function setup() {
 const db=new PGlite(),f=fixture();
 await db.exec(await readFile(new URL('./fixtures/read-admission-mirror.sql',import.meta.url),'utf8'));
 await db.exec(await readFile(new URL('./fixtures/read-admission-publication-prerequisites.sql',import.meta.url),'utf8'));
 await db.exec(await readFile(new URL('./fixtures/read-admission-controller-lock.sql',import.meta.url),'utf8'));
 await db.exec(await readFile(new URL('./fixtures/read-publication-intents.sql',import.meta.url),'utf8'));
 const policy={revision:30,expiresAt:'9999-12-31T23:59:59.999Z',version:1};
 const controllerDigest=createHash('sha256').update('Bittrees Roles policy approval v1\n'+canonical(policy)).digest('hex');
 const capsule=structuredClone(f.proposal.payload.document);
 capsule.issuedAt=new Date(Date.now()-1000).toISOString();capsule.controller.digest=controllerDigest;capsule.chain.registryPolicyDigest=controllerDigest;
 const recipe=readAdmissionCapsuleRecipe({capsule,expectedHead:f.proposal.payload.expectedHead});
 Object.assign(f.proposal,{message:recipe.message,digest:recipe.digest,payload:{kind:recipe.kind,document:recipe.document,expectedHead:recipe.expectedHead}});f.bind();
 const proof=await verifyRecordedCapsuleExecution(f.proposal,f.txHash,f.deps);
 await db.query('INSERT INTO roles_authority_policies(digest,revision,document,signature) VALUES($1,30,$2,$3)',[controllerDigest,JSON.stringify(policy),'0x']);
 await db.query('INSERT INTO roles_authority_head VALUES(true,30,$1)',[controllerDigest]);
 await db.query(`INSERT INTO roles_read_source_bindings(project,key_digest,generation,expires_at,enabled) VALUES('insights',$1,1,clock_timestamp()+interval '1 hour',false)`,[capsule.consumer.sourceKeyDigest]);
 await db.query(`INSERT INTO roles_read_sync_state(watch_digest,policy_digest,chain_id,root_configuration_digest,health,latest_block,latest_block_hash,finalized_block,finalized_block_hash,contiguous,dependencies_reviewed,last_event_poll_at)
 VALUES($1,$2,1,$3,'healthy',101,$4,100,$5,true,true,clock_timestamp())`,[capsule.watch.digest,controllerDigest,capsule.chain.rootConfigurationDigest,'0x'+'b'.repeat(64),'0x'+'a'.repeat(64)]);
 async function saveProposal(p) {
  await registerFixtureIntent(db,p,f.txHash);
 }
 await saveProposal(f.proposal);
 const dependency={verified:true,checkedAt:Date.now(),expiresAt:Date.now()+4900,chain:structuredClone(capsule.chain),
  latestBlock:'101',latestBlockHash:'0x'+'b'.repeat(64),finalizedBlock:'100',finalizedBlockHash:'0x'+'a'.repeat(64),
  requiresRootApproval:true,eventContinuityVerified:false,guard:'7'.repeat(64)};
 const readDependencies=async()=>dependency;
 const readRootDependencies=async()=>({...dependency,chain:{chainId:1,root:ROOT,rootConfigurationDigest:dependency.chain.rootConfigurationDigest}});
 const store=createReadAdmissionPublicationStore({db,readNativeEntry:nativeFixtureEntry,capsule,readDependencies,readRootDependencies});
 const deps={...store,verifyExecution:async()=>proof};
 const activate=()=>activateReadAdmissionCapsule(f.proposal,f.txHash,deps);
 return {db,f,store,deps,proof,capsule,activate,saveProposal,controllerDigest,dependency,readDependencies,readRootDependencies};
}

test('real local publication atomically persists capsule, head, immutable proposal proof and audit',async()=>{
 const s=await setup();try {
  const result=await s.activate();assert.equal(result.status,'active');
  const head=(await s.db.query('SELECT revision,digest,generation,status FROM roles_read_capsule_head')).rows[0];
  assert.deepEqual(head,{revision:1,digest:s.f.proposal.digest,generation:1,status:'active'});
  assert.equal((await s.db.query('SELECT status FROM roles_read_publication_intents')).rows[0].status,'activated');
  assert.equal((await s.db.query('SELECT count(*) AS n FROM roles_audit')).rows[0].n,1);
  assert.equal((await s.db.query('SELECT digest FROM roles_authority_head')).rows[0].digest,s.controllerDigest);
  assert.equal((await s.db.query('SELECT enabled FROM roles_read_source_bindings')).rows[0].enabled,true);
  assert.equal((await s.activate()).reconciled,true);assert.equal((await s.db.query('SELECT count(*) AS n FROM roles_read_capsules')).rows[0].n,1);
 }finally {await s.db.close();}
});

test('concurrent publication has one winner and audit failure rolls back every write',async()=>{
 const s=await setup();try {
  const result=await Promise.allSettled([s.activate(),s.activate()]);
  assert(result.some(x=>x.status==='fulfilled')); // A late duplicate may reconcile the already committed receipt.
  assert.equal((await s.db.query('SELECT count(*) AS n FROM roles_audit')).rows[0].n,1);
 }finally {await s.db.close();}
 const r=await setup();try {
  await r.db.exec("ALTER TABLE roles_audit ADD CONSTRAINT reject_fixture_audit CHECK(action='unreachable')");
  await assert.rejects(r.activate());
  assert.equal((await r.db.query('SELECT revision FROM roles_read_capsule_head')).rows[0].revision,0);
  assert.equal((await r.db.query('SELECT count(*) AS n FROM roles_read_capsules')).rows[0].n,0);
  assert.equal((await r.db.query('SELECT status FROM roles_read_publication_intents')).rows[0].status,'prepared');
  assert.deepEqual((await r.db.query('SELECT enabled,generation FROM public.roles_read_source_bindings')).rows[0],{enabled:false,generation:1});
 }finally {await r.db.close();}
});

test('post-verification source/controller/watch/root or immutable proposal changes deny publication',async()=>{
 for(const query of [
  "UPDATE roles_read_source_bindings SET generation=generation+1",
  "UPDATE roles_authority_head SET revision=31",
  "UPDATE roles_read_sync_state SET root_configuration_digest=repeat('9',64)",
  "UPDATE roles_read_sync_state SET canonical_generation=canonical_generation+1",
  "UPDATE roles_read_sync_state SET health='unavailable'",
  "UPDATE roles_read_publication_intents SET message=message||'changed'",
  "UPDATE roles_read_publication_intents SET transaction_data=transaction_data||'{\"nonce\":81}'::jsonb",
  "UPDATE roles_read_publication_intents SET status='activated'",
 ]) {
  const s=await setup();try {
   s.deps.verifyExecution=async()=>{await s.db.exec(query);return s.proof;};
   await assert.rejects(s.activate());
   assert.equal((await s.db.query('SELECT revision FROM roles_read_capsule_head')).rows[0].revision,0);
   assert.equal((await s.db.query('SELECT count(*) AS n FROM roles_read_capsules')).rows[0].n,0);
   assert.equal((await s.db.query('SELECT count(*) AS n FROM roles_audit')).rows[0].n,0);
  }finally {await s.db.close();}
 }
});

test('revocation advances independent head, retires prior capsule and prevents active reads and resurrection',async()=>{
 const s=await setup();try {
  await s.activate();
  const head=(await s.db.query('SELECT revision,digest,generation,status FROM public.roles_read_capsule_head')).rows[0];
  const recipe=readAdmissionRevocationRecipe({expectedHead:head,revocation:{version:1,kind:'bittrees.read-admission.revocation',revision:2,previousDigest:head.digest,
   issuedAt:new Date().toISOString(),nonce:'7'.repeat(64),chainId:1,root:ROOT,consumer:'insights.bittrees.org',controllerDigest:s.controllerDigest,targetRevision:1,targetDigest:head.digest}});
  Object.assign(s.f.proposal,{id:'8ebdb2dd-8b39-4815-a5d2-02bce9f343e2',message:recipe.message,digest:recipe.digest,payload:{kind:recipe.kind,document:recipe.document,expectedHead:head}});s.f.bind();
  const proof=await verifyRecordedCapsuleExecution(s.f.proposal,s.f.txHash,s.f.deps);await s.saveProposal(s.f.proposal);
  const result=await activateReadAdmissionCapsule(s.f.proposal,s.f.txHash,{...s.store,verifyExecution:async()=>proof});
  assert.equal(result.status,'revoked');assert.equal(result.generation,2);
  assert.deepEqual((await s.db.query('SELECT status FROM roles_read_capsules ORDER BY revision')).rows,[{status:'revoked'},{status:'revoked'}]);
  assert.equal((await s.db.query("SELECT count(*) AS n FROM roles_read_capsule_head h JOIN roles_read_capsules c ON c.digest=h.digest WHERE h.status='active' AND c.status='active' AND c.revoked_at IS NULL")).rows[0].n,0);
  assert.equal((await activateReadAdmissionCapsule(s.f.proposal,s.f.txHash,{...s.store,verifyExecution:async()=>proof})).reconciled,true);
  assert.equal((await s.db.query('SELECT revision FROM roles_authority_head')).rows[0].revision,30);
 }finally {await s.db.close();}
});

test('missing DB, missing tables and view-backed relations fail closed without provisioning',async()=>{
 assert.throws(()=>createReadAdmissionPublicationStore());
 const s=await setup();try {
  await s.db.exec('DROP TABLE roles_read_publication_intents');await assert.rejects(s.store.readContext(s.f.proposal));
  await s.db.exec('CREATE VIEW roles_read_publication_intents AS SELECT 1 AS id');await assert.rejects(s.store.readContext(s.f.proposal));
 }finally {await s.db.close();}
});


test('final locked SQL guard rejects a change after the last application snapshot',async()=>{
 const s=await setup();try {
  let changed=false;
  const db={query:async(sql,params)=>{
   if(sql.includes('proposal AS MATERIALIZED')&&!changed) {
    changed=true;await s.db.exec('UPDATE roles_read_source_bindings SET generation=generation+1');
   }
   return s.db.query(sql,params);
  }};
  const store=createReadAdmissionPublicationStore({db,readNativeEntry:nativeFixtureEntry,capsule:s.capsule,readDependencies:s.readDependencies,readRootDependencies:s.readDependencies});
  await assert.rejects(()=>activateReadAdmissionCapsule(s.f.proposal,s.f.txHash,{...store,verifyExecution:async()=>s.proof}));
  assert(changed);assert.equal((await s.db.query('SELECT revision FROM roles_read_capsule_head')).rows[0].revision,0);
  assert.equal((await s.db.query('SELECT count(*) AS n FROM roles_read_capsules')).rows[0].n,0);
  assert.equal((await s.db.query('SELECT status FROM roles_read_publication_intents')).rows[0].status,'prepared');
 }finally {await s.db.close();}
});


test('independent evidence preserves original time and guard and rejects missing, stale or echoed chain facts',async()=>{
 const s=await setup();try {
  const context=await s.store.readContext(s.f.proposal);
  assert.equal(context.checkedAt,s.dependency.checkedAt);
  assert.deepEqual(context.chain,s.dependency.chain);
  assert.equal(context.publicationEvidence.dependency.guard,s.dependency.guard);
  assert.throws(()=>createReadAdmissionPublicationStore({readNativeEntry:nativeFixtureEntry,db:s.db,capsule:s.capsule}));
  for(const mutate of [
   d=>d.verified=false,d=>d.checkedAt-=5001,d=>d.expiresAt=d.checkedAt,
   d=>d.expiresAt=d.checkedAt+5001,d=>d.chain.registry='0x'+'8'.repeat(40),
   d=>d.chain.deploymentDigest='8'.repeat(64),d=>d.chain.registryPolicyEpoch='25',
   d=>d.chain.registryPolicyDigest='8'.repeat(64),d=>d.chain.rootConfigurationDigest='8'.repeat(64),
   d=>d.finalizedBlockHash='0x'+'8'.repeat(64),
  ]) {
   const d=structuredClone(s.dependency);mutate(d);
   await assert.rejects(createReadAdmissionPublicationStore({readNativeEntry:nativeFixtureEntry,db:s.db,capsule:s.capsule,readDependencies:async()=>d}).readContext(s.f.proposal));
  }
  assert.equal((await s.db.query('SELECT revision FROM public.roles_read_capsule_head')).rows[0].revision,0);
 }finally {await s.db.close();}
});

test('dependency change after proof and expiry at DB commit deny publication',async()=>{
 const s=await setup();try {
  s.deps.verifyExecution=async()=>{s.dependency.guard='8'.repeat(64);return s.proof;};
  await assert.rejects(s.activate());
  assert.equal((await s.db.query('SELECT revision FROM public.roles_read_capsule_head')).rows[0].revision,0);
 }finally {await s.db.close();}
 const r=await setup();try {
  // Stale evidence must not be re-dated, even if the application clock is held.
  const expired={...r.dependency,checkedAt:Date.now()-10000,expiresAt:Date.now()-5001};
  const store=createReadAdmissionPublicationStore({readNativeEntry:nativeFixtureEntry,db:r.db,capsule:r.capsule,readDependencies:async()=>expired,now:()=>expired.checkedAt+1});
  await assert.rejects(()=>activateReadAdmissionCapsule(r.f.proposal,r.f.txHash,{...store,verifyExecution:async()=>r.proof},{now:()=>expired.checkedAt+1}));
  assert.equal((await r.db.query('SELECT revision FROM public.roles_read_capsule_head')).rows[0].revision,0);
 }finally {await r.db.close();}
});

test('public qualification resists search_path shadows and normalized Neon array results are supported',async()=>{
 const s=await setup();try {
  await s.db.exec("CREATE SCHEMA shadow;CREATE TABLE shadow.roles_read_capsule_head AS SELECT * FROM public.roles_read_capsule_head;SET search_path=shadow,public");
  // Emulates the existing normalized/Neon result boundary without new connections.
  const db={query:async(text,params)=>(await s.db.query(text,params)).rows};
  const store=createReadAdmissionPublicationStore({db,readNativeEntry:nativeFixtureEntry,capsule:s.capsule,readDependencies:s.readDependencies,readRootDependencies:s.readDependencies});
  await activateReadAdmissionCapsule(s.f.proposal,s.f.txHash,{...store,verifyExecution:async()=>s.proof});
  assert.equal((await s.db.query('SELECT revision FROM public.roles_read_capsule_head')).rows[0].revision,1);
  assert.equal((await s.db.query('SELECT revision FROM shadow.roles_read_capsule_head')).rows[0].revision,0);
  const neon=()=>{throw Error('Only parameterized query is allowed');};
  neon.query=async(text,params,options)=>{assert.equal(options.fullResults,true);const r=await s.db.query(text,params);if(text.startsWith('SELECT c.*'))for(const row of r.rows)row.revision=String(row.revision);return r;};
  const neonStore=createReadAdmissionPublicationStore({readNativeEntry:nativeFixtureEntry,db:neon,capsule:s.capsule,readDependencies:s.readDependencies,readRootDependencies:s.readDependencies});
  assert.equal((await neonStore.reconcile(s.f.proposal,s.f.txHash)).revision,1);
 }finally {await s.db.close();}
});


test('fresh dependency collection does not manufacture healthy event continuity for a cold head',async()=>{
 const s=await setup();try {
  await s.db.exec("UPDATE public.roles_read_sync_state SET health='initializing',contiguous=false,dependencies_reviewed=false");
  const context=await s.store.readContext(s.f.proposal);
  assert.equal(context.publicationEvidence.dependency.eventContinuityVerified,false);
  assert.equal(context.watch.health,'initializing');assert.equal(context.watch.contiguous,false);
  await assert.rejects(s.activate());
  assert.equal((await s.db.query('SELECT revision FROM public.roles_read_capsule_head')).rows[0].revision,0);
 }finally {await s.db.close();}
});


async function revokeCurrent(s,{controllerDigest=s.controllerDigest}={}) {
 const original=structuredClone(s.f.proposal);
 const head=(await s.db.query('SELECT revision,digest,generation,status FROM public.roles_read_capsule_head')).rows[0];
 const recipe=readAdmissionRevocationRecipe({expectedHead:head,revocation:{version:1,kind:'bittrees.read-admission.revocation',revision:head.revision+1,previousDigest:head.digest,
  issuedAt:new Date().toISOString(),nonce:'7'.repeat(64),chainId:1,root:ROOT,consumer:'insights.bittrees.org',controllerDigest,targetRevision:head.revision,targetDigest:head.digest}});
 Object.assign(s.f.proposal,{id:'8ebdb2dd-8b39-4815-a5d2-02bce9f343e2',message:recipe.message,digest:recipe.digest,payload:{kind:recipe.kind,document:recipe.document,expectedHead:head}});s.f.bind();
 const proof=await verifyRecordedCapsuleExecution(s.f.proposal,s.f.txHash,s.f.deps);await s.saveProposal(s.f.proposal);
 const result=await activateReadAdmissionCapsule(s.f.proposal,s.f.txHash,{...s.store,verifyExecution:async()=>proof});
 return {result,original};
}

test('finalized approval enables pinned source and revocation disables it without extending expiry',async()=>{
 const s=await setup();try {
  const before=(await s.db.query('SELECT * FROM public.roles_read_source_bindings')).rows[0];
  await s.activate();
  const active=(await s.db.query('SELECT * FROM public.roles_read_source_bindings')).rows[0];
  assert.equal(active.enabled,true);assert.equal(active.generation,before.generation+1);assert.deepEqual(active.expires_at,before.expires_at);
  await revokeCurrent(s);
  const revoked=(await s.db.query('SELECT * FROM public.roles_read_source_bindings')).rows[0];
  assert.equal(revoked.enabled,false);assert.equal(revoked.generation,active.generation+1);assert.deepEqual(revoked.expires_at,before.expires_at);assert(revoked.revoked_at);
 }finally {await s.db.close();}
});

test('Root recovery survives unhealthy watch, paused/revoked expired source, expired capsule and changed expired parent',async()=>{
 const s=await setup();try {
  await s.activate();
  await s.db.exec("UPDATE public.roles_read_sync_state SET health='unavailable',contiguous=false,dependencies_reviewed=false,last_event_poll_at=NULL;UPDATE public.roles_read_source_bindings SET enabled=false,revoked_at=clock_timestamp(),expires_at=clock_timestamp()-interval '1 day'");
  const expiredPolicy={revision:31,expiresAt:new Date(Date.now()-60000).toISOString(),version:1};
  const currentDigest=createHash('sha256').update('Bittrees Roles policy approval v1\n'+canonical(expiredPolicy)).digest('hex');
  await s.db.query('INSERT INTO public.roles_authority_policies(digest,revision,document,signature) VALUES($1,31,$2,$3)',[currentDigest,JSON.stringify(expiredPolicy),'0x']);
  await s.db.query('UPDATE public.roles_authority_head SET revision=31,digest=$1',[currentDigest]);
  // A new positive proposal with the old parent is denied even with native proof.
  const old=structuredClone(s.f.proposal),head=(await s.db.query('SELECT revision,digest,generation,status FROM public.roles_read_capsule_head')).rows[0];
  const recipe=readAdmissionCapsuleRecipe({capsule:{...s.capsule,revision:2,previousDigest:head.digest},expectedHead:head});
  const positive={...old,id:'8ebdb2dd-8b39-4815-a5d2-02bce9f343e3',message:recipe.message,digest:recipe.digest,payload:{kind:recipe.kind,document:recipe.document,expectedHead:head}};
  await assert.rejects(()=>s.saveProposal(positive));await assert.rejects(()=>activateReadAdmissionCapsule(positive,s.f.txHash,s.deps));
  // The old capsule's expiry is not consulted for revocation. Simulate expiry in
  // the historical row only; no read permission can follow from this fixture.
  await s.db.query("UPDATE public.roles_read_capsules SET document=jsonb_set(document,'{expiresAt}',to_jsonb($1::text))",[new Date(Date.now()-1000).toISOString()]);
  const {result}=await revokeCurrent(s,{controllerDigest:currentDigest});
  assert.equal(result.status,'revoked');
  assert.equal((await s.db.query('SELECT enabled FROM public.roles_read_source_bindings')).rows[0].enabled,false);
  assert.equal((await s.db.query('SELECT count(*) AS n FROM public.roles_audit')).rows[0].n,2);
  assert.equal((await s.db.query('SELECT digest FROM public.roles_authority_head')).rows[0].digest,currentDigest);
 }finally {await s.db.close();}
});

test('proposal mode is immutable and Root recovery cannot be selected with a caller flag',async()=>{
 const s=await setup();try {
  const forged=structuredClone(s.f.proposal);forged.payload.kind='read-admission-capsule-revocation';
  await assert.rejects(()=>s.store.readContext(forged));
  await s.db.exec("UPDATE public.roles_read_sync_state SET health='unavailable'");
  await assert.rejects(s.activate());
  assert.equal((await s.db.query('SELECT revision FROM public.roles_read_capsule_head')).rows[0].revision,0);
 }finally {await s.db.close();}
});

test('lost publication response reconciles immutable receipt without new proof, writes or resurrection',async()=>{
 const s=await setup();try {
  let lost=false;
  const db={query:async(text,params)=>{
   const result=await s.db.query(text,params);
   if(text.includes('SELECT public.roles_read_finalize_publication_intent(')&&!lost){lost=true;throw Error('Synthetic committed response loss');}
   return result;
  }};
  const store=createReadAdmissionPublicationStore({db,readNativeEntry:nativeFixtureEntry,capsule:s.capsule,readDependencies:s.readDependencies,readRootDependencies:s.readDependencies});
  await assert.rejects(()=>activateReadAdmissionCapsule(s.f.proposal,s.f.txHash,{...store,verifyExecution:async()=>s.proof}),/response loss/);
  assert(lost);
  const noCollection=()=>{throw Error('Historical receipt must not collect authority or sign');};
  const recovery=createReadAdmissionPublicationStore({readNativeEntry:nativeFixtureEntry,db:s.db,capsule:s.capsule,readDependencies:noCollection,now:()=>Date.now()+366*86400000});
  const recovered=await activateReadAdmissionCapsule(s.f.proposal,s.f.txHash,{...recovery,verifyExecution:noCollection});
  assert.equal(recovered.reconciled,true);assert.equal(recovered.status,'active');
  assert.equal((await s.db.query('SELECT count(*) AS n FROM public.roles_audit')).rows[0].n,1);
  const original=structuredClone(s.f.proposal);await revokeCurrent(s);
  const generation=(await s.db.query('SELECT generation FROM public.roles_read_source_bindings')).rows[0].generation;
  const oldReceipt=await activateReadAdmissionCapsule(original,s.f.txHash,{...recovery,verifyExecution:noCollection});
  assert.equal(oldReceipt.status,'superseded');assert.equal(oldReceipt.appliedStatus,'active');
  assert.equal((await s.db.query('SELECT enabled FROM public.roles_read_source_bindings')).rows[0].enabled,false);
  assert.equal((await s.db.query('SELECT generation FROM public.roles_read_source_bindings')).rows[0].generation,generation);
  await assert.rejects(()=>recovery.reconcile({...original,message:original.message+'changed'},s.f.txHash));
 }finally {await s.db.close();}
});


test('Root revocation can disable admission when old watch and source rows are absent',async()=>{
 const s=await setup();try {
  await s.activate();
  await s.db.exec('DELETE FROM public.roles_read_sync_state;DELETE FROM public.roles_read_source_bindings');
  const {result}=await revokeCurrent(s);
  assert.equal(result.status,'revoked');
  assert.equal((await s.db.query('SELECT status FROM public.roles_read_capsule_head')).rows[0].status,'revoked');
  assert.equal((await s.db.query('SELECT count(*) AS n FROM public.roles_read_source_bindings')).rows[0].n,0);
 }finally {await s.db.close();}
});
