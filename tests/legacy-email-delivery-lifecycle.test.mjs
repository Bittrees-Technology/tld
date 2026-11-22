import {nativeFixtureEntry} from './read-publication-intent-fixture.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {deliveryFixture} from './legacy-email-delivery-fixture.mjs';
import {createLegacyEmailDeliveryStore} from '../lib/legacy-email-delivery-store.mjs';
import {activateLegacyEmailDelivery,legacyEmailDeliveryRecipe,legacyEmailDeliveryRevocationRecipe} from '../lib/legacy-email-delivery-lifecycle.mjs';
import {verifyLegacyEmailDeliveryExecution} from '../lib/legacy-email-delivery-proof.mjs';
import {verifyRecordedCapsuleExecution} from '../lib/read-admission-capsule-proof.mjs';
import {createHash} from 'node:crypto';
import {canonical} from '../shared/signed-action.mjs';
import {ROOT} from '../lib/policy.mjs';
const activate=s=>activateLegacyEmailDelivery(s.f.proposal,s.f.txHash,{...s.store,verifyExecution:async()=>s.proof});
async function state(s) {return {v2:(await s.db.query('SELECT * FROM public.roles_read_capsule_head')).rows,
 source:(await s.db.query('SELECT * FROM public.roles_read_source_bindings')).rows,controller:(await s.db.query('SELECT * FROM public.roles_authority_head')).rows};}
async function revoke(s) {
 const original=structuredClone(s.f.proposal),head=(await s.db.query('SELECT revision,digest,generation,status FROM public.roles_email_delivery_head')).rows[0];
 const recipe=legacyEmailDeliveryRevocationRecipe({expectedHead:head,revocation:{version:1,kind:'bittrees.legacy-email-delivery.revocation',revision:head.revision+1,previousDigest:head.digest,
  issuedAt:new Date().toISOString(),nonce:'6'.repeat(64),chainId:1,root:ROOT,consumer:'insights.bittrees.org',controllerDigest:s.controllerDigest,targetRevision:head.revision,targetDigest:head.digest}});
 Object.assign(s.f.proposal,{id:'8ebdb2dd-8b39-4815-a5d2-02bce9f343e5',message:recipe.message,digest:recipe.digest,payload:{kind:recipe.kind,document:recipe.document,expectedHead:head}});s.f.bind();
 const proof=await verifyLegacyEmailDeliveryExecution(s.f.proposal,s.f.txHash,s.f.deps);await s.saveProposal(s.f.proposal);
 const result=await activateLegacyEmailDelivery(s.f.proposal,s.f.txHash,{...s.store,verifyExecution:async()=>proof});
 return {result,original};
}

test('supplement activation, revocation and receipt replay change only independent supplemental head',async()=>{
 const s=await deliveryFixture();try {
  const before=await state(s),result=await activate(s);assert.equal(result.status,'active');
  assert.deepEqual(await state(s),before);
  assert.equal((await s.db.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,1);
  const {result:revoked,original}=await revoke(s);assert.equal(revoked.status,'revoked');assert.equal(revoked.generation,2);
  assert.deepEqual(await state(s),before);
  const noop=()=>{throw Error('No new proof on reconciliation');};
  const receipt=await activateLegacyEmailDelivery(original,s.f.txHash,{...s.store,verifyExecution:noop});
  assert.equal(receipt.status,'superseded');assert(receipt.reconciled);
  assert.equal((await s.db.query('SELECT count(*) AS n FROM public.roles_email_delivery_policies')).rows[0].n,2);
 }finally {await s.db.close();}
});

test('V2 and supplemental proof domains reject each other, and missing/native proof cannot publish',async()=>{
 const s=await deliveryFixture();try {
  await assert.rejects(()=>verifyRecordedCapsuleExecution(s.f.proposal,s.f.txHash,s.f.deps));
  await assert.rejects(()=>verifyLegacyEmailDeliveryExecution(s.v2Proposal,s.f.txHash,s.f.deps));
  await assert.rejects(()=>activateLegacyEmailDelivery(s.f.proposal,s.f.txHash,{...s.store,verifyExecution:async()=>({...s.proof,mode:undefined})}));
  await assert.rejects(()=>activateLegacyEmailDelivery(s.f.proposal,s.f.txHash,{...s.store,verifyExecution:async()=>({...s.proof,safeMessageHash:s.v2Proof.safeMessageHash})}));
  const forged={...s.f.proposal,payload:{...s.f.proposal.payload,kind:'legacy-email-delivery-revocation'}};
  await assert.rejects(()=>s.store.readContext(forged));
  assert.equal((await s.db.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,0);
 }finally {await s.db.close();}
});

test('supplement positive publication rejects changed V2/source/watch/root/controller and missing current V2 message',async()=>{
 for(const change of [
  s=>s.db.exec("UPDATE public.roles_read_capsule_head SET status='revoked'"),
  s=>s.db.exec('UPDATE public.roles_read_source_bindings SET enabled=false'),
  s=>s.db.exec("UPDATE public.roles_read_source_bindings SET key_digest=repeat('9',64)"),
  s=>s.db.exec("UPDATE public.roles_read_sync_state SET health='unavailable'"),
  s=>s.db.exec("UPDATE public.roles_read_sync_state SET root_configuration_digest=repeat('9',64)"),
  s=>s.db.exec('UPDATE public.roles_authority_head SET revision=31'),
  s=>s.db.exec("UPDATE public.roles_read_capsules SET approval=jsonb_set(approval,'{document}','{}')"),
  s=>s.db.exec("UPDATE public.roles_read_capsules SET approval=jsonb_set(approval,'{proof,safeTxHash}','null')"),
  s=>{delete s.dependency.readCapsuleApproval;},
  s=>{s.dependency.readCapsuleApproval.latest.messageHash='0x'+'9'.repeat(64);},
 ]) {
  const s=await deliveryFixture();try {await change(s);await assert.rejects(()=>activate(s));
   assert.equal((await s.db.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,0);
  }finally {await s.db.close();}
 }
});

test('Root-only supplemental revocation succeeds through failed positive dependencies without touching common source or V2',async()=>{
 const s=await deliveryFixture();try {
  await activate(s);
  await s.db.exec("UPDATE public.roles_read_sync_state SET health='unavailable',contiguous=false;UPDATE public.roles_read_source_bindings SET enabled=false,revoked_at=clock_timestamp(),expires_at=clock_timestamp()-interval '1 day';UPDATE public.roles_read_capsule_head SET status='revoked'");
  const expired={version:1,revision:31,expiresAt:new Date(Date.now()-60000).toISOString()};
  s.controllerDigest=createHash('sha256').update('Bittrees Roles policy approval v1\n'+canonical(expired)).digest('hex');
  await s.db.query('INSERT INTO public.roles_authority_policies(digest,revision,document,signature) VALUES($1,31,$2,$3)',[s.controllerDigest,JSON.stringify(expired),'0x']);
  await s.db.query('UPDATE public.roles_authority_head SET revision=31,digest=$1',[s.controllerDigest]);
  const before=await state(s);const {result}=await revoke(s);assert.equal(result.status,'revoked');assert.deepEqual(await state(s),before);
 }finally {await s.db.close();}
});

test('supplement publication CAS has one write and full rollback on audit failure',async()=>{
 const s=await deliveryFixture();try {
  const before=await state(s),results=await Promise.allSettled([activate(s),activate(s)]);assert(results.some(r=>r.status==='fulfilled'));
  assert.equal((await s.db.query('SELECT count(*) AS n FROM public.roles_email_delivery_policies')).rows[0].n,1);assert.deepEqual(await state(s),before);
 }finally {await s.db.close();}
 const r=await deliveryFixture();try {
  const before=await state(r);await r.db.exec("ALTER TABLE public.roles_audit ADD CONSTRAINT reject_supplement_audit CHECK(action NOT LIKE 'tld_email_delivery:%')");
  await assert.rejects(()=>activate(r));
  assert.equal((await r.db.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,0);
  assert.equal((await r.db.query('SELECT count(*) AS n FROM public.roles_email_delivery_policies')).rows[0].n,0);assert.deepEqual(await state(r),before);
 }finally {await r.db.close();}
});

test('supplement committed response loss reconciles without proof, collectors or a replacement write',async()=>{
 const s=await deliveryFixture();try {
  let lost=false;
  const db={query:async(text,params)=>{const result=await s.db.query(text,params);if(text.includes('SELECT public.roles_read_finalize_publication_intent(')&&!lost){lost=true;throw Error('Synthetic response loss');}return result;}};
  const store=createLegacyEmailDeliveryStore({db,readNativeEntry:nativeFixtureEntry,policy:s.policy,readDependencies:s.readDependencies,readRootDependencies:s.readRootDependencies});
  await assert.rejects(()=>activateLegacyEmailDelivery(s.f.proposal,s.f.txHash,{...store,verifyExecution:async()=>s.proof}),/response loss/);
  const noop=()=>{throw Error('No collection for saved receipt');};
  const recovery=createLegacyEmailDeliveryStore({readNativeEntry:nativeFixtureEntry,db:s.db,readDependencies:noop,now:()=>Date.now()+366*86400000});
  const receipt=await activateLegacyEmailDelivery(s.f.proposal,s.f.txHash,{...recovery,verifyExecution:noop});assert(receipt.reconciled);assert.equal(receipt.status,'active');
  assert.equal((await s.db.query('SELECT count(*) AS n FROM public.roles_email_delivery_policies')).rows[0].n,1);
 }finally {await s.db.close();}
});


test('final supplemental SQL guard detects a V2 generation race before any publication',async()=>{
 const s=await deliveryFixture();try {
  let raced=false;
  const db={query:async(text,params)=>{if(text.includes('SELECT public.roles_read_finalize_publication_intent(')&&!raced){raced=true;await s.db.exec('UPDATE public.roles_read_capsule_head SET generation=generation+1');}return s.db.query(text,params);}};
  const store=createLegacyEmailDeliveryStore({db,readNativeEntry:nativeFixtureEntry,policy:s.policy,readDependencies:s.readDependencies,readRootDependencies:s.readRootDependencies});
  await assert.rejects(()=>activateLegacyEmailDelivery(s.f.proposal,s.f.txHash,{...store,verifyExecution:async()=>s.proof}));
  assert(raced);assert.equal((await s.db.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,0);
  assert.equal((await s.db.query('SELECT count(*) AS n FROM public.roles_email_delivery_policies')).rows[0].n,0);
 }finally {await s.db.close();}
});

test('supplement history reserves its last slot for Root-negative recovery',async()=>{
 const s=await deliveryFixture();try {
  await activate(s);
  await s.db.exec("INSERT INTO public.roles_email_delivery_policies(digest,revision,document,approval,status) SELECT lpad(to_hex(n),64,'0'),n+100,'{}','{}','pending' FROM generate_series(1,1022) n");
  const head=(await s.db.query('SELECT revision,digest,generation,status FROM public.roles_email_delivery_head')).rows[0];
  const recipe=legacyEmailDeliveryRecipe({policy:{...s.policy,revision:2,previousDigest:head.digest},expectedHead:head});
  const p={...s.f.proposal,id:'8ebdb2dd-8b39-4815-a5d2-02bce9f343e6',message:recipe.message,digest:recipe.digest,payload:{kind:recipe.kind,document:recipe.document,expectedHead:head}};
  const original=structuredClone(s.f.proposal);Object.assign(s.f.proposal,p);s.f.bind();
  const proof=await verifyLegacyEmailDeliveryExecution(s.f.proposal,s.f.txHash,s.f.deps);await s.saveProposal(s.f.proposal);
  await assert.rejects(()=>activateLegacyEmailDelivery(s.f.proposal,s.f.txHash,{...s.store,verifyExecution:async()=>proof}));
  Object.assign(s.f.proposal,original);s.f.bind();
  const {result}=await revoke(s);assert.equal(result.status,'revoked');
  assert.equal((await s.db.query('SELECT count(*) AS n FROM public.roles_email_delivery_policies')).rows[0].n,1024);
 }finally {await s.db.close();}
});


test('supplement receipt reconciliation accepts driver bigint strings without replay',async()=>{
 const s=await deliveryFixture();try {
  await activate(s);
  const db={query:async(text,params)=>{
   const result=await s.db.query(text,params);
   if(text.startsWith('SELECT c.*'))for(const row of result.rows)row.revision=String(row.revision);
   return result;
  }};
  const store=createLegacyEmailDeliveryStore({db,readNativeEntry:nativeFixtureEntry,readDependencies:()=>{throw Error('No fresh authority for receipt');}});
  assert.equal((await store.reconcile(s.f.proposal,s.f.txHash)).reconciled,true);
 }finally {await s.db.close();}
});
