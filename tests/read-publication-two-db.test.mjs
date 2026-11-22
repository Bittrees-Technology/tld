import {preverifyReadPublication,verifyAndFreezeReadPublication} from '../lib/read-publication-preverify.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {deliveryFixture} from './legacy-email-delivery-fixture.mjs';
import {tldReadLocalFixture} from './tld-read-local-fixture.mjs';
import {createTldReadPublicationOutbox} from '../lib/tld-read-publication-outbox.mjs';
import {readTldNativeEntry} from '../lib/tld-read-native-entry.mjs';
import {parseReadPublicationCommand,readPublicationCommandDigest,registerReadPublicationIntent} from '../lib/read-publication-contract.mjs';
import {activateLegacyEmailDelivery} from '../lib/legacy-email-delivery-lifecycle.mjs';
import {createLegacyEmailDeliveryStore} from '../lib/legacy-email-delivery-store.mjs';
import {verifyLegacyEmailDeliveryExecution} from '../lib/legacy-email-delivery-proof.mjs';
import {ROOT} from '../lib/policy.mjs';
async function setup(){
 const s=await deliveryFixture({saveDelivery:false}),local=await tldReadLocalFixture({proposal:s.f.proposal});
 const p=s.f.proposal,c=p.payload.document.controller;
 const command={version:1,kind:'roles-read-publication-command',source:'bittrees-tld.vercel.app',target:'roles-read-publication-intents-v1',operationId:p.id,fence:1,frozenAt:new Date().toISOString(),
  authentication:{principal:ROOT,authenticatedAt:local.authenticatedAt},controller:{revision:c.revision,digest:c.digest},transactionHash:s.f.txHash,
  proposal:Object.fromEntries(['id','payload','message','digest','safe_tx_hash','transaction_data'].map(k=>[k,p[k]]))};
 const native=()=>readTldNativeEntry(local.db,{sessionHash:local.sessionHash,authenticatedAt:local.authenticatedAt});
 const outbox=createTldReadPublicationOutbox({db:local.db,parseCommand:parseReadPublicationCommand,commandDigest:readPublicationCommandDigest});
 const store=createLegacyEmailDeliveryStore({db:s.db,policy:s.policy,readDependencies:s.readDependencies,readRootDependencies:s.readRootDependencies,readNativeEntry:native});
 const preverify=()=>preverifyReadPublication(command.proposal,command.transactionHash,{...s.f.deps,operationScope:Object.freeze({})});
 const freeze=async()=>outbox.freeze(command,{authenticationProofDigest:(await native()).proofDigest,verifiedExecution:await preverify()});
 const publish=()=>activateLegacyEmailDelivery(p,s.f.txHash,{...store,verifyExecution:(p,h)=>verifyLegacyEmailDeliveryExecution(p,h,s.f.deps)});
 return {...s,local,command,native,outbox,freeze,preverify,publish,close:async()=>{await s.db.close();await local.db.close();}};
}
test('two separate local databases preserve freeze, canonical Roles receipt and local finalization',async()=>{
 const s=await setup();try{
  assert.equal((await s.db.query("SELECT to_regclass('public.tld_proposals') AS table_name")).rows[0].table_name,null);
  assert.equal((await s.local.db.query("SELECT to_regclass('public.roles_authority_head') AS table_name")).rows[0].table_name,null);
  await s.freeze();await registerReadPublicationIntent(s.db,s.command);await s.publish();
  assert.equal((await s.outbox.load(s.f.proposal.id)).state,'frozen');
  const row=(await s.db.query('SELECT receipt FROM public.roles_read_publication_intents WHERE id=$1',[s.f.proposal.id])).rows[0];
  await s.outbox.complete(s.command,row.receipt);
  assert.equal((await s.outbox.load(s.f.proposal.id)).state,'applied');
  assert.equal((await s.local.db.query('SELECT status FROM public.tld_proposals')).rows[0].status,'activated');
  assert.equal((await s.outbox.complete(s.command,row.receipt)).state,'applied');
 }finally{await s.close();}
});
test('lost local freeze reply retains exact identity and cannot edit, cancel, replace or delete it',async()=>{
 const s=await setup();try{
  let lost=false;const db={query:async(q,p)=>{const r=await s.local.db.query(q,p);if(q.includes('INSERT INTO public.tld_read_publication_outbox')&&!lost){lost=true;throw Error('Fixture: frozen reply lost');}return r;}};
  const outbox=createTldReadPublicationOutbox({db,parseCommand:parseReadPublicationCommand,commandDigest:readPublicationCommandDigest});
  const verifiedExecution=await s.preverify();
  await assert.rejects(()=>outbox.freeze(s.command,{authenticationProofDigest:'a'.repeat(64),verifiedExecution}));assert(lost);
  assert.equal((await s.freeze()).operation_id,s.command.operationId);
  await assert.rejects(()=>s.local.db.query("UPDATE public.tld_proposals SET message=message||'changed'"));
  await assert.rejects(()=>s.local.db.query('DELETE FROM public.tld_proposals'));
  await assert.rejects(()=>s.local.db.query('DELETE FROM public.tld_read_publication_outbox'));
  await assert.rejects(()=>s.outbox.freeze({...s.command,transactionHash:'0x'+'9'.repeat(64)},{authenticationProofDigest:'a'.repeat(64)}));
  assert.equal((await s.db.query('SELECT count(*) AS n FROM public.roles_read_publication_intents WHERE id=$1',[s.f.proposal.id])).rows[0].n,0);
 }finally{await s.close();}
});
test('receipt mismatch and failed local finalization never invent a new Roles publication',async()=>{
 const s=await setup();try{
  await s.freeze();await registerReadPublicationIntent(s.db,s.command);await s.publish();
  const receipt=(await s.db.query('SELECT receipt FROM public.roles_read_publication_intents WHERE id=$1',[s.f.proposal.id])).rows[0].receipt;
  await assert.rejects(()=>s.outbox.complete(s.command,{...receipt,commandDigest:'9'.repeat(64)}));
  const failed=createTldReadPublicationOutbox({db:{query:async(q,p)=>{if(q.includes('SELECT public.tld_read_finalize_publication('))throw Error('Fixture: TLD commit unavailable');return s.local.db.query(q,p);}},parseCommand:parseReadPublicationCommand,commandDigest:readPublicationCommandDigest});
  await assert.rejects(()=>failed.complete(s.command,receipt));
  assert.equal((await s.outbox.load(s.f.proposal.id)).state,'frozen');
  assert.equal((await s.db.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,1);
  await s.outbox.complete(s.command,receipt);
  assert.equal((await s.db.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,1);
 }finally{await s.close();}
});
test('actual native-session provenance and freshness are required without destroying legacy sessions',async()=>{
 const s=await setup();try{
  assert.equal((await s.native()).principal,ROOT);
  assert.equal((await readTldNativeEntry(s.local.db,{sessionHash:s.local.sessionHash,authenticatedAt:new Date(s.local.authenticatedAt)})).principal,ROOT);
  await s.local.db.query('DELETE FROM public.tld_read_native_sessions');
  await assert.rejects(s.native,{status:403});
  const {createReadAssuranceRuntime}=await import('../lib/read-assurance-runtime.mjs');let handles=0;
  await assert.rejects(()=>createReadAssuranceRuntime({principal:ROOT,authenticatedAt:s.local.authenticatedAt,sessionHash:s.local.sessionHash,tldDb:s.local.nativeDb,
   env:{TLD_READ_ASSURANCE_ADMIN_ENABLED:'1',TLD_ROLES_CONTROLLER_LOCK_OWNER:'fixture_controller_lock_owner',TLD_ROLES_APPROVER_DATABASE_URL:'postgresql://fixture/roles',TLD_READ_ASSURANCE_RPC_URL:'https://fixture.invalid',TLD_READ_ASSURANCE_VENDOR_DIGEST:'a'.repeat(64)},
   dbFactory:()=>{handles++;throw Error('Native denial must precede Roles access');}}),{status:403});
  assert.equal(handles,0);
  assert.equal((await s.local.db.query('SELECT count(*) AS n FROM public.tld_sessions')).rows[0].n,1);
  assert.equal((await s.local.db.query('SELECT count(*) AS n FROM public.tld_read_publication_outbox')).rows[0].n,0);
 }finally{await s.close();}
});

test('full normal history reserves both Root revocations and failed proofs consume no reserve',async()=>{
 const {randomUUID}=await import('node:crypto');
 const {canonical}=await import('../shared/signed-action.mjs');
 const {recordedTransactionHash}=await import('../lib/recorded-native-message-proof.mjs');
 const {readAdmissionRevocationRecipe,activateReadAdmissionCapsule}=await import('../lib/read-admission-capsule.mjs');
 const {legacyEmailDeliveryRevocationRecipe}=await import('../lib/legacy-email-delivery-lifecycle.mjs');
 const {createReadAdmissionPublicationStore}=await import('../lib/read-admission-capsule-store.mjs');
 const {verifyRecordedCapsuleExecution}=await import('../lib/read-admission-capsule-proof.mjs');
 const s=await setup();try{
  await s.freeze();await registerReadPublicationIntent(s.db,s.command);await s.publish();
  const existing=Number((await s.db.query('SELECT count(*) AS n FROM public.roles_read_publication_intents')).rows[0].n),rows=[];
  for(let n=existing;n<1022;n++){
   const command=structuredClone(s.command);command.operationId=randomUUID();command.proposal.id=randomUUID();
   command.proposal.transaction_data.nonce=n+1000;
   command.proposal.safe_tx_hash=recordedTransactionHash(command.proposal.transaction_data,command.proposal.message);
   rows.push({operation_id:command.operationId,id:command.proposal.id,command_digest:readPublicationCommandDigest(command),command,
    payload:command.proposal.payload,message:command.proposal.message,digest:command.proposal.digest,safe_tx_hash:command.proposal.safe_tx_hash,transaction_data:command.proposal.transaction_data});
  }
  await s.db.query(`INSERT INTO public.roles_read_publication_intents(operation_id,id,command_digest,command,payload,message,digest,safe_tx_hash,transaction_data)
   SELECT operation_id,id,command_digest,command,payload,message,digest,safe_tx_hash,transaction_data FROM jsonb_to_recordset($1::jsonb)
   AS t(operation_id uuid,id uuid,command_digest text,command jsonb,payload jsonb,message text,digest text,safe_tx_hash text,transaction_data jsonb)`,[JSON.stringify(rows)]);
  assert.equal((await s.db.query('SELECT count(*) AS n FROM public.roles_read_publication_intents')).rows[0].n,1022);
  await s.db.exec("UPDATE public.roles_read_sync_state SET health='unavailable',contiguous=false;UPDATE public.roles_read_source_bindings SET enabled=false,revoked_at=clock_timestamp(),expires_at=clock_timestamp()-interval '1 day'");
  for(const email of [true,false]){
   const head=(await s.db.query('SELECT revision,digest,generation,status FROM public.'+(email?'roles_email_delivery_head':'roles_read_capsule_head'))).rows[0];
   const recipe=(email?legacyEmailDeliveryRevocationRecipe:readAdmissionRevocationRecipe)({expectedHead:head,revocation:{version:1,
    kind:email?'bittrees.legacy-email-delivery.revocation':'bittrees.read-admission.revocation',revision:head.revision+1,previousDigest:head.digest,
    issuedAt:new Date().toISOString(),nonce:(email?'4':'5').repeat(64),chainId:1,root:ROOT,consumer:'insights.bittrees.org',controllerDigest:s.controllerDigest,targetRevision:head.revision,targetDigest:head.digest}});
   Object.assign(s.f.proposal,{id:randomUUID(),payload:{kind:recipe.kind,document:recipe.document,expectedHead:head},message:recipe.message,digest:recipe.digest});s.f.bind();
   const p=structuredClone(s.f.proposal),command={...structuredClone(s.command),operationId:p.id,frozenAt:new Date().toISOString(),proposal:Object.fromEntries(['id','payload','message','digest','safe_tx_hash','transaction_data'].map(k=>[k,p[k]]))};
   await s.local.db.query('INSERT INTO public.tld_proposals(id,actor,payload,message,digest,safe_tx_hash,transaction_data) VALUES($1,$2,$3,$4,$5,$6,$7)',[p.id,ROOT,JSON.stringify(p.payload),p.message,p.digest,p.safe_tx_hash,JSON.stringify(p.transaction_data)]);
   await verifyAndFreezeReadPublication({command,outbox:s.outbox,deps:{...s.f.deps,operationScope:Object.freeze({})},authenticationProofDigest:(await s.native()).proofDigest});
   await assert.rejects(()=>registerReadPublicationIntent(s.db,command));
   const store=(email?createLegacyEmailDeliveryStore:createReadAdmissionPublicationStore)({db:s.db,publicationCommand:command,readRootDependencies:s.readRootDependencies,readNativeEntry:s.native});
   const activate=email?activateLegacyEmailDelivery:activateReadAdmissionCapsule;
   const before=(await s.db.query('SELECT count(*) AS n FROM public.roles_read_publication_intents')).rows[0].n;
   for(let i=0;i<3;i++)await assert.rejects(()=>activate(p,s.f.txHash,{...store,verifyExecution:()=>{throw Error('Fixture: invalid native proof');}}));
   assert.equal((await s.db.query('SELECT count(*) AS n FROM public.roles_read_publication_intents')).rows[0].n,before);
   await activate(p,s.f.txHash,{...store,verifyExecution:(p,h)=>(email?verifyLegacyEmailDeliveryExecution:verifyRecordedCapsuleExecution)(p,h,s.f.deps)});
   const row=(await s.db.query('SELECT receipt FROM public.roles_read_publication_intents WHERE id=$1',[p.id])).rows[0];
   await s.outbox.complete(command,row.receipt);
   await s.native();const noRpc=()=>{throw Error('No new proof when reconciling full history');};
   assert.equal((await activate(p,s.f.txHash,{...store,verifyExecution:noRpc})).reconciled,true);
   assert.equal(canonical((await s.outbox.load(p.id)).command),canonical(command));
  }
  assert.equal((await s.db.query('SELECT count(*) AS n FROM public.roles_read_publication_intents')).rows[0].n,1024);
  assert.equal((await s.db.query('SELECT status FROM public.roles_email_delivery_head')).rows[0].status,'revoked');
  assert.equal((await s.db.query('SELECT status FROM public.roles_read_capsule_head')).rows[0].status,'revoked');
 }finally{await s.close();}
});

test('zero-row local proposal mark rolls back outbox and exact receipt later finalizes without RPC',async()=>{
 const s=await setup();try{
  await s.freeze();await registerReadPublicationIntent(s.db,s.command);await s.publish();
  const receipt=(await s.db.query('SELECT receipt FROM public.roles_read_publication_intents WHERE id=$1',[s.f.proposal.id])).rows[0].receipt;
  await s.local.db.exec("CREATE FUNCTION public.fixture_skip_mark() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NULL;END$$;CREATE TRIGGER aaa_fixture_skip_mark BEFORE UPDATE ON public.tld_proposals FOR EACH ROW EXECUTE FUNCTION public.fixture_skip_mark()");
  await assert.rejects(()=>s.outbox.complete(s.command,receipt));
  assert.equal((await s.outbox.load(s.f.proposal.id)).state,'frozen');
  assert.equal((await s.local.db.query('SELECT status FROM public.tld_proposals')).rows[0].status,'prepared');
  assert.equal((await s.db.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,1);
  await s.local.db.exec('DROP TRIGGER aaa_fixture_skip_mark ON public.tld_proposals;DROP FUNCTION public.fixture_skip_mark()');
  await s.native();await s.outbox.complete(s.command,receipt);
  assert.equal((await s.outbox.load(s.f.proposal.id)).state,'applied');
  assert.equal((await s.local.db.query('SELECT status FROM public.tld_proposals')).rows[0].status,'activated');
  assert.equal((await s.db.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,1);
 }finally{await s.close();}
});
test('an applied receipt alone cannot claim a missing or changed local proposal was finalized',async()=>{
 const s=await setup();try{
  await s.freeze();await registerReadPublicationIntent(s.db,s.command);await s.publish();
  const receipt=(await s.db.query('SELECT receipt FROM public.roles_read_publication_intents WHERE id=$1',[s.f.proposal.id])).rows[0].receipt;
  await s.outbox.complete(s.command,receipt);
  // Test-only operator corruption: runtime cannot disable this trigger.
  await s.local.db.exec("ALTER TABLE public.tld_proposals DISABLE TRIGGER tld_frozen_read_proposal_immutable;UPDATE public.tld_proposals SET status='prepared';ALTER TABLE public.tld_proposals ENABLE TRIGGER tld_frozen_read_proposal_immutable");
  await assert.rejects(()=>s.outbox.complete(s.command,receipt));
  assert.equal((await s.db.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,1);
 }finally{await s.close();}
});

test('wrong execution hash reserves nothing and correct hash reuses the same saved review',async()=>{
 const s=await setup();try{
  const wrong={...s.command,transactionHash:'0x'+'9'.repeat(64)};
  await assert.rejects(()=>verifyAndFreezeReadPublication({command:wrong,outbox:s.outbox,deps:{...s.f.deps,operationScope:Object.freeze({})},authenticationProofDigest:'a'.repeat(64)}));
  assert.equal(await s.outbox.load(s.f.proposal.id),null);
  const actualGetBlock=s.f.deps.client.getBlock;
  const pendingClient={...s.f.deps.client,getBlock:async args=>{const block=await actualGetBlock(args);return args.blockTag==='finalized'?{...block,number:0n}:block;}};
  await assert.rejects(()=>verifyAndFreezeReadPublication({command:s.command,outbox:s.outbox,deps:{...s.f.deps,client:pendingClient,operationScope:Object.freeze({})},authenticationProofDigest:'a'.repeat(64)}));
  assert.equal(await s.outbox.load(s.f.proposal.id),null);
  assert.equal((await s.db.query('SELECT count(*) AS n FROM public.roles_read_publication_intents WHERE id=$1',[s.f.proposal.id])).rows[0].n,0);
  await s.freeze();await registerReadPublicationIntent(s.db,s.command);await s.publish();
  assert.equal((await s.db.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,1);
  assert.equal((await s.outbox.load(s.f.proposal.id)).proposal_id,s.f.proposal.id);
 }finally{await s.close();}
});
test('private actual proof binds all immutable fields and cannot freeze an edited proposal or JSON proof copy',async()=>{
 const s=await setup();try{
  const verified=await s.preverify();
  await assert.rejects(()=>s.outbox.freeze(s.command,{authenticationProofDigest:'a'.repeat(64),verifiedExecution:{...verified,proof:structuredClone(verified.proof)}}));
  const changed={...s.command,proposal:{...s.command.proposal,transaction_data:{...s.command.proposal.transaction_data,nonce:99}}};
  await assert.rejects(()=>s.outbox.freeze(changed,{authenticationProofDigest:'a'.repeat(64),verifiedExecution:verified}));
  await s.local.db.query("UPDATE public.tld_proposals SET message=message||'changed' WHERE id=$1",[s.f.proposal.id]);
  await assert.rejects(()=>s.outbox.freeze(s.command,{authenticationProofDigest:'a'.repeat(64),verifiedExecution:verified}));
  assert.equal(await s.outbox.load(s.f.proposal.id),null);
  assert.equal((await s.db.query('SELECT count(*) AS n FROM public.roles_read_publication_intents WHERE id=$1',[s.f.proposal.id])).rows[0].n,0);
 }finally{await s.close();}
});
