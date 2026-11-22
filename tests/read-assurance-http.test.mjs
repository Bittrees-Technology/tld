import {tldReadLocalFixture} from './tld-read-local-fixture.mjs';
import {narrowReadApprover} from './narrow-read-approver-fixture.mjs';
import test from 'node:test';
import {readFile} from 'node:fs/promises';
import {activateReadAdmissionCapsule} from '../lib/read-admission-capsule.mjs';
import {verifyRecordedCapsuleExecution} from '../lib/read-admission-capsule-proof.mjs';
import assert from 'node:assert/strict';
import {parseAbi,decodeFunctionData,encodeFunctionResult} from 'viem';
import {activateLegacyEmailDelivery} from '../lib/legacy-email-delivery-lifecycle.mjs';
import {verifyLegacyEmailDeliveryExecution} from '../lib/legacy-email-delivery-proof.mjs';
import {deliveryFixture,setupV2} from './legacy-email-delivery-fixture.mjs';
import {ROOT} from '../lib/policy.mjs';
import {inspectApproverDatabase as inspectDatabase,inspectTldPublicationDatabase,approverJob} from '../lib/read-assurance-database.mjs';
import {createReadAssuranceRuntime} from '../lib/read-assurance-runtime.mjs';
import {readAssuranceHttp} from '../lib/read-assurance-http.mjs';
import metadata from '../lib/roles-read-assurance-vendor.source.json' with {type:'json'};
import handler from '../api/index.mjs';
const inspectApproverDatabase=db=>inspectDatabase(db,{controllerLockOwner:'fixture_controller_lock_owner'});
const narrow=s=>narrowReadApprover(s.db);
const env={TLD_ROLES_CONTROLLER_LOCK_OWNER:'fixture_controller_lock_owner',TLD_READ_ASSURANCE_ADMIN_ENABLED:'1',TLD_ROLES_APPROVER_DATABASE_URL:'postgresql://approver@fixture/roles',TLD_READ_ASSURANCE_RPC_URL:'https://fixture.invalid',TLD_READ_ASSURANCE_VENDOR_DIGEST:metadata.sourceTreeDigest};
function ensFetch(){
 let calls=0;const abi=parseAbi(['function owner(bytes32) view returns(address)','function resolver(bytes32) view returns(address)','function addr(bytes32) view returns(address)']);
 return {count:()=>calls,fetch:async(_url,init)=>{
  calls++;const q=JSON.parse(init.body);let result;
  if(q.method==='eth_chainId')result='0x1';
  else if(q.method==='eth_getBlockByNumber')result={number:'0x10',hash:'0x'+'1'.repeat(64),timestamp:'0x'+Math.floor(Date.now()/1000).toString(16),transactions:[]};
  else if(q.method==='eth_call'){const d=decodeFunctionData({abi,data:q.params[0].data});result=encodeFunctionResult({abi,functionName:d.functionName,result:d.functionName==='resolver'?'0x'+'9'.repeat(40):ROOT});}
  else throw Error('Unexpected fixture request');
  return Response.json({jsonrpc:'2.0',id:q.id,result});
 }};
}
test('actual OFF API refuses before any DB or source access',async()=>{
 const previous=process.env.TLD_READ_ASSURANCE_ADMIN_ENABLED,fetch=globalThis.fetch;delete process.env.TLD_READ_ASSURANCE_ADMIN_ENABLED;
 globalThis.fetch=()=>{throw Error('No disabled-route network access');};
 try{let code,body;const res={setHeader(){},status(n){code=n;return this;},json(v){body=v;}};
  await handler({url:'/api/controller/read-assurance/state',method:'GET',headers:{}},res);
  assert.equal(code,404);assert.equal(body.error,'Not found');
 }finally{globalThis.fetch=fetch;if(previous===undefined)delete process.env.TLD_READ_ASSURANCE_ADMIN_ENABLED;else process.env.TLD_READ_ASSURANCE_ADMIN_ENABLED=previous;}
});
test('no owner fallback, non-controller or missing native authentication opens no approver handle',async()=>{
 let calls=0;const dbFactory=()=>{calls++;throw Error('Unexpected handle');};
 for(const options of [{principal:'0x'+'1'.repeat(40),authenticatedAt:new Date().toISOString(),env},{principal:ROOT,env},
  {principal:ROOT,authenticatedAt:new Date().toISOString(),env:{...env,TLD_ROLES_APPROVER_DATABASE_URL:undefined,DATABASE_URL:'postgresql://owner@fixture/main'}}])
  await assert.rejects(()=>createReadAssuranceRuntime({...options,dbFactory}));
 assert.equal(calls,0);
});
test('real narrow credential passes; owner and destructive/global permissions fail closed',async()=>{
 const s=await deliveryFixture();try{
  await assert.rejects(()=>inspectApproverDatabase(s.db));await narrow(s);assert.equal((await inspectApproverDatabase(s.db)).verified,true);
  await s.db.exec('SET SESSION AUTHORIZATION postgres;GRANT UPDATE ON public.roles_authority_head TO tld_approver;SET SESSION AUTHORIZATION tld_approver');await assert.rejects(()=>inspectApproverDatabase(s.db));
  await s.db.exec('SET SESSION AUTHORIZATION postgres;REVOKE UPDATE ON public.roles_authority_head FROM tld_approver;GRANT DELETE ON public.roles_email_delivery_policies TO tld_approver;SET SESSION AUTHORIZATION tld_approver');await assert.rejects(()=>inspectApproverDatabase(s.db));
 }finally{await s.db.close();}
});
test('restricted account rejects trigger rights, substituted sessions and elevated helper owners',async()=>{
 const s=await deliveryFixture();try{
  await narrow(s);
  const session=(await s.db.query('SELECT session_user,current_user')).rows[0];
  assert.equal(session.session_user,'tld_approver');assert.equal(session.current_user,'tld_approver');
  await s.db.exec('SET SESSION AUTHORIZATION postgres;GRANT TRIGGER ON public.roles_authority_head TO tld_approver;SET SESSION AUTHORIZATION tld_approver');
  await assert.rejects(()=>inspectApproverDatabase(s.db));
  await s.db.exec('SET SESSION AUTHORIZATION postgres;REVOKE TRIGGER ON public.roles_authority_head FROM tld_approver;SET ROLE tld_approver');
  await assert.rejects(()=>inspectApproverDatabase(s.db));
  await s.db.exec('RESET ROLE;SET SESSION AUTHORIZATION tld_approver');
  for(const capability of ['CREATEDB','REPLICATION']){
   await s.db.exec('SET SESSION AUTHORIZATION postgres;ALTER ROLE fixture_controller_lock_owner '+capability+';SET SESSION AUTHORIZATION tld_approver');
   await assert.rejects(()=>inspectApproverDatabase(s.db));
   await s.db.exec('SET SESSION AUTHORIZATION postgres;ALTER ROLE fixture_controller_lock_owner NO'+capability+';SET SESSION AUTHORIZATION tld_approver');
   assert.equal((await inspectApproverDatabase(s.db)).verified,true);
  }
 }finally{await s.db.close();}
});
test('protected column grants and noninherited reachable roles fail closed',async()=>{
 const s=await deliveryFixture();try{
  await narrow(s);
  await s.db.exec('SET SESSION AUTHORIZATION postgres;GRANT UPDATE(digest) ON public.roles_authority_head TO tld_approver;SET SESSION AUTHORIZATION tld_approver');
  await assert.rejects(()=>inspectApproverDatabase(s.db));
  await s.db.exec('SET SESSION AUTHORIZATION postgres;REVOKE UPDATE(digest) ON public.roles_authority_head FROM tld_approver;CREATE ROLE authority_writer NOLOGIN;GRANT UPDATE(digest) ON public.roles_authority_head TO authority_writer;ALTER ROLE tld_approver NOINHERIT;GRANT authority_writer TO tld_approver;SET SESSION AUTHORIZATION tld_approver');
  await assert.rejects(()=>inspectApproverDatabase(s.db));
  await s.db.exec('SET SESSION AUTHORIZATION postgres;REVOKE authority_writer FROM tld_approver;SET SESSION AUTHORIZATION tld_approver');
  assert.equal((await inspectApproverDatabase(s.db)).verified,true);
 }finally{await s.db.close();}
});
test('controller lock helper rejects altered body, public execution and additional definers',async()=>{
 const s=await deliveryFixture();try{
  const canonical=await readFile(new URL('./fixtures/read-admission-controller-lock.sql',import.meta.url),'utf8');
  await narrow(s);
  await assert.rejects(()=>inspectDatabase(s.db));
  await assert.rejects(()=>inspectDatabase(s.db,{controllerLockOwner:'unapproved_owner'}));
  await s.db.exec('SET SESSION AUTHORIZATION postgres;ALTER ROLE fixture_controller_lock_owner LOGIN;SET SESSION AUTHORIZATION tld_approver');
  await assert.rejects(()=>inspectApproverDatabase(s.db));
  await s.db.exec('SET SESSION AUTHORIZATION postgres;ALTER ROLE fixture_controller_lock_owner NOLOGIN;GRANT CREATE ON SCHEMA public TO tld_approver;SET SESSION AUTHORIZATION tld_approver');
  await assert.rejects(()=>inspectApproverDatabase(s.db));
  await s.db.exec('SET SESSION AUTHORIZATION postgres;REVOKE CREATE ON SCHEMA public FROM tld_approver;SET SESSION AUTHORIZATION tld_approver');
  for(const mutation of [
   canonical.replace('WHERE h.singleton=true','WHERE h.singleton = true'),
   'GRANT EXECUTE ON FUNCTION public.roles_read_lock_controller() TO PUBLIC',
   "ALTER FUNCTION public.roles_read_lock_controller() SET search_path=public,pg_catalog",
   "CREATE FUNCTION public.unreviewed_lock() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';GRANT EXECUTE ON FUNCTION public.unreviewed_lock() TO tld_approver"
  ]){
   await s.db.exec('SET SESSION AUTHORIZATION postgres;'+mutation+';SET SESSION AUTHORIZATION tld_approver');
   await assert.rejects(()=>inspectApproverDatabase(s.db));
   await s.db.exec('SET SESSION AUTHORIZATION postgres;DROP FUNCTION IF EXISTS public.unreviewed_lock();'+canonical+';SET SESSION AUTHORIZATION tld_approver');
   assert.equal((await inspectApproverDatabase(s.db)).verified,true);
  }
 }finally{await s.db.close();}
});
test('canonical finalizer and ledger guard must be enabled, pinned and not publicly executable',async()=>{
 const s=await deliveryFixture();try{
  await narrow(s);
  const sql=await readFile(new URL('./fixtures/read-publication-intents.sql',import.meta.url),'utf8');
  for(const change of [
   'GRANT EXECUTE ON FUNCTION public.roles_read_finalize_publication_intent(text,jsonb,jsonb,jsonb) TO PUBLIC',
   'ALTER TABLE public.roles_read_publication_intents DISABLE TRIGGER roles_read_publication_intent_guard',
   sql.replace('RETURN pid;','RETURN pid; -- altered reviewed body')
  ]){
   await s.db.exec('SET SESSION AUTHORIZATION postgres;'+change+';SET SESSION AUTHORIZATION tld_approver');
   await assert.rejects(()=>inspectApproverDatabase(s.db));
   await s.db.exec('SET SESSION AUTHORIZATION postgres;'+sql+';SET SESSION AUTHORIZATION tld_approver');
   assert.equal((await inspectApproverDatabase(s.db)).verified,true);
  }
 }finally{await s.db.close();}
});
test('TLD local freeze guards must match the canonical source and remain enabled',async()=>{
 const s=await tldReadLocalFixture();try{
  assert.equal((await inspectTldPublicationDatabase(s.nativeDb)).verified,true);
  await s.db.exec('ALTER TABLE public.tld_proposals DISABLE TRIGGER tld_frozen_read_proposal_immutable');
  await assert.rejects(()=>inspectTldPublicationDatabase(s.nativeDb));
 }finally{await s.db.close();}
});
test('new TLD objects revoke PUBLIC even with permissive defaults, preserving base app ACLs',async()=>{
 const s=await tldReadLocalFixture({publicDefaults:true});try{
  await s.db.exec('CREATE ROLE fixture_public_reader NOLOGIN');
  const table=(await s.db.query(`SELECT
   has_table_privilege('fixture_public_reader','public.tld_sessions','SELECT') AS base_session,
   has_table_privilege('fixture_public_reader','public.tld_proposals','SELECT') AS base_proposal,
   has_table_privilege('fixture_public_reader','public.tld_read_native_sessions','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AS native_public,
   has_table_privilege('fixture_public_reader','public.tld_read_publication_outbox','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AS outbox_public`)).rows[0];
  assert.deepEqual(table,{base_session:true,base_proposal:true,native_public:false,outbox_public:false});
  for(const fn of ['tld_guard_read_publication_outbox()','tld_guard_frozen_read_proposal()','tld_read_finalize_publication(uuid,text,jsonb)'])
   assert.equal((await s.db.query("SELECT has_function_privilege('fixture_public_reader',$1,'EXECUTE') AS allowed",['public.'+fn])).rows[0].allowed,false);
  assert.equal((await inspectTldPublicationDatabase(s.nativeDb)).verified,true);
  await s.db.exec('GRANT SELECT ON public.tld_read_publication_outbox TO PUBLIC');
  await assert.rejects(()=>inspectTldPublicationDatabase(s.nativeDb));
 }finally{await s.db.close();}
});
test('restricted publisher activates V2 and reconciles without controller UPDATE privileges',async()=>{
 const s=await setupV2();try{
  await s.db.exec(await readFile(new URL('./fixtures/legacy-email-delivery.sql',import.meta.url),'utf8'));
  await narrow(s);assert.equal((await inspectApproverDatabase(s.db)).verified,true);
  const options={...s.store,verifyExecution:(proposal,hash)=>verifyRecordedCapsuleExecution(proposal,hash,s.f.deps)};
  assert.equal((await activateReadAdmissionCapsule(s.f.proposal,s.f.txHash,options)).status,'active');
  await assert.rejects(()=>s.db.query('UPDATE public.roles_authority_policies SET revision=revision'));
  assert.equal((await activateReadAdmissionCapsule(s.f.proposal,s.f.txHash,{...s.store,verifyExecution:()=>{throw Error('No replay');}})).reconciled,true);
 }finally{await s.db.close();}
});
test('actual vendored runtime and HTTP dispatcher review/record are native-only and never stage',async()=>{
 const s=await deliveryFixture(),local=await tldReadLocalFixture(),previous=globalThis.fetch,fake=ensFetch();globalThis.fetch=fake.fetch;
 try{
  await narrow(s);
  const runtimeFactory=options=>createReadAssuranceRuntime({...options,dbFactory:url=>{assert.equal(url,env.TLD_ROLES_APPROVER_DATABASE_URL);return {query:(text,params)=>s.db.query(text,params)};}});
  const session={principal:ROOT,authenticated_at:new Date(local.authenticatedAt)};
  const sessionHash=local.sessionHash,tldDb=local.nativeDb;
  const review=await readAssuranceHttp('controller/read-assurance/review',{method:'POST',session,sessionHash,tldDb,env,runtimeFactory,body:{kind:'legacy-email-delivery-policy',document:s.policy}});
  assert.equal(review.status,200);assert.equal(review.body.staged,false);assert.equal(review.body.safeTransactionHash,null);
  const body={requestId:'8ebdb2dd-8b39-4815-a5d2-02bce9f343e9',kind:'legacy-email-delivery-policy',document:s.policy,transactionData:s.f.proposal.transaction_data};
  const saved=await readAssuranceHttp('controller/read-assurance/record',{method:'POST',session,sessionHash,tldDb,env,runtimeFactory,body});
  assert.equal(saved.status,200);assert.equal(saved.body.staged,false);assert.equal(saved.body.safeTxHash,s.f.proposal.safe_tx_hash);
  const repeat=await readAssuranceHttp('controller/read-assurance/record',{method:'POST',session,sessionHash,tldDb,env,runtimeFactory,body});assert.equal(repeat.body.id,saved.body.id);
  assert.equal(fake.count(),0);assert.equal((await local.db.query("SELECT count(*) AS n FROM public.tld_proposals WHERE id=$1",[body.requestId])).rows[0].n,1);
  assert.equal((await s.db.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,0);
 }finally{globalThis.fetch=previous;await s.db.close();await local.db.close();}
});
test('restricted publisher activates the supplemental policy and cannot write the controller',async()=>{
 const s=await deliveryFixture();try{
  await narrow(s);
  const result=await activateLegacyEmailDelivery(s.f.proposal,s.f.txHash,{
   ...s.store,verifyExecution:(proposal,hash)=>verifyLegacyEmailDeliveryExecution(proposal,hash,s.f.deps)});
  assert.equal(result.status,'active');
  await assert.rejects(()=>s.db.query('UPDATE public.roles_authority_head SET revision=revision'));
  const receipt=await activateLegacyEmailDelivery(s.f.proposal,s.f.txHash,{
   ...s.store,verifyExecution:()=>{throw Error('Reconciliation must not reverify');}});
  assert.equal(receipt.reconciled,true);
 }finally{await s.db.close();}
});
test('whole approver deadline bounds a stalled query and preserves caller operation identity',async()=>{
 const job=approverJob({query:()=>new Promise(()=>{})},{startedAt:Date.now()-13975}),started=Date.now();
 try{await assert.rejects(()=>job.query('SELECT 1'),/deadline/);assert(Date.now()-started<500);}finally{job.close();}
});
