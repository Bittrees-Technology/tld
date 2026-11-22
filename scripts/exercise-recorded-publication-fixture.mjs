import {preverifyReadPublication} from '../lib/read-publication-preverify.mjs';
import {createRecordedProofOperation} from '../lib/recorded-proof-operation.mjs';
import {readEns} from '../lib/live.mjs';
import {registerFixtureIntent,nativeFixtureEntry} from '../tests/read-publication-intent-fixture.mjs';
import {narrowReadApprover} from '../tests/narrow-read-approver-fixture.mjs';
// Fixture-only publication compatibility check with an existing local Roles repo.
import {readFile} from 'node:fs/promises';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {PGlite} from '@electric-sql/pglite';
import assert from 'node:assert/strict';
import {wholeOperationFixture} from '../tests/recorded-operation-fixture.mjs';
import {activateLegacyEmailDeliveryOperation} from '../lib/legacy-email-delivery-operation.mjs';
import {recordedSafeMessageHash,RECORDED_MESSAGE_MODE} from '../lib/recorded-native-message-proof.mjs';
import {ROOT} from '../lib/policy.mjs';
export async function exercisePublicationFixture(api) {
 const db=new PGlite(),f=await wholeOperationFixture(api,{wrapped:true});let collections=0;
 try {
  for(const path of ['read-admission-publication-prerequisites.sql','read-admission-controller-lock.sql','read-publication-intents.sql','read-admission-mirror.sql','legacy-email-delivery.sql'])
   await db.exec(await readFile(new URL('../tests/fixtures/'+path,import.meta.url),'utf8'));
  const c=f.capsule,digest=api.digest(c),safeHash='0x'+'7'.repeat(64),message=api.capsuleMessage(c);
  const approval={kind:'read-admission-capsule',digest,document:c,message,safeTxHash:safeHash,
   proof:{mode:RECORDED_MESSAGE_MODE,safeTxHash:safeHash,safeMessageHash:recordedSafeMessageHash(message).hash,rootConfigurationDigest:c.chain.rootConfigurationDigest,
    transactionHash:safeHash,blockNumber:String(f.final-100n),finalizedBlockNumber:String(f.final),blockHash:f.hash(f.final-100n)}};
  await db.query('INSERT INTO public.roles_authority_policies(digest,revision,document,signature) VALUES($1,$2,$3,$4)',[c.controller.digest,f.policy.revision,JSON.stringify(f.policy),'0x']);
  await db.query('INSERT INTO public.roles_authority_head VALUES(true,$1,$2)',[f.policy.revision,c.controller.digest]);
  await db.query("INSERT INTO public.roles_read_capsules(digest,revision,document,approval,status) VALUES($1,1,$2,$3,'active')",[digest,JSON.stringify(c),JSON.stringify(approval)]);
  await db.query("UPDATE public.roles_read_capsule_head SET revision=1,digest=$1,generation=1,status='active'",[digest]);
  await db.query("INSERT INTO public.roles_read_source_bindings(project,key_digest,generation,expires_at,enabled) VALUES('insights',$1,1,$2,true)",[c.consumer.sourceKeyDigest,c.expiresAt]);
  await db.query(`INSERT INTO public.roles_read_sync_state(watch_digest,policy_digest,chain_id,root_configuration_digest,health,latest_block,latest_block_hash,finalized_block,finalized_block_hash,contiguous,dependencies_reviewed,last_event_poll_at)
   VALUES($1,$2,1,$3,'healthy',$4,$5,$6,$7,true,true,clock_timestamp())`,[c.watch.digest,c.controller.digest,c.chain.rootConfigurationDigest,String(f.latest),f.hash(f.latest),String(f.final),f.hash(f.final)]);
  const p=f.proposal;
  const preOp=createRecordedProofOperation(f.base),observedAt=Date.now(),scope=Object.freeze({});
  const verifiedExecution=await preverifyReadPublication(p,f.transactionHash,{client:preOp.client,operationScope:scope,
   expectedRootConfigurationDigest:c.chain.rootConfigurationDigest,readRootConfiguration:f.readRootConfiguration,
   verifyRoot:async()=>{const ens=await readEns('bittrees.eth',{client:preOp.client});assert.equal(ens.resolution.address.toLowerCase(),ROOT);}});
  await registerFixtureIntent(db,p,f.transactionHash);
  const before={head:(await db.query('SELECT * FROM public.roles_read_capsule_head')).rows,source:(await db.query('SELECT * FROM public.roles_read_source_bindings')).rows};
  await narrowReadApprover(db);
  const options={db,verifiedExecution,observedAt,readNativeEntry:nativeFixtureEntry,proposal:p,transactionHash:f.transactionHash,transport:preOp,readRootConfiguration:f.readRootConfiguration,
   collectDependencies:async({transport,now})=>{collections++;return api.collect({...f.options,transport,now});}};
  const result=await activateLegacyEmailDeliveryOperation(options),usage=f.base.usage();
  assert.equal(result.status,'active');assert.equal(collections,2);assert(usage.calls<=128);
  assert.deepEqual((await db.query('SELECT * FROM public.roles_read_capsule_head')).rows,before.head);
  assert.deepEqual((await db.query('SELECT * FROM public.roles_read_source_bindings')).rows,before.source);
  const receipt=await activateLegacyEmailDeliveryOperation({...options,collectDependencies:()=>{throw Error('Reconciliation must not collect');}});
  assert.equal(receipt.reconciled,true);assert.equal(f.base.usage().calls,usage.calls);
  return {status:result.status,calls:usage.calls,bytes:usage.bytes,collections,reconciled:receipt.reconciled,sharedStateUnchanged:true,restrictedRole:true};
 }finally{f.transport.close();await db.close();}
}

if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
 if(process.argv[2]!=='--roles-repo'||!process.argv[3])throw Error('Existing authorized Roles checkout required');
 const {recordedFixtureApi}=await import('./measure-recorded-proof-budget.mjs');
 console.log(JSON.stringify(await exercisePublicationFixture(await recordedFixtureApi(process.argv[3]))));
}
