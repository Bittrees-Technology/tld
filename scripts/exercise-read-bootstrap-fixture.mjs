import {preverifyReadPublication} from '../lib/read-publication-preverify.mjs';
import {createRecordedProofOperation} from '../lib/recorded-proof-operation.mjs';
import {readEns} from '../lib/live.mjs';
import {registerFixtureIntent,nativeFixtureEntry} from '../tests/read-publication-intent-fixture.mjs';
import {narrowReadApprover} from '../tests/narrow-read-approver-fixture.mjs';
// Genuine typed bootstrap, simulated chain and local DB ONLY.
import {readFile} from 'node:fs/promises';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {PGlite} from '@electric-sql/pglite';
import assert from 'node:assert/strict';
import {wholeOperationFixture} from '../tests/recorded-operation-fixture.mjs';
import {activateReadAdmissionOperation} from '../lib/read-admission-operation.mjs';
import {ROOT} from '../lib/policy.mjs';
export async function exerciseBootstrapFixture(api) {
 const db=new PGlite(),f=await wholeOperationFixture(api,{wrapped:true,mode:'capsule'});
 try {
  for(const path of ['read-admission-publication-prerequisites.sql','read-admission-controller-lock.sql','read-publication-intents.sql','read-admission-mirror.sql','legacy-email-delivery.sql'])await db.exec(await readFile(new URL('../tests/fixtures/'+path,import.meta.url),'utf8'));
  const c=f.capsule,p=f.proposal;
  await db.query('INSERT INTO public.roles_authority_policies(digest,revision,document,signature) VALUES($1,$2,$3,$4)',[c.controller.digest,f.policy.revision,JSON.stringify(f.policy),'0x']);
  await db.query('INSERT INTO public.roles_authority_head VALUES(true,$1,$2)',[f.policy.revision,c.controller.digest]);
  const preOp=createRecordedProofOperation(f.base),observedAt=Date.now(),scope=Object.freeze({});
  const verifiedExecution=await preverifyReadPublication(p,f.transactionHash,{client:preOp.client,operationScope:scope,
   expectedRootConfigurationDigest:c.chain.rootConfigurationDigest,readRootConfiguration:f.readRootConfiguration,
   verifyRoot:async()=>{const ens=await readEns('bittrees.eth',{client:preOp.client});assert.equal(ens.resolution.address.toLowerCase(),ROOT);}});
  await registerFixtureIntent(db,p,f.transactionHash);
  assert.equal((await db.query('SELECT count(*) AS n FROM public.roles_read_sync_state')).rows[0].n,0);
  assert.equal((await db.query('SELECT count(*) AS n FROM public.roles_read_source_bindings')).rows[0].n,0);
  await narrowReadApprover(db);
  const options={db,verifiedExecution,observedAt,readNativeEntry:nativeFixtureEntry,proposal:p,transactionHash:f.transactionHash,transport:preOp,policy:f.policy,rootReview:api.rootReview,
   readRootConfiguration:f.readRootConfiguration,
   collectDependencies:({transport,now})=>api.collectCapsule({...f.options,transport,now}),
   collectRootDependencies:({transport,now})=>api.collectRoot({transport,rootReview:api.rootReview,now}),
   collectBootstrap:opts=>api.collectBootstrap({...opts,readRegistry:f.options.readRegistry}),initializeBootstrap:api.initializeBootstrap};
  const result=await activateReadAdmissionOperation(options);
  assert.equal(result.status,'active');
  assert.equal((await db.query('SELECT count(*) AS n FROM public.roles_read_evidence')).rows[0].n,0);
  const head=(await db.query('SELECT revision,generation,status FROM public.roles_read_capsule_head')).rows[0];
  assert.deepEqual(head,{revision:1,generation:1,status:'active'});
  assert.equal((await db.query('SELECT enabled FROM public.roles_read_source_bindings')).rows[0].enabled,true);
  const calls=f.base.usage().calls;
  const receipt=await activateReadAdmissionOperation({...options,collectBootstrap:()=>{throw Error('No bootstrap replay');}});
  assert(receipt.reconciled);assert.equal(f.base.usage().calls,calls);
  return {status:result.status,calls,bytes:f.base.usage().bytes,zeroSamples:true,reconciled:true,restrictedRole:true};
 }finally{f.transport.close();await db.close();}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
 if(process.argv[2]!=='--roles-repo'||!process.argv[3])throw Error('Existing authorized Roles checkout required');
 const {recordedFixtureApi}=await import('./measure-recorded-proof-budget.mjs');
 console.log(JSON.stringify(await exerciseBootstrapFixture(await recordedFixtureApi(process.argv[3]))));
}
