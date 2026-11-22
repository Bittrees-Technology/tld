import {registerFixtureIntent,nativeFixtureEntry} from './read-publication-intent-fixture.mjs';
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
export async function setupV2({db=new PGlite()}={}) {
 const f=fixture();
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

import {legacyEmailDeliveryRecipe} from '../lib/legacy-email-delivery-lifecycle.mjs';
import {createLegacyEmailDeliveryStore} from '../lib/legacy-email-delivery-store.mjs';
import {verifyLegacyEmailDeliveryExecution} from '../lib/legacy-email-delivery-proof.mjs';
export async function deliveryFixture({db,saveDelivery=true}={}) {
 const s=await setupV2({db});await s.activate();
 await s.db.exec(await readFile(new URL('./fixtures/legacy-email-delivery.sql',import.meta.url),'utf8'));
 const v2Proposal=structuredClone(s.f.proposal),v2Proof=s.proof;
 const p={version:1,kind:'bittrees.legacy-email-delivery.policy',revision:1,previousDigest:null,
  issuedAt:new Date().toISOString(),expiresAt:s.capsule.expiresAt,nonce:'f'.repeat(64),controller:s.capsule.controller,
  root:{chainId:1,address:ROOT,configurationDigest:s.capsule.chain.rootConfigurationDigest},
  dependency:{readCapsuleDigest:v2Proposal.digest,watchDigest:s.capsule.watch.digest,maxWatchAgeMs:90000},
  source:{project:'insights',host:'insights.bittrees.org',keyDigest:s.capsule.consumer.sourceKeyDigest},
  predicate:'current-nonmapped-central-email-code-only-v1',scope:'ecosystem.insights',resource:'project:insights',
  existingActions:['project.admin','role.administrator'],candidateProtocol:'bittrees-email-code-candidate-v1',
  observationMaxAgeMs:5000,requiresEmailProof:true,postProofEmailLane:'fresh-existing-central-email-v1',
  grantsAuthority:false,grantsWalletAuthority:false,grantsSigningAuthority:false,mutations:'fresh-existing-proof-only',rollback:'monotonic-root-approved-revisions-only'};
 const initial={revision:0,digest:null,generation:0,status:'empty'},recipe=legacyEmailDeliveryRecipe({policy:p,expectedHead:initial});
 Object.assign(s.f.proposal,{id:'8ebdb2dd-8b39-4815-a5d2-02bce9f343e4',message:recipe.message,digest:recipe.digest,payload:{kind:recipe.kind,document:recipe.document,expectedHead:initial}});s.f.bind();
 const proof=await verifyLegacyEmailDeliveryExecution(s.f.proposal,s.f.txHash,s.f.deps);if(saveDelivery)await s.saveProposal(s.f.proposal);
 s.dependency.readCapsuleApproval={digest:v2Proposal.digest,
  finalized:{mode:v2Proof.mode,messageHash:v2Proof.safeMessageHash,block:s.dependency.finalizedBlock},
  latest:{mode:v2Proof.mode,messageHash:v2Proof.safeMessageHash,block:s.dependency.latestBlock}};
 const store=createLegacyEmailDeliveryStore({readNativeEntry:nativeFixtureEntry,db:s.db,policy:p,readDependencies:s.readDependencies,readRootDependencies:s.readRootDependencies});
 return {...s,policy:p,store,proof,v2Proposal,v2Proof};
}
