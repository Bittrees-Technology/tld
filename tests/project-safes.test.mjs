import test from 'node:test';import assert from 'node:assert/strict';
import {ROOT,initial,apply,decide} from '../lib/policy.mjs';
import {registeredSafes,withSafeRegistry,selectedSafe,validateRejection,prepareTransaction} from '../lib/safes.mjs';
import {safeCreationSchema} from '../lib/project-safe-config.mjs';
import {governanceDigest} from '../lib/controller.mjs';
const address='0x'+'3'.repeat(40),owner='0x'+'4'.repeat(40),action={type:'safe.register',project:'wallet',label:'Wallet treasury',address,ens:null};
test('project Safe registration is controller-only, unique, and part of approved governance',()=>{
 const state=initial();assert.throws(()=>apply(state,action,owner,{manage:true},'id'),/Only the controller/);
 const next=apply(state,action,ROOT,decide(state,ROOT),'id');assert.equal(next.projectSafes[0].address,address);
 assert.notEqual(governanceDigest(state),governanceDigest(next));assert.equal(decide(next,address).read,false);
 assert.throws(()=>apply(next,action,ROOT,decide(next,ROOT),'id'),/already registered/);
 assert.throws(()=>apply(state,{...action,address:ROOT},ROOT,decide(state,ROOT),'id'),/already registered/);
});
test('registered Safe contexts are isolated between concurrent requests',async()=>{
 const list=registeredSafes({projectSafes:[{...action}]});
 await Promise.all([withSafeRegistry(list,async()=>{await Promise.resolve();assert.equal((await selectedSafe(address)).address,address)}),withSafeRegistry(registeredSafes({}),async()=>{await assert.rejects(selectedSafe(address),/registered/);})]);
 await assert.rejects(selectedSafe(address),/registered/);
});
test('new Safes require explicit valid owners and threshold without arbitrary deployment options',()=>{
 const input={project:'wallet',label:'Wallet',ens:null,owners:[owner],threshold:1};safeCreationSchema.parse(input);
 for(const fields of [{owners:[]},{owners:[owner,owner]},{threshold:2},{threshold:0},{owners:['0x'+'0'.repeat(40)]},{to:ROOT}])assert.throws(()=>safeCreationSchema.parse({...input,...fields}));
});
test('rejection is bound to the original pending nonce and retired deployments cannot be prepared',async()=>{
 const original={transaction:{nonce:4},details:{isExecuted:false}};validateRejection(original,4,4);
 assert.throws(()=>validateRejection(original,5,4),/original transaction nonce/);
 assert.throws(()=>validateRejection(original,4,5),/consumed/);
 assert.throws(()=>validateRejection({...original,details:{isExecuted:true}},4,4),/executed/);
 await assert.rejects(prepareTransaction({kind:'contributor-deployment'}),/Unsupported/);
});

test('directory includes all projects and subDAOs without assigning unregistered accounts',async()=>{
 const {projectSafeDirectory}=await import('../lib/project-directory.mjs');
 const rows=projectSafeDirectory(registeredSafes({}));
 assert.equal(rows.length,36);
 assert.equal(new Set(rows.map(r=>r.id)).size,36);
 assert.deepEqual(rows.filter(r=>r.kind==='SubDAO').map(r=>r.id),['technology','business','community']);
 assert.equal(rows.filter(r=>!r.safe).length,31);
 assert.equal(rows.find(r=>r.id==='tld').shared,true);
 for(const id of ['index','calendar','spacetrader','bbrf-pt','ecrypt','cryptoalegre','builders-advocacy-group','treeswap'])assert.equal(rows.find(r=>r.id===id).safe,null);
 assert.equal(rows.find(r=>r.id==='spacetrader').website,'https://captain.bittrees.org');
 assert.equal(rows.find(r=>r.id==='builders-advocacy-group').website,'https://www.buildersadvocacy.org');
 assert.equal(rows.find(r=>r.id==='gov').safe.name,'gov.bittrees.eth');
 const registered=projectSafeDirectory(registeredSafes({projectSafes:[{project:'technology',label:'Technology',address,ens:null},{project:'workflows',label:'Workflows',address:owner,ens:null}]}));
 assert.equal(registered.find(r=>r.id==='technology').safe.address,address);
 assert.equal(registered.find(r=>r.id==='workflow').safe.address,owner);
 assert.equal(registered.length,36);
});

test('project ENS verification supports external names without broadening Bittrees authority resolution',async()=>{
 const {readEns}=await import('../lib/live.mjs');
 const client={getChainId:async()=>1,getBlock:async()=>({number:1n,hash:'0x123',timestamp:BigInt(Math.floor(Date.now()/1000))}),readContract:async()=> '0x'+'0'.repeat(40)};
 await assert.rejects(readEns('cryptodirectory.eth',{client}),/Bittrees domain required/);
 const result=await readEns('cryptodirectory.eth',{client,allowExternal:true});
 assert.equal(result.name,'cryptodirectory.eth');assert.equal(result.resolution.address,null);
});

import {inspectRegistrationAction} from '../lib/controller.mjs';
import {safeEnsStatus} from '../lib/safes.mjs';
test('batch imports are root-only, atomic and preserve all existing permissions',async()=>{
 const state=initial(),safes=[{project:'community',label:'Community',address,ens:null},{project:'operations',label:'Operations',address:owner,ens:null}];
 const batch={type:'safe.register-batch',safes};
 assert.throws(()=>apply(state,batch,owner,{manage:true},'id'),/controller/);
 const next=apply(state,batch,ROOT,decide(state,ROOT),'id');
 assert.equal(next.projectSafes.length,2);
 for(const key of ['roles','grants','permissions','blocks'])assert.deepEqual(next[key],state[key]);
 assert.throws(()=>apply(state,{...batch,safes:[safes[0],safes[0]]},ROOT,decide(state,ROOT),'id'),/already registered/);
 assert.equal(state.projectSafes?.length||0,0);
 let checks=0;await inspectRegistrationAction(batch,async()=>{checks++});assert.equal(checks,2);
 await assert.rejects(inspectRegistrationAction(batch,async config=>{if(config.project==='operations')throw Error('ENS changed')}),/ENS changed/);
});
test('ENS diagnostics distinguish verified matches, missing names, mismatches and failed reads',async()=>{
 await withSafeRegistry([{address,projectSafe:true,ens:'wallet.bittrees.eth'}],async()=>{
  const read=async()=>({status:'observed',resolution:{address,status:'resolved'}});
  assert.equal((await safeEnsStatus(address,{read})).status,'matching');
  assert.equal((await safeEnsStatus(address,{read:async()=>({status:'observed',resolution:{address:owner}})})).status,'mismatch');
  assert.equal((await safeEnsStatus(address,{read:async()=>{throw Error('RPC')}})).status,'unavailable');
  await assert.rejects(safeEnsStatus(owner,{read}),/registered/);
 });
 await withSafeRegistry([{address,projectSafe:true,ens:null}],async()=>assert.equal((await safeEnsStatus(address)).status,'not-configured'));
});
