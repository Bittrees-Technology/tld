import test from 'node:test';import assert from 'node:assert/strict';
import {projectSafeDirectory} from '../lib/project-directory.mjs';
import {projectUpdateSchema} from '../lib/project-safe-config.mjs';
import {registeredSafes} from '../lib/safes.mjs';
import {ROOT,initial,apply,decide} from '../lib/policy.mjs';
import {governanceDigest} from '../lib/controller.mjs';
import {observeProject} from '../lib/project-observations.mjs';
const address='0x'+'3'.repeat(40),replacement='0x'+'4'.repeat(40);
test('project identity is distinct from its Safe and root authority',()=>{
 const rows=projectSafeDirectory(registeredSafes({}));
 assert.equal(rows.find(p=>p.id==='tld').ens,'tld.bittrees.eth');assert.equal(rows.find(p=>p.id==='tld').safe.address,ROOT);
 assert.equal(rows.find(p=>p.id==='bittrees-org').safe.address,ROOT);
 assert.equal(rows.find(p=>p.id==='nftfactory').ens,'nftfactory.eth');assert.equal(rows.find(p=>p.id==='nftfactory').website,'https://nftfactory.org');
 assert.equal(projectSafeDirectory([{project:'nftfactory',ens:'nftfactory.bittrees.eth',address,chainId:1}]).find(p=>p.id==='nftfactory').ens,'nftfactory.eth');
 for(const id of ['id-agent-control-center','chat','news','roles','tcp'])assert.ok(rows.find(p=>p.id===id).ens);
});
test('shared directory edits require controller approval and preserve Safe authority',()=>{
 const state=initial(),action={type:'project.update',project:'tld',label:'TLD administration',ens:'tld.bittrees.eth',website:'https://tld.bittrees.org'};
 assert.throws(()=>apply(state,action,address,{manage:true},'id'),/Only the controller/);
 const next=apply(state,action,ROOT,decide(state,ROOT),'id');assert.notEqual(governanceDigest(state),governanceDigest(next));
 assert.equal(projectSafeDirectory(registeredSafes(next),1,next.projectDirectory).find(p=>p.id==='tld').safe.address,ROOT);
 assert.equal(decide(next,address).read,false);
 const cleared=apply(next,{...action,ens:null},ROOT,decide(next,ROOT),'id');assert.equal(projectSafeDirectory(registeredSafes(cleared),1,cleared.projectDirectory).find(p=>p.id==='tld').ens,null);
 for(const website of ['javascript:alert(1)','http://example.com','https://user:password@example.com'])assert.throws(()=>projectUpdateSchema.parse({...action,website}));
});
test('assignment edits bind the prior address and chain and cannot replace pinned authority',()=>{
 let state=initial();state=apply(state,{type:'safe.register',project:'wallet',label:'Wallet',address,ens:null,chainId:8453},ROOT,decide(state,ROOT),'id');
 const action={type:'safe.update',project:'wallet',label:'Updated treasury',address:replacement,previousAddress:address,ens:null,chainId:8453};
 const next=apply(state,action,ROOT,decide(state,ROOT),'id');assert.equal(next.projectSafes[0].address,replacement);
 assert.throws(()=>apply(next,action,ROOT,decide(next,ROOT),'id'),/changed or is protected/);
 assert.throws(()=>apply(state,{...action,project:'bittrees-org',previousAddress:ROOT,chainId:1},ROOT,decide(state,ROOT),'id'),/protected/);
 assert.throws(()=>apply(state,action,address,{manage:true},'id'),/Only the controller/);
});
test('automatic discovery separates missing ENS, mismatched Safe, unavailable data and registration',async()=>{
 const project={ens:'example.eth',safe:{address:replacement}},cache=async(k,read)=>read();let inspected=0;
 const resolve=async()=>({checkedAt:'now',registryOwner:ROOT,resolution:{address}}),inspect=async(a,options)=>{inspected++;assert.equal(options.includeProposers,false);return {status:'observed',version:'1.4.1',nonce:'0',owners:[ROOT],threshold:1,checkedAt:'now'}};
 const result=await observeProject(project,8453,{resolve,inspect,cache});assert.equal(result.status,'safe-found');assert.equal(result.matchesAssignment,false);assert.equal(project.safe.address,replacement);
 const missing=await observeProject(project,1,{resolve:async()=>({resolution:{address:null}}),inspect,cache});assert.equal(missing.status,'no-address');assert.equal(inspected,1);
 assert.equal((await observeProject(project,1,{resolve:async()=>({status:'observed',resolution:{status:'unavailable',address:null}}),inspect,cache})).status,'unavailable');
 assert.equal((await observeProject(project,1,{resolve:async()=>{throw Error('offline')},inspect,cache})).status,'unavailable');
});
