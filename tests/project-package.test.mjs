import {registryFixture} from './helpers/controller-registry-fixture.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {PGlite} from '@electric-sql/pglite';
import {readFile} from 'node:fs/promises';
import {randomUUID} from 'node:crypto';
import {decodeFunctionData,zeroAddress} from 'viem';
import {ensCalls,packageAbi,simulationResult,simulatePackage,verifyPackageState} from '../lib/project-package.mjs';
import {activatePackage,proposalLifecycle,governanceDigest,packageGovernanceDigest} from '../lib/controller.mjs';
import {initial,ROOT} from '../lib/policy.mjs';
import {canonical} from '../shared/signed-action.mjs';
const address='0x1111111111111111111111111111111111111111',resolver='0x2222222222222222222222222222222222222222';
const ens={ens:'autonote.bittrees.eth',address,parentOwner:ROOT,owner:zeroAddress,resolver,addressRecord:zeroAddress,parentExpiry:1990235660};
test('ENS assignment sets the address before transferring ownership, without permissions or burned fuses',()=>{
 const calls=ensCalls(ens),decoded=calls.map(c=>decodeFunctionData({abi:packageAbi,data:c.data}));
 assert.deepEqual(decoded.map(c=>c.functionName),['setSubnodeRecord','setAddr','setSubnodeOwner']);
 assert.equal(decoded[0].args[2].toLowerCase(),ROOT);assert.equal(decoded[0].args[5],0);assert.equal(decoded[2].args[2],address);assert.equal(decoded[2].args[3],0);
 assert.ok(calls.every(c=>c.operation===0&&c.value==='0'));
 assert.throws(()=>ensCalls({...ens,parentOwner:address}),/root Safe/);
 assert.throws(()=>ensCalls({...ens,owner:resolver}),/another account/);
 assert.deepEqual(ensCalls({...ens,owner:address,addressRecord:address}),[]);
});
test('simulation requires exact successful Safe revert proof and rejects failed or opaque RPC responses',async()=>{
 const proof='0x'+(1n).toString(16).padStart(64,'0')+'0'.repeat(64);
 assert.equal(simulationResult({cause:{data:proof}}),true);
 for(const data of ['0x'+'0'.repeat(128),proof+'00','0x1234'])assert.equal(simulationResult({data}),false);
 await assert.rejects(simulatePackage({call:async()=>{}},{to:address,data:'0x'}),/expected revert/);
 await assert.rejects(simulatePackage({call:async()=>{throw Error('unavailable')}},{to:address,data:'0x'}),/failed/);
});
function fixturePayload(document=null){const state=initial();const payload={kind:'project-package',version:1,audience:'https://tld.bittrees.org',chainId:1,id:randomUUID(),governanceDigest:governanceDigest(state),expiresAt:new Date(Date.now()+600000).toISOString(),plan:{config:{address,ens:ens.ens},owners:[ROOT],threshold:1},action:{type:'safe.register',project:'autonote',label:'AutoNote',address,ens:ens.ens,chainId:1},document};return {state,payload};}
test('packages retire if either governance or the optional policy predecessor changes',()=>{
 const {state,payload}=fixturePayload({revision:2,previousDigest:'head',expiresAt:new Date(Date.now()+600000).toISOString()});const p={status:'prepared',payload},context={head:{revision:1,digest:'head'},workspace:{document:state}};
 assert.equal(proposalLifecycle(p,context).actionable,true);
 assert.equal(proposalLifecycle(p,{...context,head:{revision:2,digest:'new'}}).actionable,false);
 assert.equal(proposalLifecycle(p,{...context,workspace:{document:{...state,blocks:[{principal:address}]}}}).actionable,false);
});
test('finalized state verification denies changed Safe ownership and wrong ENS binding',async()=>{
 const {payload}=fixturePayload();
 await assert.rejects(verifyPackageState(payload,10n,{client:{readContract:async({functionName})=>functionName==='getOwners'?[address]:1n}}),/owners or threshold/);
 await assert.rejects(verifyPackageState(payload,10n,{client:{readContract:async({functionName})=>functionName==='getOwners'?[ROOT]:functionName==='getThreshold'?1n:zeroAddress}}),/does not own/);
});
for(const withPolicy of [false,true])test('atomic package activation '+(withPolicy?'with policy':'without policy')+' preserves all existing workspace access',async()=>{
 const pg=new PGlite();await pg.exec(await readFile(new URL('../schema.sql',import.meta.url),'utf8'));
 await pg.exec('CREATE TABLE roles_authority_head(singleton boolean PRIMARY KEY,revision integer,digest text); CREATE TABLE roles_authority_policies(digest text PRIMARY KEY,revision integer,document jsonb,signature text); CREATE TABLE roles_audit(id uuid,actor text,action text); INSERT INTO roles_authority_head VALUES(true,0,NULL)');
 const sql=(ss,...vv)=>pg.query(ss.reduce((s,x,i)=>s+(i?'$'+i:'')+x,''),vv).then(r=>r.rows);
 const doc=withPolicy?{version:1,audience:'https://roles.bittrees.org',chainId:1,revision:1,previousDigest:null,issuedAt:new Date().toISOString(),expiresAt:new Date(Date.now()+600000).toISOString(),nonce:'a'.repeat(64),scopes:[],roles:[],grants:[],suspensions:[]}:null;
 const {state,payload}=fixturePayload(doc),proposal={id:payload.id,payload,message:'Bittrees project package v1\n'+canonical(payload)},proof={transactionHash:'0x'+'1'.repeat(64),finalizedBlockNumber:'10'};
 try{
 await sql`INSERT INTO tld_state VALUES(true,0,${JSON.stringify(state)}::jsonb)`;
 await sql`INSERT INTO tld_proposals(id,actor,payload,message,digest,safe_tx_hash,transaction_data) VALUES(${proposal.id},${ROOT},${JSON.stringify(payload)}::jsonb,${proposal.message},'digest','hash','{}')`;
 await assert.rejects(activatePackage(sql,proposal,proof,{...registryFixture,verifyState:async()=>{throw Error('wrong ENS')}}),/wrong ENS/);
 assert.equal((await sql`SELECT revision FROM tld_state`)[0].revision,0);
 if(withPolicy){await sql`UPDATE roles_authority_head SET revision=2`;await assert.rejects(activatePackage(sql,proposal,proof,{...registryFixture,verifyState:async()=>true}),/changed/);assert.equal((await sql`SELECT revision FROM tld_state`)[0].revision,0);await sql`UPDATE roles_authority_head SET revision=0`;}
 const result=await activatePackage(sql,proposal,proof,{...registryFixture,verifyState:async()=>true});assert.equal(result.status,'activated');
 const updated=(await sql`SELECT document FROM tld_state`)[0].document;
 assert.deepEqual(updated.grants,state.grants);assert.deepEqual(updated.roles,state.roles);assert.deepEqual(updated.permissions,state.permissions);assert.equal(updated.projectSafes[0].address,address);
 assert.equal((await sql`SELECT revision FROM roles_authority_head`)[0].revision,withPolicy?1:0);
 assert.equal((await sql`SELECT status FROM tld_proposals`)[0].status,'activated');
 }finally{await pg.close();}
});

test('unrelated registrations do not invalidate new packages; authority changes and target collisions still do',()=>{
 const {state,payload}=fixturePayload();payload.governanceScope='project-registration';payload.governanceDigest=packageGovernanceDigest(state);
 const p={status:'prepared',payload},context={head:{revision:0,digest:null},workspace:{document:{...state,projectSafes:[{project:'crm',address:resolver,chainId:1}]}}};
 assert.equal(proposalLifecycle(p,context).actionable,true);
 assert.equal(proposalLifecycle(p,{...context,workspace:{document:{...context.workspace.document,blocks:[{principal:address}]}}}).actionable,false);
 assert.equal(proposalLifecycle(p,{...context,workspace:{document:{...state,projectSafes:[{project:'autonote',address,chainId:1}]}}}).actionable,false);
 const legacy={status:'prepared',payload:{...payload,governanceScope:undefined,governanceDigest:governanceDigest(state)}};
 assert.equal(proposalLifecycle(legacy,context).actionable,false);
});
