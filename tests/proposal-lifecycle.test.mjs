import test from 'node:test';import assert from 'node:assert/strict';
import {proposalLifecycle,governanceDigest,assertControllerTransactionCurrent,activateController,synchronizeController} from '../lib/controller.mjs';
import {initial} from '../lib/policy.mjs';
const context={head:{revision:5,digest:'current'},workspace:{revision:2,document:initial()},now:1000};
const proposal=(revision=6,previousDigest='current')=>({id:'old',status:'prepared',safe_tx_hash:'hash',payload:{kind:'shared-policy',document:{revision,previousDigest,expiresAt:new Date(10000).toISOString()}}});
test('obsolete policies are superseded, current proposals actionable, historical activations preserved',()=>{
 for(const revision of [4,5,7])assert.equal(proposalLifecycle(proposal(revision),context).status,'superseded');
 assert.equal(proposalLifecycle(proposal(6,'wrong'),context).actionable,false);
 assert.equal(proposalLifecycle(proposal(),context).actionable,true);
 assert.equal(proposalLifecycle({...proposal(4),status:'activated'},context).status,'activated');
 assert.equal(proposalLifecycle(proposal(),{...context,now:20000}).status,'expired');
});
test('workspace actions retire on governance changes or expiry, not unrelated notes',()=>{
 const p={status:'prepared',payload:{kind:'workspace-action',governanceDigest:governanceDigest(context.workspace.document),expiresAt:new Date(10000).toISOString()}};
 const notes={...context.workspace,revision:3,document:{...context.workspace.document,entries:[{text:'note'}]}};
 assert.equal(proposalLifecycle(p,{...context,workspace:notes}).actionable,true);
 assert.equal(proposalLifecycle(p,{...context,workspace:{...notes,document:{...notes.document,blocks:[{principal:'x'}]}}}).status,'superseded');
 assert.equal(proposalLifecycle(p,{...context,now:20000}).status,'expired');
 assert.equal(proposalLifecycle({status:'prepared',payload:{kind:'workspace-action',revision:1}},context).status,'superseded');
});
test('stale controller transactions and activation are rejected server-side; sync skips stale backlog',async()=>{
 const old=proposal(4);let writes=0;
 const sql=async(strings)=>{const query=strings.join('?');if(query.includes('roles_authority_head'))return [context.head];if(query.includes('tld_state'))return [context.workspace];if(query.includes('SELECT')&&query.includes('tld_proposals'))return [old];writes++;throw Error('Unexpected write');};
 await assert.rejects(assertControllerTransactionCurrent(sql,'hash'),e=>e.status===409&&/advanced/.test(e.message));
 await assert.rejects(activateController(sql,'old','0x'+'1'.repeat(64)),e=>e.status===409);
 assert.deepEqual(await synchronizeController(sql),{checked:0,outcomes:[]});assert.equal(writes,0);
});
