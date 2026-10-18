import test from 'node:test';
import assert from 'node:assert/strict';
import {parsePolicy,policyDigest} from '../lib/shared-authority.mjs';
const now=Date.parse('2026-10-18T00:00:00Z');
const uuid='11111111-1111-4111-8111-111111111111';
const base={version:1,audience:'https://roles.bittrees.org',chainId:1,revision:1,previousDigest:null,issuedAt:new Date(now).toISOString(),expiresAt:'9999-12-31T23:59:59.999Z',nonce:'a'.repeat(64),scopes:[{id:'mcp',domain:'bittrees.eth',mode:'roles-authoritative'}],roles:[],grants:[],suspensions:[]};
const lease={id:uuid,principal:'agent:'+uuid,credentialId:'b'.repeat(64),ownerProfileId:uuid,runtimeBindingDigest:'c'.repeat(64),durationSeconds:3600,activateBefore:'2026-10-19T00:00:00Z',permissions:[{tenant:'roles:'+uuid,workspace:'crm:'+uuid,project:'crm',resource:'workspace:projects',action:'task:read'}]};
test('TLD preserves existing policy bytes and supports exact bounded lease review',()=>{
 assert.deepEqual(parsePolicy(base,now),base);
 assert.equal(Object.hasOwn(parsePolicy(base,now),'mcpLeases'),false);
 const p=parsePolicy({...base,mcpLeases:[lease]},now);
 assert.deepEqual(p.grants,base.grants);assert.deepEqual(p.mcpLeases,[lease]);
 assert.notEqual(policyDigest(p),policyDigest(base));
 for(const mutation of [{durationSeconds:3601},{durationSeconds:0},{permissions:[lease.permissions[0],lease.permissions[0]]},{permissions:[{...lease.permissions[0],resource:'*'}]},{principal:'person:'+uuid}])assert.throws(()=>parsePolicy({...base,mcpLeases:[{...lease,...mutation}]},now));
 assert.throws(()=>parsePolicy({...base,mcpLeases:[lease,lease]},now));
 assert.throws(()=>parsePolicy({...base,scopes:[],mcpLeases:[lease]},now));
});
import {policyImpact} from '../lib/policy-lifecycle.mjs';
test('TLD impact exposes new lease authority separately from unchanged grants',()=>{
 const impact=policyImpact(base,{...base,mcpLeases:[lease]}, {},now);
 assert.equal(impact.mcpLeases[0].change,'added');assert.deepEqual(impact.mcpLeases[0].permissions,lease.permissions);
 assert.deepEqual(impact.grants,[]);assert.deepEqual(impact.removedLeaseIds,[]);
 assert.deepEqual(policyImpact({...base,mcpLeases:[lease]},base,{},now).removedLeaseIds,[lease.id]);
 assert.equal(policyImpact({...base,mcpLeases:[lease]},{...base,mcpLeases:[lease]}, {},now).mcpLeases[0].change,'unchanged');
});
