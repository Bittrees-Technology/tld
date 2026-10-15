import test from 'node:test';import assert from 'node:assert/strict';
import {renewGrants,policyImpact} from '../lib/policy-lifecycle.mjs';
import {administrationTemplate} from '../lib/administration-template.mjs';
import {parsePolicy} from '../lib/shared-authority.mjs';
import {buildBootstrapPolicy} from '../lib/bootstrap-policy.mjs';
const now=Date.now(),expiry=new Date(now+86400000).toISOString();
test('renewal extends only explicitly selected grants and preserves the input',()=>{
 const p={expiresAt:expiry,grants:[{id:'a',expiresAt:new Date(now+10000).toISOString()},{id:'b',expiresAt:new Date(now+20000).toISOString()}]};const next=renewGrants(p,['a'],now);assert.equal(next.grants[0].expiresAt,expiry);assert.equal(next.grants[1].expiresAt,p.grants[1].expiresAt);assert.notEqual(p.grants[0].expiresAt,expiry);assert.throws(()=>renewGrants(p,['unknown']));
 const impact=policyImpact(p,next,{assignments:[{id:'assignment',expiresAt:expiry}]},now);assert.equal(impact.grants[1].expiresBeforePolicy,true);assert.equal(impact.assignmentsRequiringReview.length,1);
});
test('administration enrollment selects exact boundaries, keeps existing policy and requires Safe approval',()=>{
 const p=buildBootstrapPolicy({revision:0,digest:null});const next=administrationTemplate(p,{principal:'0x'+'1'.repeat(40),roleIds:['project.gov.moderator'],depth:0});parsePolicy(next);assert.equal(next.grants.length,p.grants.length+1);assert.deepEqual(next.grants.at(-1).resources.length,1);assert.equal(p.scopes.some(s=>s.id==='role-admin'),false);assert.throws(()=>administrationTemplate(p,{principal:'0x'+'1'.repeat(40),roleIds:['*'],depth:3}));
});
test('impact warns when catalog assignments would lack source enrollment',()=>{
 const p=buildBootstrapPolicy({revision:0,digest:null});const next=administrationTemplate(p,{principal:'0x'+'1'.repeat(40),roleIds:['project.gov.moderator'],depth:0});assert.deepEqual(policyImpact(p,next).missingSourceScopes,['gov']);
});
