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

test('impact ignores database object key order but detects permission changes',()=>{
 const grant={id:'retained',principal:'0x'+'1'.repeat(40),role:'viewer',resources:['directory'],expiresAt:expiry};
 const reordered={expiresAt:expiry,resources:['directory'],role:'viewer',principal:grant.principal,id:grant.id};
 const current={grants:[reordered]},next={expiresAt:expiry,grants:[grant]};
 assert.equal(policyImpact(current,next,{},now).grants[0].change,'unchanged');
 assert.equal(policyImpact(current,{...next,grants:[{...grant,resources:['private']}]},{},now).grants[0].change,'changed');
 assert.equal(policyImpact(current,next,{},now).safeApprovalRequired,true);
});

import approvedV3 from '../shared/role-catalog-policy-v3.json' with {type:'json'};
import approvedV4 from '../shared/role-catalog-policy-v4.json' with {type:'json'};
import {boundaryKey,roleCatalog} from '../lib/role-catalog.mjs';
import {canonical} from '../shared/signed-action.mjs';
import {createHash} from 'node:crypto';
test('Agent and Verse catalog updates preserve every prior approved boundary',()=>{
 const hash=x=>createHash('sha256').update(canonical(x)).digest('hex');
 for(const r of approvedV4.roles){const boundary={roleId:r.id,scope:r.scope,resource:r.permissions[0]?.resource||'membership'};
 const catalog=approvedV3.roles.some(old=>old.id===r.id)?hash(approvedV3):hash(approvedV4);
 assert.equal(boundaryKey(boundary),'role-admin:v1:'+hash({catalog,...boundary}));}
 for(const app of ['agent','verse'])assert.ok(roleCatalog.roles.some(r=>r.id===`ecosystem.${app}.operations-viewer`));
});
