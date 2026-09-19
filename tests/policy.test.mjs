import test from 'node:test';
import assert from 'node:assert/strict';
import {initial,decide,apply,ROOT} from '../lib/policy.mjs';
import {memberships} from '../lib/membership.mjs';
const alice='0x'+'a'.repeat(40),bob='0x'+'b'.repeat(40),root=decide(initial(),ROOT);
const act=(s,a,p=ROOT)=>apply(s,a,p,decide(s,p),crypto.randomUUID());
test('outsiders denied and inherited members read/write without privilege escalation',()=>{
 const s=initial();assert.equal(decide(s,alice).read,false);
 const m=decide(s,alice,[{role:'signer'}]);assert.equal(m.read,true);assert.equal(m.write,true);assert.equal(m.manage,false);
 assert.throws(()=>apply(s,{type:'grant.create',principal:alice,role:'superadmin'},alice,m,'id'),/Superadmin/);
 assert.equal(apply(s,{type:'entry.create',text:'Hello'},alice,m,'id').entries[0].actor,alice);
});
test('controller creates superadmin who can delegate; paused and revoked grants lose power',()=>{
 let s=act(initial(),{type:'grant.create',principal:alice,role:'superadmin'});
 assert.equal(decide(s,alice).manage,true);
 s=act(s,{type:'grant.create',principal:bob,role:'admin'},alice);assert.equal(decide(s,bob).write,true);assert.equal(decide(s,bob).manage,false);
 s=act(s,{type:'status',kind:'grants',id:s.grants[0].id,status:'paused'});assert.equal(decide(s,alice).manage,false);
 s=act(s,{type:'status',kind:'grants',id:s.grants[0].id,status:'active'});assert.equal(decide(s,alice).manage,true);
 s=act(s,{type:'status',kind:'grants',id:s.grants[0].id,status:'revoked'});assert.equal(decide(s,alice).manage,false);
 assert.throws(()=>act(s,{type:'status',kind:'grants',id:s.grants[0].id,status:'active'}),/permanent/);
});
test('role and permission state gates access and controller remains recoverable',()=>{
 let s=act(initial(),{type:'grant.create',principal:alice,role:'admin'});
 s=act(s,{type:'status',kind:'roles',id:'admin',status:'paused'});assert.equal(decide(s,alice).read,false);
 s=act(s,{type:'status',kind:'roles',id:'admin',status:'active'});
 s=act(s,{type:'status',kind:'permissions',id:'site.write',status:'paused'});assert.equal(decide(s,alice).write,false);assert.equal(decide(s,alice).read,true);
 assert.equal(decide(s,ROOT).write,true);
 assert.throws(()=>act(s,{type:'access',principal:ROOT,status:'revoked'}),/Controller/);
 assert.throws(()=>act(s,{type:'status',kind:'roles',id:'superadmin',status:'paused'}),/protected/);
});
test('direct restrictions override inheritance and administrative assignments',()=>{
 let s=act(initial(),{type:'grant.create',principal:alice,role:'superadmin'});
 s=act(s,{type:'access',principal:alice,status:'paused'});assert.equal(decide(s,alice,[{role:'signer'}]).read,false);
 s=act(s,{type:'access',principal:alice,status:'active'});assert.equal(decide(s,alice).manage,true);
 s=act(s,{type:'access',principal:alice,status:'revoked'});assert.equal(decide(s,alice).read,false);
 assert.throws(()=>act(s,{type:'access',principal:alice,status:'active'}),/cannot be resumed/);
});
test('permissions cannot fabricate superadmin and invalid fields fail',()=>{
 assert.throws(()=>act(initial(),{type:'role.create',id:'evil',name:'Evil',permissions:['roles.manage']}),/Unknown/);
 assert.throws(()=>act(initial(),{type:'permission.create',id:'roles.manage',name:'Management'}),/reserved/);
 assert.throws(()=>act(initial(),{type:'grant.create',principal:'alice.eth',role:'admin'}));
});
test('proposer expiry is checked even inside cache lifetime',()=>{
 const sources=[{name:'gov.bittrees.eth',owners:[],proposers:[{address:alice,expiresAt:new Date(10000).toISOString()}]}];
 assert.equal(memberships(alice,sources,9999).length,1);assert.equal(memberships(alice,sources,10000).length,0);
});
