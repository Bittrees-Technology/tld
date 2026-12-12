import {registryFixture} from './helpers/controller-registry-fixture.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {parsePolicy,policyDigest,policyMessage,decide} from '../lib/shared-authority.mjs';
import {policyImpact} from '../lib/policy-lifecycle.mjs';
import {validateSharedPolicy,activateController,defaultPolicy} from '../lib/controller.mjs';
import {buildBootstrapPolicy} from '../lib/bootstrap-policy.mjs';
const now=Date.now(),feature={version:1,enabled:true,source:'workflow.bittrees.org',projects:['news'],actions:['create','manage','execute'],adapters:['human','roles-health'],ownerOnly:true,grantsSourceAuthority:false,schedulesAllowed:false};
const base={version:1,audience:'https://roles.bittrees.org',chainId:1,revision:1,previousDigest:null,issuedAt:new Date(now).toISOString(),expiresAt:'9999-12-31T23:59:59.999Z',nonce:'a'.repeat(64),scopes:[{id:'workflow',domain:'workflow.bittrees.eth',mode:'roles-authoritative'},{id:'ecosystem.news',domain:'news.bittrees.eth',mode:'roles-authoritative'}],roles:[],grants:[],suspensions:[]};
const enabled=()=>({...structuredClone(base),personalWorkflows:structuredClone(feature)});
test('optional personal workflow policy preserves legacy bytes and commits all new fields',()=>{
 assert.deepEqual(parsePolicy(base,now),base);assert.equal(Object.hasOwn(parsePolicy(base,now),'personalWorkflows'),false);
 const p=parsePolicy(enabled(),now);assert.deepEqual(p.personalWorkflows,feature);assert.deepEqual(JSON.parse(JSON.stringify(p)),p);
 assert.notEqual(policyDigest(p),policyDigest(base));
 const canonical=x=>x===null||typeof x!=='object'?JSON.stringify(x):Array.isArray(x)?'['+x.map(canonical).join(',')+']':'{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canonical(x[k])).join(',')+'}';
 assert.equal(policyMessage(p),'Bittrees Roles policy approval v1\n'+canonical(p));
 assert.equal(policyDigest(base),createHash('sha256').update('Bittrees Roles policy approval v1\n'+canonical(base)).digest('hex'));
 assert.equal(decide(p,{principal:'0x'+'1'.repeat(40),scope:'workflow',action:'create',resource:'registry'},now).allowed,false);
});
test('exact Roles shape rejects broader authority, adapters, schedules and unknown fields',()=>{
 for(const patch of [{version:2},{enabled:false},{source:'roles.bittrees.org'},{projects:[]},{projects:['news','news']},{projects:['News']},{projects:['news', 'roles']},{projects:Array(101).fill('news')},{actions:['create','execute','manage']},{actions:['create','manage','execute','source.execute']},{adapters:['human','roles-health','http']},{adapters:['roles-health','human']},{ownerOnly:false},{grantsSourceAuthority:true},{schedulesAllowed:true},{ownership:'shared'},{nativeAi:true}])assert.throws(()=>parsePolicy({...enabled(),personalWorkflows:{...feature,...patch}},now));
 for(const missing of Object.keys(feature)){const p=enabled();delete p.personalWorkflows[missing];assert.throws(()=>parsePolicy(p,now));}
 for(const scope of ['workflow','ecosystem.news'])for(const mode of ['observation-only','project-authoritative',null]){const p=enabled();p.scopes=mode?p.scopes.map(s=>s.id===scope?{...s,mode}:s):p.scopes.filter(s=>s.id!==scope);assert.throws(()=>parsePolicy(p,now),/enrolled project scopes/);}
 assert.throws(()=>parsePolicy({...enabled(),extra:true},now));
});
test('impact shows exact capability addition, retention, edits and removal separately from grants',()=>{
 assert.equal(policyImpact(base,enabled(),{},now).personalWorkflows.change,'added');
 assert.deepEqual(policyImpact(base,enabled(),{},now).personalWorkflows.next,feature);
 assert.equal(policyImpact(enabled(),enabled(),{},now).personalWorkflows.change,'unchanged');
 assert.equal(policyImpact(enabled(),base,{},now).personalWorkflows.change,'removed');
 assert.equal(policyImpact(enabled(),{...enabled(),personalWorkflows:{...feature,projects:['news','roles']}},{},now).personalWorkflows.change,'changed');
 assert.deepEqual(policyImpact(base,enabled(),{},now).grants,[]);
});
test('controller review, default drafts and activation storage retain the exact optional policy',async()=>{
 const document={...enabled(),revision:2,previousDigest:policyDigest(base)},digest=policyDigest(document);
 const proposal={id:'synthetic',status:'prepared',payload:{kind:'shared-policy',document},message:policyMessage(document)};let writes=0,stored;
 const sql=async(parts,...values)=>{const q=parts.join('?');
  if(q.includes('SELECT * FROM tld_proposals'))return [proposal];
  if(q.includes('SELECT revision,digest'))return [{revision:1,digest:policyDigest(base)}];
  if(q.includes('SELECT revision,document'))return [{revision:1,document:{}}];
  if(q.includes('SELECT p.document,p.digest'))return [{document:base,digest:policyDigest(base)}];
  if(q.includes('roles_administration'))return [{document:{}}];
  if(q.includes('WITH advanced')){writes++;stored=values.map(v=>{try{return typeof v==='string'?JSON.parse(v):null}catch{return null}}).find(v=>v?.personalWorkflows);return [{revision:2}];}
  throw Error('Unexpected SQL');};
 const reviewed=await validateSharedPolicy(sql,document,undefined,registryFixture);assert.equal(reviewed.digest,digest);assert.deepEqual(reviewed.document,document);assert.equal(writes,0);
 await activateController(sql,'synthetic','0x'+'8'.repeat(64),{...registryFixture,verify:async()=>({transactionHash:'synthetic-proof'}),verifyRegistry:async()=>null});assert.equal(writes,1);assert.deepEqual(stored,document);
 proposal.message+='tampered';await assert.rejects(()=>activateController(sql,'synthetic','0x'+'8'.repeat(64),{...registryFixture,verify:async()=>({}),verifyRegistry:async()=>null}),/Stored policy mismatch/);assert.equal(writes,1);
 const draft=await defaultPolicy(async parts=>parts.join('?').includes('SELECT revision,digest')?[{revision:2,digest}]:[{document,digest}]);assert.deepEqual(draft.personalWorkflows,feature);
 const bootstrap=buildBootstrapPolicy({revision:2,digest,document},[],now);assert.deepEqual(bootstrap.personalWorkflows,feature);
});

test('native role providers are explicit, scoped and optional without changing old approval bytes',async()=>{
 const old=enabled(),oldBytes=policyMessage(old),oldDigest=policyDigest(old),parsed=parsePolicy(old,now);
 assert.equal(Object.hasOwn(parsed.personalWorkflows,'nativeRoleProjects'),false);assert.equal(policyMessage(parsed),oldBytes);assert.equal(policyDigest(parsed),oldDigest);
 const p=enabled();p.personalWorkflows.projects.push('crm','autonote');
 p.scopes.push(...['crm','autonote'].map(project=>({id:'ecosystem.'+project,domain:project+'.bittrees.eth',mode:'roles-authoritative'})));
 assert.equal(Object.hasOwn(parsePolicy(p,now).personalWorkflows,'nativeRoleProjects'),false,'Enrolled projects never auto-enable native providers');
 for(const providers of [[],['crm'],['autonote'],['crm','autonote']]){
  const draft={...p,personalWorkflows:{...p.personalWorkflows,nativeRoleProjects:providers}},checked=parsePolicy(draft,now);
  assert.deepEqual(checked,draft);assert.notEqual(policyDigest(checked),policyDigest(p));
  const next=await defaultPolicy(async parts=>parts.join('?').includes('SELECT revision,digest')?[{revision:p.revision,digest:policyDigest(checked)}]:[{document:checked,digest:policyDigest(checked)}]);
  assert.deepEqual(next.personalWorkflows.nativeRoleProjects,providers);
 }
 for(const providers of [['crm','crm'],['news'],['CRM'],['crm','autonote','crm'],null,'crm'])assert.throws(()=>parsePolicy({...p,personalWorkflows:{...p.personalWorkflows,nativeRoleProjects:providers}},now));
 assert.throws(()=>parsePolicy({...old,personalWorkflows:{...old.personalWorkflows,nativeRoleProjects:['crm']}},now),/enrolled project scopes/,'Native provider must be a subset of reviewed personal workflow projects');
 for(const mode of [null,'observation-only','project-authoritative']){const q=structuredClone(p);q.personalWorkflows.nativeRoleProjects=['crm'];q.scopes=mode?q.scopes.map(s=>s.id==='ecosystem.crm'?{...s,mode}:s):q.scopes.filter(s=>s.id!=='ecosystem.crm');assert.throws(()=>parsePolicy(q,now),/enrolled project scopes/);}
 assert.equal(decide({...p,personalWorkflows:{...p.personalWorkflows,nativeRoleProjects:['crm']}},{principal:'0x'+'1'.repeat(40),scope:'workflow',action:'create',resource:'registry'},now).allowed,false);
});
