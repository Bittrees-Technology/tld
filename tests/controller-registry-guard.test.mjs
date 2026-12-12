import test from 'node:test';
import assert from 'node:assert/strict';
import {keccak256} from 'viem';
import {verifyControllerRegistry,verifyControllerPolicyRegistry,requireCompleteControllerContinuity} from '../lib/controller-registry-guard.mjs';
import {registryProjects,registryBindingStatus} from '../shared/registry-policy-binding.mjs';
import {policyDigest,policyMessage} from '../lib/shared-authority.mjs';
import {ROOT} from '../lib/policy.mjs';
import {activateController,validateSharedPolicy,prepareController,prepareProjectPackage,activatePackage,verifyCurrentControllerRegistry,synchronizeController,assertControllerTransactionCurrent} from '../lib/controller.mjs';
import {preparePackage} from '../lib/project-package.mjs';

const clock=Date.parse('2026-12-12T12:00:00Z'),hash='0x'+'b'.repeat(64);
function fixture(){
 const document={version:1,audience:'https://roles.bittrees.org',chainId:1,revision:33,previousDigest:'a'.repeat(64),issuedAt:'2026-12-12T11:00:00Z',expiresAt:'9999-12-31T23:59:59.999Z',nonce:'d'.repeat(64),scopes:[{id:'ecosystem.adega',domain:'adega.bittrees.eth',mode:'roles-authoritative'}],roles:[],grants:[],suspensions:[]};
 const digest=policyDigest(document),code='0x6000',implementation='0x'+'4'.repeat(40);
 const pins={address:'0x'+'3'.repeat(40),implementation,runtimeCodeHash:keccak256(code),implementationCodeHash:keccak256(code),proxyAdmin:'0x'+'6'.repeat(40),proxyAdminCodeHash:keccak256(code),deploymentBlock:1,enabledProjects:['adega','calendar']};
 const reads=[];
 const client={getChainId:async()=>1,getCode:async()=>code,getStorageAt:async({slot})=>'0x'+'0'.repeat(24)+(slot.startsWith('0xb531')?pins.proxyAdmin:implementation).slice(2),getBlock:async({blockTag,blockNumber})=>({number:blockNumber??(blockTag==='finalized'?90n:100n),hash,timestamp:BigInt(clock/1000)}),multicall:async request=>{reads.push(request);assert.equal(request.allowFailure,false);return [ROOT,'0x'+digest,18446744073709551615n,false,ROOT,...request.contracts.slice(5).map(()=>[hash,1n,true])];}};
 return {document,digest,pins,client,reads,now:()=>clock};
}

test('ordinary recorded nonce now requires both finalized and latest registry bindings without rewriting approval',async()=>{
 const f=fixture(),bytes=policyMessage(f.document),digest=f.digest;
 const proof=await verifyControllerPolicyRegistry(f.document,undefined,digest,f);
 assert.deepEqual(f.reads.map(r=>r.blockNumber),[90n,100n]);
 assert.deepEqual(proof.binding.projects,['adega','calendar']);assert.equal(proof.binding.grantsAuthority,false);
 assert.equal(policyMessage(f.document),bytes);assert.equal(policyDigest(f.document),digest);
});

test('registry guards deny digest/expiry/pause/disabled-project changes independently at either head',async()=>{
 for(const head of [90n,100n])for(const field of ['digest','expiry','paused','disabled']){
  const f=fixture(),read=f.client.multicall;
  f.client.multicall=async request=>{const values=await read(request);if(request.blockNumber===head){if(field==='digest')values[1]='0x'+'c'.repeat(64);if(field==='expiry')values[2]=1n;if(field==='paused')values[3]=true;if(field==='disabled')values[5][2]=false;}return values;};
  await assert.rejects(verifyControllerRegistry(f.document,f.digest,f),e=>e.status===409);
 }
});

test('unknown dependencies survive scope removal and fail closed; inventory never enrolls authority',async()=>{
 const f=fixture(),old={scopes:[{id:'ecosystem.unknown',mode:'observation-only'}]},next={scopes:[]};
 assert.deepEqual(registryProjects(old,next,['adega']),['adega','unknown']);
 assert.throws(()=>registryProjects(undefined,next,['adega']));
 await assert.rejects(verifyControllerRegistry({...f.document,scopes:old.scopes},policyDigest({...f.document,scopes:old.scopes}),{...f,candidate:next}),/unreviewed-project/);
 assert.equal(f.reads.length,0);
});

test('chain/code/root/implementation/anchor/freshness/source failures cannot yield a verified binding',async()=>{
 for(const mode of ['chain','code','implementation','root','admin-owner','admin-slot','admin-code','null-hash','predeployment','project-epoch','project-manifest','reorg','stale','slow','unavailable']){
  const f=fixture();
  if(mode==='chain')f.client.getChainId=async()=>8453;
  if(mode==='code')f.client.getCode=async()=>'0x6001';
  if(mode==='implementation')f.client.getStorageAt=async()=>'0x'+'0'.repeat(64);
  if(mode==='root'){const read=f.client.multicall;f.client.multicall=async r=>{const v=await read(r);v[0]=f.pins.address;return v;};}
  if(mode==='admin-owner'){const read=f.client.multicall;f.client.multicall=async r=>{const v=await read(r);v[4]=f.pins.address;return v;};}
  if(mode==='admin-slot'){const read=f.client.getStorageAt;f.client.getStorageAt=async r=>r.slot.startsWith('0xb531')?'0x'+'0'.repeat(64):read(r);}
  if(mode==='admin-code'){const read=f.client.getCode;f.client.getCode=async r=>r.address===f.pins.proxyAdmin?'0x6001':read(r);}
  if(mode==='null-hash'){const read=f.client.getBlock;f.client.getBlock=async r=>({...await read(r),hash:null});}
  if(mode==='predeployment')f.pins.deploymentBlock=91;
  if(mode==='project-epoch'||mode==='project-manifest'){const read=f.client.multicall;f.client.multicall=async r=>{const v=await read(r);if(r.blockNumber===100n)v[5][mode==='project-epoch'?1:0]=mode==='project-epoch'?2n:'0x'+'f'.repeat(64);return v;};}
  if(mode==='reorg'){const read=f.client.getBlock;f.client.getBlock=async r=>({...await read(r),...(r.blockNumber?{hash:'0x'+'e'.repeat(64)}:{})});}
  if(mode==='stale'){const read=f.client.getBlock;f.client.getBlock=async r=>({...await read(r),timestamp:0n});}
  if(mode==='slow'){let n=0;f.now=()=>clock+(++n>2?9000:0);}
  if(mode==='unavailable')f.client.multicall=async()=>{throw Error('offline');};
  await assert.rejects(verifyControllerRegistry(f.document,f.digest,f));
 }
});

test('new digest approvals reject ordinary, V1 and CD-specific V2 continuity; no manifest is invented',()=>{
 for(const input of [undefined,{version:1},{version:2},{version:3,complete:true}])assert.throws(()=>requireCompleteControllerContinuity({},fixture().document,input),e=>e.status===409&&/complete registry continuity/.test(e.message));
});

test('real new-policy validation fails closed before draft writes or chain calls',async()=>{
 const f=fixture(),next={...f.document,revision:34,previousDigest:f.digest},queries=[];
 const sql=async parts=>{const q=parts.join('?');queries.push(q);assert.match(q,/^SELECT /);return q.includes('SELECT revision,digest')?[{revision:33,digest:f.digest}]:[{document:f.document}];};
 await assert.rejects(validateSharedPolicy(sql,next),/complete registry continuity/);
 assert.ok(queries.length>0);
});

test('new-policy activation cannot advance a head, while recorded current approval recheck still reaches mandatory binding',async()=>{
 const f=fixture(),next={...f.document,revision:34,previousDigest:f.digest};
 let proposal={id:'fixture',status:'prepared',payload:{kind:'shared-policy',document:next},digest:policyDigest(next),message:policyMessage(next)},checks=0,writes=0;
 const sql=async parts=>{const q=parts.join('?');if(!q.startsWith('SELECT ')){writes++;throw Error('Unexpected write');}if(q.includes('SELECT * FROM tld_proposals'))return [proposal];if(q.includes('SELECT revision,digest'))return [{revision:33,digest:f.digest}];if(q.includes('SELECT revision,document'))return [{revision:0,document:{}}];return [{document:f.document}];};
 const verify=async()=>({transactionHash:'0x'+'7'.repeat(64)});
 await assert.rejects(activateController(sql,'fixture','0x'+'7'.repeat(64),{verify}),/complete registry continuity/);assert.equal(writes,0);
 proposal={...proposal,status:'activated',payload:{kind:'shared-policy',document:f.document},digest:f.digest,message:policyMessage(f.document),proof:await verify()};
 const result=await activateController(sql,'fixture',proposal.proof.transactionHash,{verify,verifyRegistry:async(p,t,d)=>{checks++;return verifyControllerPolicyRegistry(p,t,d,f);}});
 assert.equal(checks,1);assert.equal(result.verified,true);assert.equal(writes,0);
});

test('shared comparison diagnostics are strict and cannot grant source permissions',()=>{
 const input={policyDigest:'a'.repeat(64),digest:'0x'+'a'.repeat(64),expectedExpiry:18446744073709551615n,expiry:18446744073709551615n,paused:false,enabled:true,now:clock};
 assert.equal(registryBindingStatus(input),'current');assert.equal(registryBindingStatus({...input,digest:undefined}),'unavailable');assert.equal(registryBindingStatus({...input,expiry:0n,expectedExpiry:0n}),'policy-expired');
});

test('project-package policy preparation is held before root/RPC/simulation or proposal persistence',async()=>{
 const input={project:'calendar',label:'Calendar',ens:'calendar.bittrees.eth',address:'0x'+'5'.repeat(40),document:fixture().document};
 await assert.rejects(preparePackage(assert.fail,input,ROOT,{}, {verifyRoot:assert.fail}),/complete registry continuity/);
});

test('workspace controller and project preparation retain authorization and mandatory current-binding checks',async()=>{
 const f=fixture(),expiry=f.document.expiresAt,actor='0x'+'5'.repeat(40);
 const document={...f.document,scopes:[{id:'tld',domain:'bittrees.eth',mode:'roles-authoritative'}],roles:[{id:'preparer',scope:'tld',authentication:'wallet',actions:['tld.proposal.prepare']}],grants:[{id:'fixture',role:'preparer',principal:actor,resources:['workspace','project:calendar'],expiresAt:expiry}]};
 const sql=async parts=>{const q=parts.join('?');assert.match(q,/^SELECT /);return [{document}];};
 const deny=async()=>{throw Object.assign(Error('Registry mismatch'),{status:409});};
 await assert.rejects(prepareController(sql,{kind:'workspace-action',action:{type:'role.create',name:'Fixture',permissions:[]}},actor,{},{verify:async()=>{},verifyCurrent:deny,transaction:assert.fail}),/Registry mismatch/);
 await assert.rejects(prepareProjectPackage(sql,{project:'calendar'},actor,{},{verifyCurrent:deny,prepare:assert.fail}),/Registry mismatch/);
 await assert.rejects(activatePackage(assert.fail,{payload:{kind:'project-package'}},{},{verifyCurrent:deny,verifyState:assert.fail}),/Registry mismatch/);
});

test('changing the database head during a registry observation invalidates the result',async()=>{
 const f=fixture();let reads=0;
 const sql=async parts=>parts.join('?').includes('SELECT revision,digest')?[{revision:33,digest:++reads>1?'changed':f.digest}]:[{document:f.document}];
 await assert.rejects(verifyCurrentControllerRegistry(sql,{verify:async()=>({grantsAuthority:false})}),/changed during registry verification/);
});

test('sync and linked Root signing checks cannot bypass the default continuity gate',async()=>{
 const f=fixture(),doc={...f.document,revision:34,previousDigest:f.digest},proposal={id:'fixture',status:'prepared',payload:{kind:'shared-policy',document:doc},safe_tx_hash:hash};
 const sql=async parts=>{const q=parts.join('?');assert.match(q,/^SELECT /);if(q.includes('SELECT revision,digest'))return [{revision:33,digest:f.digest}];if(q.includes('SELECT revision,document'))return [{revision:0,document:{}}];return [proposal];};
 const result=await synchronizeController(sql);
 assert.equal(result.checked,1);assert.match(result.outcomes[0].reason,/complete registry continuity/);
 await assert.rejects(assertControllerTransactionCurrent(sql,hash),/complete registry continuity/);
});

test('provider status errors are redacted before API/MCP can expose RPC credentials',async()=>{
 const f=fixture();f.client.getChainId=async()=>{throw Object.assign(Error('https://rpc.example/private-secret-key'),{status:429});};
 await assert.rejects(verifyControllerRegistry(f.document,f.digest,f),error=>error.status===503&&!error.message.includes('private-secret-key')&&!error.message.includes('rpc.example'));
});
