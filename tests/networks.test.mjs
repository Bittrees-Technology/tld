import test from 'node:test';
import assert from 'node:assert/strict';
import {NETWORKS,networkFor,safeUrl} from '../lib/networks.mjs';
import {withSafeNetwork,safeNetwork,networkService} from '../lib/safe-network.mjs';
import {projectSafeSchema} from '../lib/project-safe-config.mjs';
import {registeredSafes,withSafeRegistry,selectedSafe,delegateTypedData,policyTransaction} from '../lib/safes.mjs';
import {projectSafeDirectory} from '../lib/project-directory.mjs';
import {ROOT,initial,apply,decide} from '../lib/policy.mjs';
import {chainSnapshot} from '../lib/live.mjs';
import {safeDataKey} from '../src/safe-cache.mjs';
const address='0x'+'3'.repeat(40),action={type:'safe.register',project:'wallet',label:'Wallet',address,ens:null};
test('six networks are explicitly allowlisted; legacy registrations remain Ethereum',()=>{
 assert.deepEqual(NETWORKS.map(n=>n.id),[1,8453,4663,11155111,84532,46630]);
 assert.equal(projectSafeSchema.parse({project:'wallet',label:'Wallet',address}).chainId,1);
 assert.throws(()=>projectSafeSchema.parse({project:'wallet',label:'Wallet',address,chainId:10}));
 assert.throws(()=>networkFor(10));
 assert.notEqual(safeDataKey(address,'pending',0,1),safeDataKey(address,'pending',0,8453));
 assert.match(safeUrl(address,84532),/basesep:/);
});
test('same project and address on different networks are independent controller registrations',()=>{
 let state=initial();state=apply(state,action,ROOT,decide(state,ROOT),'1');
 state=apply(state,{...action,chainId:8453},ROOT,decide(state,ROOT),'2');
 assert.equal(state.projectSafes.length,2);
 assert.throws(()=>apply(state,{...action,chainId:8453},ROOT,decide(state,ROOT),'3'),/already registered/);
 assert.throws(()=>apply(state,{...action,chainId:4663},address,{manage:true},'4'),/Only the controller/);
 assert.equal(decide(state,address).read,false);
 const safes=registeredSafes(state);
 assert.equal(projectSafeDirectory(safes,8453).filter(p=>p.safe).length,1);
 assert.equal(projectSafeDirectory(safes,4663).filter(p=>p.safe).length,0);
 assert.equal(projectSafeDirectory(safes,1).find(p=>p.id==='gov').safe.name,'gov.bittrees.eth');
});
test('concurrent network scopes isolate registry lookup and delegation domains; controller remains mainnet',async()=>{
 const list=registeredSafes({projectSafes:[{...action,chainId:8453}]});
 await withSafeRegistry(list,()=>Promise.all([
  withSafeNetwork(8453,async()=>{await Promise.resolve();assert.equal((await selectedSafe(address)).chainId,8453);assert.equal(delegateTypedData(address).domain.chainId,8453);assert.match(networkService(),/\/base$/);await assert.rejects(policyTransaction('x'),/Ethereum mainnet/);await assert.rejects(selectedSafe(ROOT),/registered/)}),
  withSafeNetwork(46630,async()=>{await Promise.resolve();assert.equal(safeNetwork().id,46630);assert.equal(delegateTypedData(address).domain.chainId,46630);await assert.rejects(selectedSafe(address),/registered/)})
 ]));
 assert.equal(safeNetwork().id,1);assert.equal(delegateTypedData(address).domain.chainId,1);
});
test('chain snapshots reject a wrong RPC network',async()=>{
 const client={getChainId:async()=>1,getBlock:async()=>({number:3n,hash:'0x123',timestamp:BigInt(Math.floor(Date.now()/1000))})};
 await assert.rejects(chainSnapshot(client,8453),/does not match/);
 await chainSnapshot(client,1);
});
test('wallet signing and execution switch to the transaction network without broadcasting on a mismatch',async()=>{
 const {wallet,signTyped,sendExecution}=await import('../src/wallet.js');
 const prior=globalThis.window,requests=[];let chain='0x1';
 globalThis.window={ethereum:{request:async req=>{requests.push(req);if(req.method==='eth_requestAccounts')return [address];if(req.method==='eth_chainId')return chain;if(req.method==='wallet_switchEthereumChain'){chain=req.params[0].chainId;return null}if(req.method==='eth_signTypedData_v4')return 'signature';if(req.method==='eth_sendTransaction')return 'hash';throw Error('Unexpected request')}}};
 try{
  await signTyped({domain:{chainId:8453},types:{},message:{}},address);
  assert.equal(chain,'0x2105');
  await sendExecution({to:address,data:'0x',value:'0x0',chainId:'0xb626'},address);
  const sent=requests.find(r=>r.method==='eth_sendTransaction');assert.equal(sent.params[0].chainId,'0xb626');
  globalThis.window.ethereum.request=async req=>req.method==='eth_requestAccounts'?[address]:req.method==='eth_chainId'?'0x1':null;
  await assert.rejects(wallet(8453),/mismatch/);
 }finally{globalThis.window=prior}
});
