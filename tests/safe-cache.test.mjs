import test from 'node:test';import assert from 'node:assert/strict';
import {createSafeCache,safeDataKey,transactionStatus} from '../src/safe-cache.mjs';
import {receiptStatus} from '../lib/safes.mjs';import {encodeEventTopics,encodeAbiParameters,parseAbi} from 'viem';
test('pages reuse fresh data, deduplicate refreshes, expire and invalidate after writes',async()=>{
 let clock=0,calls=0;const cache=createSafeCache({now:()=>clock});const fetcher=async()=>({value:++calls});
 await Promise.all([cache.read('a',fetcher),cache.read('a',fetcher)]);assert.equal(calls,1);
 assert.equal((await cache.read('a',fetcher)).value,1);
 clock=16000;assert.equal(cache.peek('a').value,1);assert.equal((await cache.read('a',fetcher)).value,2);
 await assert.rejects(cache.read('a',async()=>{throw Error('offline')},{force:true}));assert.equal(cache.peek('a').value,2);
 cache.clear();assert.equal(cache.peek('a'),null);await cache.read('a',fetcher);assert.equal(calls,3);
 clock=400000;assert.equal(cache.peek('a'),null);
 assert.equal(safeDataKey('x','members',0),safeDataKey('x','pending',0));assert.notEqual(safeDataKey('x','history',0),safeDataKey('x','pending',0));
});
test('invalidated in-flight data cannot repopulate cache',async()=>{
 const cache=createSafeCache();let resolve;const pending=cache.read('a',()=>new Promise(r=>resolve=r));await Promise.resolve();cache.clear();resolve({old:true});await pending;assert.equal(cache.peek('a'),null);
});
test('signature completion is never described as execution',()=>{
 assert.match(transactionStatus({confirmations:[{}]},1),/not yet sent/);
 assert.match(transactionStatus({confirmations:[]},1),/Awaiting signatures/);
 assert.equal(transactionStatus({isExecuted:true,isSuccessful:false},1),'Execution failed');
});
test('receipt status requires the matching Safe event, not just a successful Ethereum receipt',()=>{
 const safe='0x'+'1'.repeat(40),hash='0x'+'2'.repeat(64),abi=parseAbi(['event ExecutionSuccess(bytes32 txHash,uint256 payment)','event ExecutionFailure(bytes32 txHash,uint256 payment)']);
 const log=name=>({address:safe,topics:encodeEventTopics({abi,eventName:name}),data:encodeAbiParameters([{type:'bytes32'},{type:'uint256'}],[hash,0n])});
 assert.equal(receiptStatus({to:safe,status:'success',logs:[log('ExecutionSuccess')]},safe,hash),'success');
 assert.equal(receiptStatus({to:safe,status:'success',logs:[log('ExecutionFailure')]},safe,hash),'failed');
 assert.throws(()=>receiptStatus({to:safe,status:'success',logs:[]},safe,hash),/does not contain/);
 assert.throws(()=>receiptStatus({to:safe,status:'success',logs:[log('ExecutionSuccess')]},safe,'0x'+'3'.repeat(64)),/does not contain/);
});
