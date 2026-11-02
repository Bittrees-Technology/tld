import test from 'node:test';import assert from 'node:assert/strict';
import {encodeEventTopics,encodeAbiParameters,parseAbi} from 'viem';
import {controllerReceipt} from '../lib/controller-receipt.mjs';
import {verifyExecution} from '../lib/controller.mjs';import {ROOT} from '../lib/policy.mjs';
const hash='0x'+'1'.repeat(64),blockHash='0x'+'2'.repeat(64),safeHash='0x'+'3'.repeat(64);
const receipt=()=>({transactionHash:hash,status:'success',blockNumber:100n,blockHash,logs:[{address:ROOT,topics:encodeEventTopics({abi:parseAbi(['event ExecutionSuccess(bytes32 indexed txHash,uint256 payment)']),eventName:'ExecutionSuccess',args:{txHash:safeHash}}),data:encodeAbiParameters([{type:'uint256'}],[0n])}]});
test('missing primary index uses one public fallback and does not hide a mismatched receipt',async()=>{
 let fallbackCalls=0;const fallback={getTransactionReceipt:async args=>{fallbackCalls++;assert.equal(args.hash,hash);return receipt();}};
 const client={getTransactionReceipt:async()=>{throw Error('Missing index');}};
 assert.equal((await controllerReceipt(hash,client,{fallback})).transactionHash,hash);assert.equal(fallbackCalls,1);
 client.getTransactionReceipt=async()=>({...receipt(),transactionHash:safeHash});
 await assert.rejects(()=>controllerReceipt(hash,client,{fallback}),e=>e.status===409);assert.equal(fallbackCalls,1);
 client.getTransactionReceipt=async()=>receipt();await controllerReceipt(hash,client,{fallback});assert.equal(fallbackCalls,1);
});
test('both unavailable indexes produce a bounded actionable error without exposing provider details',async()=>{
 const client={getTransactionReceipt:async()=>{throw Error('secret provider details');}};
 await assert.rejects(()=>controllerReceipt(hash,client,{fallback:client}),e=>e.status===503&&e.code==='CONTROLLER_RECEIPT_UNAVAILABLE'&&!e.message.includes('secret'));
});
test('historical fallback still requires canonical finality, matching Safe event and exact wallet approval',async()=>{
 let current=receipt(),signature='0x1626ba7e',final=110n,canonical=blockHash,transactions=[hash];
 const client={getTransactionReceipt:async()=>{throw Error('Index missing');},getBlock:async args=>args.blockTag?{number:final}:{hash:canonical,transactions},readContract:async()=>signature};
 const options={client,verify:async()=>{},receiptFallback:{getTransactionReceipt:async()=>current}},proposal={safe_tx_hash:safeHash,message:'exact approval'};
 assert.equal((await verifyExecution(proposal,hash,options)).blockHash,blockHash);
 for(const mode of ['failed','not-final','reorg','forged-transaction','wrong-event','wrong-message']){
  current=receipt();signature='0x1626ba7e';final=110n;canonical=blockHash;transactions=[hash];
  if(mode==='failed')current.status='reverted';if(mode==='not-final')final=99n;if(mode==='reorg')canonical=hash;if(mode==='wrong-event')current.logs=[];if(mode==='wrong-message')signature='0xffffffff';
  if(mode==='forged-transaction')transactions=[safeHash];
  await assert.rejects(()=>verifyExecution(proposal,hash,options));
 }
});
