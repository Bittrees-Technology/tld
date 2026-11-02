import test from 'node:test';import assert from 'node:assert/strict';import {hashTypedData,hashMessage} from 'viem';import {generateTypedData} from '@safe-global/protocol-kit';
import {transactionSchema,delegateTypedData,serviceTransactionData} from '../lib/safes.mjs';import {ROOT,initial} from '../lib/policy.mjs';
import {verifyExecution,governanceDigest} from '../lib/controller.mjs';
const zero='0x'+'0'.repeat(40),tx={to:ROOT,value:'0',data:'0x',operation:0,safeTxGas:'0',baseGas:'0',gasPrice:'0',gasToken:zero,refundReceiver:zero,nonce:3};
test('transaction validation rejects dangerous ambiguity and typed signatures bind every field',()=>{
 transactionSchema.parse(tx);for(const change of [{value:'-1'},{operation:2},{nonce:0.5},{data:'0x0'},{unexpected:true}])assert.throws(()=>transactionSchema.parse({...tx,...change}));
 const typed=t=>generateTypedData({safeAddress:ROOT,safeVersion:'1.4.1',chainId:1n,data:t});
 for(const change of [{value:'1'},{nonce:4},{to:zero},{data:'0xff'},{operation:1}])assert.notEqual(hashTypedData(typed(tx)),hashTypedData(typed({...tx,...change})));
 const msg=generateTypedData({safeAddress:ROOT,safeVersion:'1.4.1',chainId:1n,data:'sign-in'});assert.equal(msg.message.message,hashMessage('sign-in'));
});
test('delegate signatures bind address, hour and chain',()=>{const a=delegateTypedData(ROOT,100);assert.notEqual(hashTypedData(a),hashTypedData(delegateTypedData(zero,100)));assert.notEqual(hashTypedData(a),hashTypedData(delegateTypedData(ROOT,101)));assert.equal(a.domain.chainId,1)});
test('failed, unfinalized and wrong-receipt proposals cannot activate',async()=>{
 const hash='0x'+'1'.repeat(64),proposal={safe_tx_hash:hash,message:'approval'},client={getTransactionReceipt:async()=>({status:'reverted',transactionHash:hash})};
 await assert.rejects(()=>verifyExecution(proposal,hash,{client,verify:async()=>{}}),/failed/);
 client.getTransactionReceipt=async()=>({status:'success',transactionHash:hash,blockNumber:100n,blockHash:hash,logs:[]});client.getBlock=async()=>({number:99n,hash});
 await assert.rejects(()=>verifyExecution(proposal,hash,{client,verify:async()=>{}}),/not finalized/);
 client.getBlock=async()=>({number:110n,hash,transactions:[hash]});await assert.rejects(()=>verifyExecution(proposal,hash,{client,verify:async()=>{}}),/does not prove/);
});

test('workspace notes do not stale a governance approval, but permission changes do',()=>{const a=initial(),b=structuredClone(a);b.entries.push({text:'new note'});assert.equal(governanceDigest(a),governanceDigest(b));b.permissions[0].status='paused';assert.notEqual(governanceDigest(a),governanceDigest(b));});

test('Safe service numeric gas fields normalize without changing the signed transaction',()=>{
 const response={...tx,safeTxGas:0,baseGas:0,safe:ROOT,confirmations:[]};
 const clean=serviceTransactionData(response);
 const typed=data=>generateTypedData({safeAddress:ROOT,safeVersion:'1.4.1',chainId:1n,data});
 assert.equal(hashTypedData(typed(clean)),hashTypedData(typed(tx)));
 assert.equal(clean.safeTxGas,'0');assert.equal(clean.baseGas,'0');
 assert.equal(serviceTransactionData({...response,data:null}).data,'0x');
 assert.equal(serviceTransactionData({...response,gasPrice:'9007199254740993'}).gasPrice,'9007199254740993');
 for(const value of [-1,0.5,Number.MAX_SAFE_INTEGER+1,Infinity,NaN])assert.throws(()=>serviceTransactionData({...response,baseGas:value}),/invalid transaction number/);
 for(const change of [{baseGas:null},{gasPrice:'1e3'},{operation:2},{nonce:0.5},{data:'0x0'}])assert.throws(()=>serviceTransactionData({...response,...change}),/invalid transaction data/);
 assert.throws(()=>transactionSchema.parse({...tx,baseGas:0}));
});
