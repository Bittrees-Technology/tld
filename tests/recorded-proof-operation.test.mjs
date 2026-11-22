import test from 'node:test';
import assert from 'node:assert/strict';
import {parseAbi} from 'viem';
import {createRecordedProofOperation} from '../lib/recorded-proof-operation.mjs';
const a='0x'+'1'.repeat(40),h=n=>'0x'+n.repeat(64),abi=parseAbi(['function value() view returns(uint256)']);
function fixture(){
 let hash=h('a'),healthy=true;const calls=[];
 const transport={assertHealthy(){if(!healthy)throw Error('Expired source');},close(){healthy=false;},client:{request:async q=>{
  calls.push(q);
  if(q.method==='eth_getBlockByNumber')return {number:'0x1',hash,timestamp:'0x1',transactions:[]};
  return q.method==='eth_call'?'0x'+'0'.repeat(63)+'1':'0x6000';
 }}};
 return {op:createRecordedProofOperation(transport),calls,setHash:v=>hash=v,expire:()=>{healthy=false;}};
}
test('operation shares RAW exact-block values across ABI metadata, preserves every fresh boundary read',async()=>{
 const f=fixture();try {
  await f.op.client.getBlock({blockTag:'latest'});
  const read=()=>f.op.client.readContract({address:a,abi,functionName:'value',blockNumber:1n});
  assert.equal(await read(),1n);assert.equal(await read(),1n);
  const bytes=await f.op.client.readContract({address:a,abi:parseAbi(['function value() view returns(bytes32)']),functionName:'value',blockNumber:1n});
  assert.equal(bytes,'0x'+'0'.repeat(63)+'1');
  await f.op.client.request({method:'eth_call',params:[{data:'0x3fa4f245',to:a.toUpperCase().replace('0X','0x')},'0x1']});
  assert.equal(f.calls.filter(q=>q.method==='eth_call').length,1);
  await f.op.client.getBlock({blockTag:'latest'});await f.op.client.getBlock({blockNumber:1n});
  await f.op.client.request({method:'eth_getTransactionReceipt',params:[h('b')]});
  await f.op.client.request({method:'eth_getTransactionReceipt',params:[h('b')]});
  await f.op.client.request({method:'eth_getTransactionByHash',params:[h('b')]});
  await f.op.client.request({method:'eth_getTransactionByHash',params:[h('b')]});
  assert.equal(f.calls.filter(q=>q.method==='eth_getBlockByNumber').length,3);
  assert.equal(f.calls.filter(q=>q.method==='eth_getTransactionReceipt').length,2);
  assert.equal(f.calls.filter(q=>q.method==='eth_getTransactionByHash').length,2);
 }finally{f.op.close();}
});
test('changed freshly observed block hash invalidates state cache; unhealthy hits deny',async()=>{
 const f=fixture();try {
  await f.op.client.getBlock({blockNumber:1n});await f.op.client.getCode({address:a,blockNumber:1n});
  await f.op.client.getCode({address:a,blockNumber:1n});assert.equal(f.calls.filter(q=>q.method==='eth_getCode').length,1);
  f.setHash(h('b'));await f.op.client.getBlock({blockNumber:1n});await f.op.client.getCode({address:a,blockNumber:1n});
  assert.equal(f.calls.filter(q=>q.method==='eth_getCode').length,2);
  f.expire();await assert.rejects(()=>f.op.client.getCode({address:a,blockNumber:1n}),/Expired source/);
 }finally{f.op.close();}
});
test('unknown blocks, dynamic state, state overrides and separate operations never reuse values',async()=>{
 const f=fixture();try {
  for(let i=0;i<2;i++)await f.op.client.getCode({address:a,blockNumber:2n});
  await f.op.client.getBlock({blockNumber:1n});
  for(let i=0;i<2;i++)await f.op.client.request({method:'eth_call',params:[{to:a,data:'0x3fa4f245'},'0x1',{}]});
  for(let i=0;i<2;i++)await f.op.client.getCode({address:a,blockTag:'latest'});
  assert.equal(f.calls.filter(q=>q.method==='eth_call').length,2);assert.equal(f.calls.filter(q=>q.method==='eth_getCode').length,4);
 }finally{f.op.close();}
});


test('operation cache has independent entry/byte hard stops and rejects closed hits',async()=>{
 const a1=fixture();try {
  const source={client:{request:async q=>q.method==='eth_getBlockByNumber'?{number:'0x1',hash:h('a'),timestamp:'0x1',transactions:[]}:'0x6000'},assertHealthy(){},close(){}};
  const entries=createRecordedProofOperation(source,{maxEntries:1});
  await entries.client.getBlock({blockNumber:1n});await entries.client.getCode({address:a,blockNumber:1n});
  await assert.rejects(()=>entries.client.getCode({address:'0x'+'2'.repeat(40),blockNumber:1n}),/capacity/);entries.close();
  await assert.rejects(()=>entries.client.getCode({address:a,blockNumber:1n}),/closed/);
  const bytes=createRecordedProofOperation(source,{maxBytes:1});await bytes.client.getBlock({blockNumber:1n});
  await assert.rejects(()=>bytes.client.getCode({address:a,blockNumber:1n}),/capacity/);assert.equal(bytes.cacheUsage().bytes,0);bytes.close();
 }finally{a1.op.close();}
});


test('an unavailable canonical observation discards previous operation anchors',async()=>{
 let available=true,calls=0;
 const op=createRecordedProofOperation({assertHealthy(){},close(){},client:{request:async q=>{
  if(q.method==='eth_getBlockByNumber')return available?{number:'0x1',hash:h('a'),timestamp:'0x1',transactions:[]}:null;
  calls++;return '0x6000';
 }}});
 try {
  await op.client.getBlock({blockNumber:1n});await op.client.getCode({address:a,blockNumber:1n});
  available=false;await assert.rejects(()=>op.client.getBlock({blockTag:'latest'}));
  await op.client.getCode({address:a,blockNumber:1n});await op.client.getCode({address:a,blockNumber:1n});
  assert.equal(calls,3);assert.equal(op.cacheUsage().entries,0);
 }finally{op.close();}
});
