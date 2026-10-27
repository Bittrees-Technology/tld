import test from 'node:test';import assert from 'node:assert/strict';
import {parseBatch,buildCallBatch,simulateCallBatch} from '../lib/safe-batch.mjs';
const call={to:'0x'+'11'.repeat(20),value:'0',data:'0x12345678'},calls=[call,{...call,to:'0x'+'22'.repeat(20)}];
test('ordered call batches use the SDK call-only path and preserve nonce and values',async()=>{
 let input;const kit={createTransaction:async x=>(input=x,{data:'result'})};const result=await buildCallBatch(kit,calls,57);
 assert.equal(input.onlyCalls,true);assert.equal(input.options.nonce,57);assert.deepEqual(input.transactions,calls.map(c=>({...c,operation:0})));assert.equal(result.tx.data,'result');
});
test('reject delegate calls, malformed values, unknown fields and excessive batch data',()=>{
 for(const bad of [[],[call],Array(101).fill(call),[{...call,operation:1},call],[{...call,value:'-1'},call],[{...call,value:'01'},call],[{...call,value:String(2n**256n)},call],[{...call,data:'0x1'},call],[{...call,to:'bad'},call],[{...call,safe:'other'},call],[{...call,data:'0x'+'aa'.repeat(30900)},call]])assert.throws(()=>parseBatch(bad));
});
test('only the exact successful Safe revert proof passes simulation',async()=>{
 const transaction={to:call.to,data:'0x1234'};const proof='0x'+(1n).toString(16).padStart(64,'0')+'0'.repeat(64);
 assert.deepEqual(await simulateCallBatch({call:async()=>{throw {cause:{data:proof}}}},call.to,transaction),{passed:true,readOnly:true});
 for(const data of ['0x'+'0'.repeat(128),proof+'00','0x1234'])await assert.rejects(()=>simulateCallBatch({call:async()=>{throw {data}}},call.to,transaction));
 await assert.rejects(()=>simulateCallBatch({call:async()=>({data:proof})},call.to,transaction));
 await assert.rejects(()=>simulateCallBatch({call:async()=>{throw Error('RPC offline')}},call.to,transaction));
});

test('accepts atomic role continuity batches within the existing byte bound',()=>{assert.equal(parseBatch(Array(100).fill(call)).length,100);assert.throws(()=>parseBatch(Array(100).fill({...call,data:'0x'+'aa'.repeat(300)})));});
