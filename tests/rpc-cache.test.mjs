import test from 'node:test';import assert from 'node:assert/strict';
import {cachedObservation,retryBlockRead,ethereumClient} from '../lib/live.mjs';
import {displaySources,memberships} from '../lib/membership.mjs';
test('RPC observations deduplicate concurrent reads and retry failures on the next request',async()=>{
 let calls=0;const read=async()=>{calls++;return 'data'};
 const results=await Promise.all([cachedObservation('test:dedup',read,1000),cachedObservation('test:dedup',read,1000)]);
 assert.deepEqual(results,['data','data']);assert.equal(calls,1);
 await cachedObservation('test:dedup',read,31000);assert.equal(calls,2);
 await assert.rejects(cachedObservation('test:error',async()=>{throw Error('offline')},1000));
 assert.equal(await cachedObservation('test:error',read,1001),'data');
 assert.equal(ethereumClient(),ethereumClient());
});
test('block propagation errors retry the same operation, bounded to three attempts',async()=>{
 let calls=0;assert.equal(await retryBlockRead(async()=>{if(++calls<3)throw Error('block not found');return 42},{wait:async()=>{}}),42);
 assert.equal(calls,3);calls=0;
 await assert.rejects(retryBlockRead(async()=>{calls++;throw Error('unknown block')},{wait:async()=>{}}));assert.equal(calls,3);
 calls=0;await assert.rejects(retryBlockRead(async()=>{calls++;throw Error('wrong chain')},{wait:async()=>{}}));assert.equal(calls,1);
});
test('last-known membership is display-only and grants no access',()=>{
 const wallet='0x'+'1'.repeat(40),old={name:'research.bittrees.eth',status:'verified',owners:[wallet],proposers:[],checkedAt:new Date().toISOString()};
 const source={...old,status:'unavailable',owners:[],proposers:[],lastKnown:old};
 assert.equal(memberships(wallet,[source]).length,0);
 const shown=displaySources([source])[0];assert.equal(shown.status,'stale');assert.deepEqual(shown.owners,[wallet]);assert.equal(memberships(wallet,[shown]).length,0);
 assert.equal(memberships(wallet,[source]).length,0);
});
