import test from 'node:test';import assert from 'node:assert/strict';import {verifiedEthName} from '../lib/member-names.mjs';
const address='0x'+'1'.repeat(40);
test('member labels require reverse ENS names to resolve back to the same wallet',async()=>{
 const client={getEnsName:async()=> 'member.eth',getEnsAddress:async()=>address};
 assert.equal(await verifiedEthName(address,client),'member.eth');
 client.getEnsAddress=async()=> '0x'+'2'.repeat(40);assert.equal(await verifiedEthName(address,client),null);
 client.getEnsName=async()=>null;assert.equal(await verifiedEthName(address,client),null);
 client.getEnsName=async()=> 'example.com';assert.equal(await verifiedEthName(address,client),null);
});
