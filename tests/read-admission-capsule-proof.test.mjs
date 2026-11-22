import test from 'node:test';
import assert from 'node:assert/strict';
import safeCodes from './fixtures/read-admission-safe-codes.json' with {type:'json'};
import {createHash} from 'node:crypto';
import {generateTypedData} from '@safe-global/protocol-kit';
import {encodeAbiParameters,encodeEventTopics,encodeFunctionData,hashMessage,hashTypedData,keccak256,parseAbi,parseAbiParameters} from 'viem';
import {ROOT} from '../lib/policy.mjs';
import {canonical} from '../shared/signed-action.mjs';
import {NO_POLICY_EXPIRY} from '../shared/policy-expiry.mjs';
import {readAdmissionCapsuleRecipe,readAdmissionRevocationRecipe} from '../lib/read-admission-capsule.mjs';
import {RECORDED_MESSAGE_MODE,RECORDED_MESSAGE_REVIEW,recordedSafeMessageHash,verifyRecordedCapsuleExecution} from '../lib/read-admission-capsule-proof.mjs';
const now=Date.parse('2026-11-22T12:00:00Z'),zero='0x'+'0'.repeat(40),sentinel='0x'+'0'.repeat(39)+'1';
const h=n=>'0x'+n.repeat(64),digest=v=>createHash('sha256').update(canonical(v)).digest('hex');
const abi=parseAbi(['function execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes) returns(bool)',
 'function signMessage(bytes)','event SignMsg(bytes32 indexed msgHash)','event ExecutionSuccess(bytes32 txHash,uint256 payment)']);
import {fixture} from './read-admission-capsule-fixture.mjs';
const verify=f=>verifyRecordedCapsuleExecution(f.proposal,f.txHash,f.deps);

test('recorded native proof binds nonce, message, root configuration and final/latest empty reads',async()=>{
 const f=fixture(),proof=await verify(f);
 assert.equal(proof.mode,RECORDED_MESSAGE_MODE);assert.equal(proof.safeTxHash,f.proposal.safe_tx_hash);
 assert.equal(proof.safeMessageHash,recordedSafeMessageHash(f.proposal.message).hash);
 assert.equal(proof.rootConfigurationDigest,f.deps.expectedRootConfigurationDigest);assert.equal(f.rootChecks,1);
 assert.deepEqual([...new Set(f.readCalls.filter(c=>c.functionName==='signedMessages').map(c=>c.blockNumber))],[100n,101n]);
 assert.deepEqual([...new Set(f.readCalls.filter(c=>c.functionName==='getOwners').map(c=>c.blockNumber))],[89n,90n,100n,101n]);
});

test('alternate calls, modules, changed fields/nonce and non-native outer transactions fail',async()=>{
 for(const mutate of [
  f=>f.transaction.to=f.owners[0],f=>f.transaction.value=1n,
  f=>f.transaction.input='0x12345678',
  f=>{const args=[...f.args];args[0]=f.owners[0];f.transaction.input=encodeFunctionData({abi,functionName:'execTransaction',args});},
  f=>{const args=[...f.args];args[3]=0;f.transaction.input=encodeFunctionData({abi,functionName:'execTransaction',args});},
  f=>{const args=[...f.args];args[9]='0x';f.transaction.input=encodeFunctionData({abi,functionName:'execTransaction',args});},
  f=>f.proposal.transaction_data.nonce=81,
  f=>f.proposal.transaction_data.value='1',
  f=>f.proposal.transaction_data.gasPrice='1',
  f=>f.proposal.transaction_data.to=f.owners[0],
  f=>f.proposal.transaction_data.data+='00',
  f=>f.proposal.safe_tx_hash=h('f'),f=>f.proposal.message+='changed',
  f=>f.proposal.payload.kind='shared-policy',
 ]) {const f=fixture();mutate(f);await assert.rejects(()=>verify(f));}
});

test('code, designator, owner/threshold, handler, guard and module changes invalidate proof',async()=>{
 for(const mutate of [
  f=>f.codes.set(f.review.library.address,'0x6009'),
  f=>f.codes.set(f.review.singleton.address,'0x6009'),
  f=>f.codes.set(f.review.handler.address,'0x6009'),
  f=>f.codes.set(ROOT,'0x6009'),
  f=>f.codes.set(f.owners[1],'0xef0100'+'7'.repeat(40)),
  f=>{const read=f.client.readContract;f.client.readContract=async q=>q.functionName==='getThreshold'?2n:read(q);},
  f=>{const read=f.client.readContract;f.client.readContract=async q=>q.functionName==='getOwners'?[f.owners[0]]:read(q);},
  f=>{const read=f.client.readContract;f.client.readContract=async q=>q.functionName==='getModulesPaginated'?[[f.owners[0]],sentinel]:read(q);},
  f=>f.client.getStorageAt=async()=>h('0'),
  f=>f.deps.expectedRootConfigurationDigest='f'.repeat(64),
  f=>f.deps.readRootConfiguration=async()=>({configuration:{...f.configuration,threshold:'2'},digest:f.deps.expectedRootConfigurationDigest}),
 ]) {const f=fixture();mutate(f);await assert.rejects(()=>verify(f));}
});

test('missing recorded proof, wrong chain, log, freshness or canonical anchors fail closed',async()=>{
 for(const mutate of [
  f=>f.client.getChainId=async()=>8453,
  f=>f.receipt.status='reverted',f=>f.receipt.blockNumber=102n,
  f=>f.receipt.logs.shift(),f=>f.receipt.logs[0].topics[1]=h('7'),
  f=>f.receipt.logs[0].removed=true,f=>f.receipt.logs[0].blockHash=h('7'),
  f=>f.receipt.logs.pop(),f=>f.transaction.blockHash=h('7'),
  f=>f.deps.now=()=>now+60001,
  f=>{const read=f.client.readContract;f.client.readContract=async q=>q.functionName==='signedMessages'&&q.blockNumber===101n?0n:read(q);},
  f=>{const read=f.client.readContract;f.client.readContract=async q=>q.functionName==='signedMessages'?2n:read(q);},
  f=>{const read=f.client.readContract;f.client.readContract=async q=>q.functionName==='isValidSignature'?'0xffffffff':read(q);},
  f=>{const read=f.client.readContract;f.client.readContract=async q=>q.functionName==='domainSeparator'?h('7'):read(q);},
  f=>{const read=f.client.getBlock;f.client.getBlock=async q=>({...await read(q),transactions:[]});},
  f=>{const read=f.client.getBlock;f.client.getBlock=async q=>{const b=await read(q);return q.blockNumber===89n&&f.blockReads.get(89n)>1?{...b,hash:h('7')}:b;};},
 ]) {const f=fixture();mutate(f);await assert.rejects(()=>verify(f));}
});

test('distinct revocation message also requires exact native recorded proof',async()=>{
 const f=fixture(),head={revision:1,digest:f.proposal.digest,generation:1,status:'active'};
 const recipe=readAdmissionRevocationRecipe({expectedHead:head,revocation:{version:1,kind:'bittrees.read-admission.revocation',revision:2,previousDigest:head.digest,
  issuedAt:new Date(now).toISOString(),nonce:'7'.repeat(64),chainId:1,root:ROOT,consumer:'insights.bittrees.org',controllerDigest:'a'.repeat(64),targetRevision:1,targetDigest:head.digest}},{now});
 Object.assign(f.proposal,{message:recipe.message,digest:recipe.digest,payload:{kind:recipe.kind,document:recipe.document,expectedHead:head}});f.bind();
 assert.equal((await verify(f)).mode,RECORDED_MESSAGE_MODE);
});
