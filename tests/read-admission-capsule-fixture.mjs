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
const zero='0x'+'0'.repeat(40),sentinel='0x'+'0'.repeat(39)+'1';
const h=n=>'0x'+n.repeat(64),digest=v=>createHash('sha256').update(canonical(v)).digest('hex');
const abi=parseAbi(['function execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes) returns(bool)',
 'function signMessage(bytes)','event SignMsg(bytes32 indexed msgHash)','event ExecutionSuccess(bytes32 txHash,uint256 payment)']);
export function fixture() {
 const now=Date.now();
 // Official reviewed code bytes; signatures remain synthetic local fixtures.
 const review=structuredClone(RECORDED_MESSAGE_REVIEW),codes=new Map(safeCodes.contracts.map(c=>[c.address,c.code]));
 const owners=['0x'+'1'.repeat(40),'0x'+'2'.repeat(40)];
 codes.set(owners[0],'0x');codes.set(owners[1],'0xef0100'+'3'.repeat(40));
 const configuration={version:1,root:ROOT,reviewDigest:digest({version:RECORDED_MESSAGE_MODE,...review}),owners,threshold:'1',
  proxyCodeHash:review.proxyCodeHash,singleton:review.singleton,guard:zero,modules:[],handler:review.handler,
  approvalPath:RECORDED_MESSAGE_MODE,ownerCodeHashes:owners.map(a=>codes.get(a)==='0x'?null:keccak256(codes.get(a))),library:review.library};
 const configDigest=digest(configuration);
 const capsule={version:1,kind:'bittrees.read-admission.capsule',revision:1,previousDigest:null,issuedAt:new Date(now).toISOString(),nonce:'1'.repeat(64),
  controller:{revision:30,digest:'a'.repeat(64),expiresAt:NO_POLICY_EXPIRY},
  chain:{chainId:1,registry:'0x'+'4'.repeat(40),deploymentDigest:'b'.repeat(64),registryPolicyDigest:'a'.repeat(64),registryPolicyEpoch:'24',root:ROOT,rootConfigurationDigest:configDigest},
  watch:{version:1,digest:'c'.repeat(64),mode:'address-wide-invalidation',fullReconcileMs:900000,maxEventLagMs:90000},
  consumer:{project:'insights',audience:'insights.bittrees.org',sourceKeyDigest:'d'.repeat(64),emailCodeEligibility:'disabled',purposes:['admission','read'],
   capabilities:['insights.dashboard.read','insights.analytics.read'],resource:'insights:current-nonarchived-products:analytics',eligibility:'registry-project-admin-or-superadmin-v1'},
  aliasAdmission:'disabled',mutationAuthority:'fresh-existing-proof-only',grantsWalletAuthority:false,grantsSigningAuthority:false,rollback:'monotonic-root-approved-revisions-only'};
 let recipe=readAdmissionCapsuleRecipe({capsule,expectedHead:{revision:0,digest:null,generation:0,status:'empty'}},{now});
 const proposal={id:'8ebdb2dd-8b39-4815-a5d2-02bce9f343e1',status:'prepared',message:recipe.message,digest:recipe.digest,
  payload:{kind:recipe.kind,document:recipe.document,expectedHead:recipe.expectedHead}};
 const txHash=h('e'),blockHash=h('9');
 const receipt={status:'success',transactionHash:txHash,to:ROOT,blockNumber:90n,blockHash,logs:[]};
 const transaction={hash:txHash,to:ROOT,value:0n,blockNumber:90n,blockHash,input:'0x'};
 const readCalls=[],blockReads=new Map();let rootChecks=0;
 function bind() {
  const data={to:review.library.address,value:'0',data:encodeFunctionData({abi,functionName:'signMessage',args:[hashMessage(proposal.message)]}),operation:1,
   safeTxGas:'0',baseGas:'0',gasPrice:'0',gasToken:zero,refundReceiver:zero,nonce:80};
  proposal.transaction_data=data;
  proposal.safe_tx_hash=hashTypedData(generateTypedData({safeAddress:ROOT,safeVersion:'1.4.1',chainId:1n,data}));
  const args=[data.to,0n,data.data,1,0n,0n,0n,zero,zero,'0x'+'1'.repeat(130)];
  transaction.input=encodeFunctionData({abi,functionName:'execTransaction',args});
  const messageHash=hashTypedData({domain:{chainId:1,verifyingContract:ROOT},primaryType:'SafeMessage',types:{SafeMessage:[{name:'message',type:'bytes'}]},message:{message:hashMessage(proposal.message)}});
  receipt.logs=[{address:ROOT,blockHash,blockNumber:90n,transactionHash:txHash,data:'0x',topics:encodeEventTopics({abi,eventName:'SignMsg',args:{msgHash:messageHash}})},
   {address:ROOT,blockHash,blockNumber:90n,transactionHash:txHash,topics:encodeEventTopics({abi,eventName:'ExecutionSuccess'}),
    data:encodeAbiParameters(parseAbiParameters('bytes32,uint256'),[proposal.safe_tx_hash,0n])}];
  return args;
 }
 const args=bind();
 const client={getChainId:async()=>1,getCode:async({address})=>codes.get(address),
  getStorageAt:async({slot})=>'0x'+'0'.repeat(24)+(slot==='0x'+'0'.repeat(64)?review.singleton.address:slot.startsWith('0x6c9a')?review.handler.address:zero).slice(2),
  getTransactionReceipt:async()=>receipt,getTransaction:async()=>transaction,
  getBlock:async input=>{
   const n=input.blockTag==='finalized'?100n:input.blockTag==='latest'?101n:input.blockNumber;
   blockReads.set(n,(blockReads.get(n)||0)+1);
   return {number:n,hash:n===90n?blockHash:h(n===89n?'8':n===100n?'a':'b'),timestamp:BigInt(Math.floor(Date.now()/1000)),transactions:[txHash]};
  },
  readContract:async input=>{
   readCalls.push(input);
   assert.equal(input.address,ROOT,'No owner hooks may be invoked');
   switch(input.functionName) {
    case 'VERSION':return '1.4.1';case 'getOwners':return owners;case 'getThreshold':return 1n;
    case 'getModulesPaginated':return [[],sentinel];
    case 'domainSeparator':return recordedSafeMessageHash(proposal.message).domain;
    case 'signedMessages':assert.equal(input.args[0],recordedSafeMessageHash(proposal.message).hash);return 1n;
    case 'isValidSignature':assert.equal(input.args[0],hashMessage(proposal.message));assert.equal(input.args[1],'0x');return '0x1626ba7e';
    default:throw Error('Unexpected read');
   }
  }};
 const deps={client,review,verifyRoot:async()=>{rootChecks++;},readRootConfiguration:async()=>({configuration,digest:configDigest}),expectedRootConfigurationDigest:configDigest,now:()=>Date.now()};
 return {proposal,receipt,transaction,args,abi,client,deps,owners,codes,configuration,review,txHash,readCalls,blockReads,bind,get rootChecks(){return rootChecks;}};
}
