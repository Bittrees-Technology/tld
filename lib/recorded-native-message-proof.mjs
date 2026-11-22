// Dormant native recorded-message proof mechanics; typed purpose wrappers are required. No routes, configuration or RPC defaults.
import {createHash} from 'node:crypto';
import {generateTypedData} from '@safe-global/protocol-kit';
import {
 concatHex,decodeEventLog,decodeFunctionData,encodeAbiParameters,encodeFunctionData,
 hashMessage,hashTypedData,keccak256,parseAbi,parseAbiParameters,
} from 'viem';
import {verifyExecution} from './controller.mjs';
import {ROOT,fail} from './policy.mjs';
import {canonical} from '../shared/signed-action.mjs';

// Only this actual verifier can brand a proof. JSON copies and caller claims
// cannot acquire the brand; the request scope is private server memory.
const verifiedProofs=new WeakMap();
const proposalIdentity=p=>canonical(Object.fromEntries(['id','payload','message','digest','safe_tx_hash','transaction_data'].map(k=>[k,p[k]])));
export function consumeRecordedNativeProof(verified,proposal,txHash,{chain,now=Date.now}={}) {
 const proof=verified?.proof,record=proof&&verifiedProofs.get(proof);
 if(!record||!verified.scope||record.scope!==verified.scope||record.proposal!==proposalIdentity(proposal)||record.txHash!==txHash.toLowerCase()||
  record.proof!==canonical(proof)||now()<record.observedAt||now()-record.observedAt>=5000||
  (chain&&(String(chain.latestBlock)!==record.latest.number||chain.latestBlockHash!==record.latest.hash||
   String(chain.finalizedBlock)!==record.final.number||chain.finalizedBlockHash!==record.final.hash)))throw fail('Current actual native execution verification required',409);
 return proof;
}
export const RECORDED_MESSAGE_MODE='safe-1.4.1-recorded-message-v1';
export const RECORDED_MESSAGE_REVIEW=Object.freeze({
 proxyCodeHash:'0xd7d408ebcd99b2b70be43e20253d6d92a8ea8fab29bd3be7f55b10032331fb4c',
 singleton:{address:'0x41675c099f32341bf84bfc5382af534df5c7461a',codeHash:'0x1fe2df852ba3299d6534ef416eefa406e56ced995bca886ab7a553e6d0c5e1c4'},
 handler:{address:'0xfd0732dc9e303f09fcef3a7388ad10a83459ec99',codeHash:'0x7c6007a5d711cea8dfd5d91f5940ec29c7f200fe511eb1fc1397b367af3c42f9'},
 library:{address:'0xd53cd0ab83d845ac265be939c57f53ad838012c9',codeHash:'0x525c754a46b79e05543a59bb61e8de3c9eee0d955a59352409cbe67ea1077528'},
});
for(const key of ['singleton','handler','library'])Object.freeze(RECORDED_MESSAGE_REVIEW[key]);
const ZERO='0x'+'0'.repeat(40),ZERO_SLOT='0x'+'0'.repeat(64);
const GUARD_SLOT='0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8';
const HANDLER_SLOT='0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5';
const SENTINEL='0x'+'0'.repeat(39)+'1';
const abi=parseAbi([
 'function execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes) returns(bool)',
 'function signMessage(bytes message)',
 'function domainSeparator() view returns(bytes32)',
 'function signedMessages(bytes32) view returns(uint256)',
 'function isValidSignature(bytes32,bytes) view returns(bytes4)',
 'function VERSION() view returns(string)',
 'function getOwners() view returns(address[])',
 'function getThreshold() view returns(uint256)',
 'function getModulesPaginated(address,uint256) view returns(address[],address)',
 'event SignMsg(bytes32 indexed msgHash)',
]);
const check=(ok,message='Recorded native Safe capsule approval could not be verified')=>{
 if(!ok)throw fail(message,409);
};
const lower=x=>typeof x==='string'?x.toLowerCase():x;
const digest=value=>createHash('sha256').update(canonical(value)).digest('hex');
const slotAddress=value=>{
 check(typeof value==='string'&&/^0x0{24}[a-f0-9]{40}$/i.test(value));
 return '0x'+value.slice(-40).toLowerCase();
};

function transactionFields(stored,review,message) {
 const keys=['to','value','data','operation','safeTxGas','baseGas','gasPrice','gasToken','refundReceiver','nonce'];
 check(stored&&Object.keys(stored).length===keys.length&&keys.every(k=>Object.hasOwn(stored,k)));
 const expectedData=encodeFunctionData({abi,functionName:'signMessage',args:[hashMessage(message)]});
 check(lower(stored.to)===review.library.address&&stored.operation===1&&
  stored.value==='0'&&stored.gasPrice==='0'&&lower(stored.gasToken)===ZERO&&
  lower(stored.refundReceiver)===ZERO&&lower(stored.data)===expectedData);
 for(const key of ['safeTxGas','baseGas','nonce']) {
  const value=String(stored[key]);
  check(typeof stored[key]==='string'||(typeof stored[key]==='number'&&Number.isSafeInteger(stored[key])));
  check(/^(0|[1-9][0-9]{0,77})$/.test(value)&&BigInt(value)<2n**256n);
 }
 return [review.library.address,0n,expectedData,1,BigInt(stored.safeTxGas),
  BigInt(stored.baseGas),0n,ZERO,ZERO];
}
export function recordedTransactionHash(transaction,message) {
 transactionFields(transaction,RECORDED_MESSAGE_REVIEW,message);
 return hashTypedData(generateTypedData({safeAddress:ROOT,safeVersion:'1.4.1',chainId:1n,data:transaction}));
}
export function recordedSafeMessageHash(message) {
 const domain=keccak256(encodeAbiParameters(parseAbiParameters('bytes32,uint256,address'),[
  '0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218',1n,ROOT,
 ]));
 const struct=keccak256(encodeAbiParameters(parseAbiParameters('bytes32,bytes32'),[
  '0x60b3cbf8b4a223d68d641b3b6ddf9a298e7f33710cf3d3a9d1146b5a6150fbca',
  keccak256(hashMessage(message)),
 ]));
 return {domain,hash:keccak256(concatHex(['0x1901',domain,struct])),personalHash:hashMessage(message)};
}
// One immutable exact-block read cache per proof, shared with the reviewed
// collector callback. Never shared across proofs, tags, wallets or reorg checks.
function exactBlockClient(client) {
 const reads=new Map();
 const key=value=>JSON.stringify(value,(_,v)=>typeof v==='bigint'?v.toString():v);
 const cached=(method,fields)=>args=>{
  check(typeof args.blockNumber==='bigint','Exact block required for cached proof reads');
  const id=key([method,...fields.map(field=>field==='args'?(args[field]??[]):field==='address'?lower(args[field]):args[field]??null)]);
  if(!reads.has(id))reads.set(id,Promise.resolve().then(()=>client[method](args)));
  return reads.get(id);
 };
 return {getCode:cached('getCode',['address','blockNumber']),
  getStorageAt:cached('getStorageAt',['address','slot','blockNumber']),
  readContract:cached('readContract',['address','functionName','args','blockNumber'])};
}
async function rootAt(client,blockNumber,review,readRootConfiguration,expectedDigest) {
 const addresses=[ROOT,review.singleton.address,review.handler.address,review.library.address];
 const [codes,singleton,handler,guard,version,owners,threshold,modules,closure]=await Promise.all([
  Promise.all(addresses.map(address=>client.getCode({address,blockNumber}))),
  client.getStorageAt({address:ROOT,slot:ZERO_SLOT,blockNumber}),
  client.getStorageAt({address:ROOT,slot:HANDLER_SLOT,blockNumber}),
  client.getStorageAt({address:ROOT,slot:GUARD_SLOT,blockNumber}),
  client.readContract({address:ROOT,abi,functionName:'VERSION',blockNumber}),
  client.readContract({address:ROOT,abi,functionName:'getOwners',blockNumber}),
  client.readContract({address:ROOT,abi,functionName:'getThreshold',blockNumber}),
  client.readContract({address:ROOT,abi,functionName:'getModulesPaginated',args:[SENTINEL,1n],blockNumber}),
  readRootConfiguration(client,blockNumber),
 ]);
 const hashes=[review.proxyCodeHash,review.singleton.codeHash,review.handler.codeHash,review.library.codeHash];
 check(codes.every((code,i)=>code&&keccak256(code)===hashes[i]));
 check(slotAddress(singleton)===review.singleton.address&&slotAddress(handler)===review.handler.address&&
  slotAddress(guard)===ZERO&&version==='1.4.1'&&modules[0]?.length===0&&lower(modules[1])===SENTINEL);
 check(Array.isArray(owners)&&owners.length>0&&owners.length<=16);
 const normalized=owners.map(lower).sort();
 check(new Set(normalized).size===owners.length&&normalized.every(owner=>/^0x[a-f0-9]{40}$/.test(owner)&&owner!==ZERO)&&
  threshold>0n&&threshold<=BigInt(owners.length));
 const ownerCodes=await Promise.all(normalized.map(address=>client.getCode({address,blockNumber})));
 const configuration={version:1,root:ROOT,reviewDigest:digest({version:RECORDED_MESSAGE_MODE,...review}),
  owners:normalized,threshold:String(threshold),proxyCodeHash:review.proxyCodeHash,singleton:review.singleton,
  guard:ZERO,modules:[],handler:review.handler,approvalPath:RECORDED_MESSAGE_MODE,
  ownerCodeHashes:ownerCodes.map(code=>code&&code!=='0x'?keccak256(code):null),library:review.library};
 // Match the collector's full configuration, including owner code/designator hashes.
 // Mutable owner hooks are never called by the empty stored-message proof.
 check(closure?.digest===expectedDigest&&digest(configuration)===expectedDigest&&
  canonical(closure.configuration)===canonical(configuration));
 return closure.digest;
}

export async function verifyRecordedNativeMessageExecution(proposal,txHash,{
 client,verifyRoot,readRootConfiguration,expectedRootConfigurationDigest,review=RECORDED_MESSAGE_REVIEW,
 now=Date.now,validateProposal,operationScope,
}={}) {
 const observedAt=now();
 check(digest(review)===digest(RECORDED_MESSAGE_REVIEW),'Official recorded-message code pins required');
 check(client&&typeof verifyRoot==='function'&&typeof readRootConfiguration==='function'&&
  /^[a-f0-9]{64}$/.test(expectedRootConfigurationDigest??''),
  'Recorded-message capsule dependencies are not connected');
 check(typeof validateProposal==='function','Distinct reviewed message validator required');
 validateProposal(proposal,expectedRootConfigurationDigest,now());
 check(/^0x[a-f0-9]{64}$/i.test(txHash??'')&&await client.getChainId()===1);
 const fields=transactionFields(proposal.transaction_data,review,proposal.message);
 const expectedSafeHash=hashTypedData(generateTypedData({
  safeAddress:ROOT,safeVersion:'1.4.1',chainId:1n,data:proposal.transaction_data,
 }));
 check(expectedSafeHash===lower(proposal.safe_tx_hash));
 const [receipt,transaction,final,latest]=await Promise.all([
  client.getTransactionReceipt({hash:txHash}),client.getTransaction({hash:txHash}),
  client.getBlock({blockTag:'finalized'}),client.getBlock({blockTag:'latest'}),
 ]);
 check(receipt.blockNumber>0n&&receipt.blockNumber<=final.number&&final.number<=latest.number&&
  Math.abs(now()-Number(latest.timestamp)*1000)<60000&&
  lower(receipt.transactionHash)===lower(txHash)&&lower(receipt.to)===ROOT&&lower(transaction.to)===ROOT&&transaction.value===0n&&
  lower(transaction.hash)===lower(txHash)&&transaction.blockHash===receipt.blockHash&&
  transaction.blockNumber===receipt.blockNumber);
 const decoded=decodeFunctionData({abi,data:transaction.input});
 check(decoded.functionName==='execTransaction'&&
  lower(encodeFunctionData({abi,functionName:'execTransaction',args:decoded.args}))===lower(transaction.input)&&
  decoded.args.slice(0,9).every((value,i)=>typeof value==='string'?lower(value)===lower(fields[i]):BigInt(value)===BigInt(fields[i]))&&
  /^0x[0-9a-f]+$/i.test(decoded.args[9])&&decoded.args[9].length>=132);
 const msg=recordedSafeMessageHash(proposal.message);
 check(receipt.logs.some(log=>{
  if(lower(log.address)!==ROOT||log.removed===true||lower(log.transactionHash)!==lower(txHash)||
   log.blockHash!==receipt.blockHash||log.blockNumber!==receipt.blockNumber||
   log.topics?.length!==2||log.data!=='0x')return false;
  try{return decodeEventLog({abi,data:log.data,topics:log.topics,strict:true}).args.msgHash===msg.hash;}
  catch{return false;}
 }));
 const exact=exactBlockClient(client);
 const blockNumbers=[...new Set([receipt.blockNumber-1n,receipt.blockNumber,final.number,latest.number])];
 const anchors=await Promise.all(blockNumbers.map(blockNumber=>client.getBlock({blockNumber})));
 check(anchors.every((b,i)=>b.number===blockNumbers[i]&&/^0x[a-f0-9]{64}$/i.test(b.hash))&&
  anchors.find(b=>b.number===receipt.blockNumber).hash===receipt.blockHash&&
  anchors.find(b=>b.number===final.number).hash===final.hash&&anchors.find(b=>b.number===latest.number).hash===latest.hash);
 check(anchors.find(b=>b.number===receipt.blockNumber).transactions?.some(t=>lower(typeof t==='string'?t:t.hash)===lower(txHash)));
 for(const blockNumber of blockNumbers)await rootAt(exact,blockNumber,review,readRootConfiguration,expectedRootConfigurationDigest);
 for(const blockNumber of [...new Set([final.number,latest.number])]) {
  const [domain,recorded,valid]=await Promise.all([
   exact.readContract({address:ROOT,abi,functionName:'domainSeparator',blockNumber}),
   exact.readContract({address:ROOT,abi,functionName:'signedMessages',args:[msg.hash],blockNumber}),
   exact.readContract({address:ROOT,abi,functionName:'isValidSignature',args:[hashMessage(proposal.message),'0x'],blockNumber}),
  ]);
  check(domain===msg.domain&&recorded===1n&&valid==='0x1626ba7e');
 }
 // Preserve the original receipt, canonical inclusion, success event and exact
 // EMPTY-signature EIP-1271 verifier. Reuse only the already-read primary receipt.
 const proof=await verifyExecution(proposal,txHash,{
  client:{getTransactionReceipt:async()=>receipt,readContract:args=>exact.readContract(args),getBlock:args=>Promise.resolve(args.blockTag==='finalized'?final:anchors.find(block=>block.number===args.blockNumber))},verify:verifyRoot,receiptFallback:client,
 });
 for(const block of anchors)check((await client.getBlock({blockNumber:block.number})).hash===block.hash);
 const result={...proof,mode:RECORDED_MESSAGE_MODE,safeTxHash:expectedSafeHash,
  safeMessageHash:msg.hash,rootConfigurationDigest:expectedRootConfigurationDigest};
 if(operationScope&&typeof operationScope==='object')verifiedProofs.set(result,{scope:operationScope,proposal:proposalIdentity(proposal),txHash:txHash.toLowerCase(),
  proof:canonical(result),observedAt,latest:{number:String(latest.number),hash:latest.hash},final:{number:String(final.number),hash:final.hash}});
 return result;
}
