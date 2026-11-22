// JSON-RPC fixture only. All responses stay local; no network or DB connection.
import {fixture} from './read-admission-capsule-fixture.mjs';
import {parseAbi,decodeFunctionData,encodeFunctionResult,keccak256,toHex} from 'viem';
import {ROOT} from '../lib/policy.mjs';
import {readEns,ENS_REGISTRY,NAME_WRAPPER} from '../lib/live.mjs';
import {legacyEmailDeliveryRecipe} from '../lib/legacy-email-delivery-lifecycle.mjs';
import {verifyLegacyEmailDeliveryExecution} from '../lib/legacy-email-delivery-proof.mjs';
import {recordedSafeMessageHash,RECORDED_MESSAGE_MODE} from '../lib/recorded-native-message-proof.mjs';
import {createRecordedProofOperation} from '../lib/recorded-proof-operation.mjs';
const extra=parseAbi(['function VERSION() view returns(string)','function getOwners() view returns(address[])','function getThreshold() view returns(uint256)',
 'function getModulesPaginated(address,uint256) view returns(address[],address)','function domainSeparator() view returns(bytes32)',
 'function signedMessages(bytes32) view returns(uint256)','function isValidSignature(bytes32,bytes) view returns(bytes4)',
 'function policyEpoch() view returns(uint64)','function owner() view returns(address)',
 'function owner(bytes32) view returns(address)','function resolver(bytes32) view returns(address)','function addr(bytes32) view returns(address)',
 'function getData(uint256) view returns(address,uint32,uint64)','function rootAuthority() view returns(address)']);
export async function wholeOperationFixture(api,{cache=false,wrapped=false,mode='supplement'}={}) {
 const r=await api.readFixture(),f=fixture(),now=Date.now(),release={...api.deployment,runtimeCodeHash:keccak256('0x6000'),implementationCodeHash:keccak256('0x6001'),proxyAdminCodeHash:keccak256('0x6002')};
 const capsule={...r.capsule,chain:{...r.capsule.chain,rootConfigurationDigest:f.deps.expectedRootConfigurationDigest}};
 const review={version:RECORDED_MESSAGE_MODE,...f.review},packet=api.prepareReview({capsule,digest:api.digest(capsule),rootReview:review,rootConfiguration:f.configuration},{now});
 const recipe=mode==='capsule'?{kind:'read-admission-capsule',document:capsule,digest:api.digest(capsule),message:api.capsuleMessage(capsule),expectedHead:packet.expectedHeadCandidate}:legacyEmailDeliveryRecipe({policy:packet.policy,expectedHead:packet.expectedHeadCandidate},{now});
 Object.assign(f.proposal,{message:recipe.message,digest:recipe.digest,payload:{kind:recipe.kind,document:recipe.document,expectedHead:recipe.expectedHead}});f.bind();
 const final=BigInt(release.deploymentBlock)+300n,latest=final+1n,execution=final-10n;
 const hash=n=>'0x'+n.toString(16).padStart(64,'0'),zero='0x'+'0'.repeat(40),resolver='0x'+'9'.repeat(40);
 const expectedMessages=new Set([recordedSafeMessageHash(api.capsuleMessage(capsule)).hash,recordedSafeMessageHash(packet.message).hash]);
 const personalHashes=new Set([recordedSafeMessageHash(api.capsuleMessage(capsule)).personalHash,recordedSafeMessageHash(packet.message).personalHash]);
 const abi=[...api.registryAbi,...extra],manifest=api.siteManifest('insights'),counts={};
 const code=new Map(f.codes);if(api.contributorArtifact)code.set(api.contributorArtifact.contract.toLowerCase(),api.contributorArtifact.code);for(const [address,value] of [[release.address,'0x6000'],[release.implementation,'0x6001'],[release.proxyAdmin,'0x6002']])code.set(address.toLowerCase(),value);
 const receipt=deployment=>{
  const n=deployment?BigInt(release.deploymentBlock):execution;
  const logs=deployment?[{address:ROOT,topics:['0x442e715f626346e8c54381002da614f62bee8d27386535b2521ec8540898556e'],data:'0x'}]:f.receipt.logs;
  return {transactionHash:deployment?release.transactionHash:f.txHash,blockNumber:toHex(n),blockHash:hash(n),to:ROOT,from:f.owners[0],
   status:'0x1',type:'0x0',transactionIndex:'0x0',cumulativeGasUsed:'0x1',gasUsed:'0x1',effectiveGasPrice:'0x1',contractAddress:null,
   logs:logs.map((l,i)=>({...l,blockNumber:toHex(n),blockHash:hash(n),transactionHash:deployment?release.transactionHash:f.txHash,
    transactionIndex:'0x0',logIndex:toHex(i),removed:false}))};
 };
 const fetcher=async(_url,init)=>{
  const q=JSON.parse(init.body),p=q.params;counts[q.method]=(counts[q.method]??0)+1;let result;
  if(q.method==='eth_chainId')result='0x1';
  else if(q.method==='eth_getBlockByNumber'){
   const n=p[0]==='latest'?latest:p[0]==='finalized'?final:BigInt(p[0]);
   result={number:toHex(n),hash:hash(n),parentHash:hash(n-1n),timestamp:toHex(Math.floor(now/1000)),transactions:[f.txHash]};
  }else if(q.method==='eth_getTransactionReceipt')result=receipt(p[0].toLowerCase()===release.transactionHash.toLowerCase());
  else if(q.method==='eth_getTransactionByHash')result={...f.transaction,blockNumber:toHex(execution),blockHash:hash(execution),
   value:'0x0',nonce:'0x0',gas:'0x100000',gasPrice:'0x1',transactionIndex:'0x0',from:f.owners[0],type:'0x0',v:'0x1b',r:'0x1',s:'0x1'};
  else if(q.method==='eth_getLogs')result=[];
  else if(q.method==='eth_getCode')result=code.get(p[0].toLowerCase())??'0x';
  else if(q.method==='eth_getStorageAt'){
   if(p[0].toLowerCase()===ROOT)result=await f.client.getStorageAt({slot:p[1]});
   else result='0x'+'0'.repeat(24)+(p[0].toLowerCase()===release.address.toLowerCase()?(p[1].startsWith('0x3608')?release.implementation:release.proxyAdmin):api.bgovImplementation).slice(2);
  }else if(q.method==='eth_call'){
   const d=decodeFunctionData({abi,data:p[0].data}),name=d.functionName,address=p[0].to.toLowerCase();let value;
   if(address===ENS_REGISTRY.toLowerCase())value=name==='resolver'?resolver:wrapped?NAME_WRAPPER:ROOT;
   else if(address===resolver)value=ROOT;
   else if(address===NAME_WRAPPER.toLowerCase())value=[ROOT,0,18446744073709551615n];
   else if(name==='rootAuthority')value=ROOT;
   else if(address===ROOT){
    if(name==='signedMessages')value=expectedMessages.has(d.args[0])?1n:0n;
    else if(name==='isValidSignature')value=personalHashes.has(d.args[0])&&d.args[1]==='0x'?'0x1626ba7e':'0xffffffff';
    else value={VERSION:'1.4.1',getOwners:f.owners,getThreshold:1n,getModulesPaginated:[[],zero.slice(0,-1)+'1'],domainSeparator:recordedSafeMessageHash(packet.message).domain}[name];
   }else value={owner:ROOT,ROOT,policyDigest:'0x'+r.pd,policyEpoch:24n,policyExpiresAt:18446744073709551615n,paused:false,projects:[api.manifestDigest(manifest),1n,true]}[name];
   result=encodeFunctionResult({abi,functionName:name,result:value});
  }else throw Error('Unexpected fixture method '+q.method);
  return Response.json({jsonrpc:'2.0',id:q.id,result});
 };
 const base=api.createTransport({env:{BGOV_RPC_MODE:'public-mainnet'},fetcher});
 const transport=cache?createRecordedProofOperation(base):base;
 const options={transport,capsule,deliveryPolicy:packet.policy,policy:r.policy,rootReview:review,now,
  readRegistry:(project,subjects,opts)=>api.readRegistry(project,subjects,{...opts,release,env:{}})};
 const stage=[];const mark=name=>stage.push({name,...base.usage()});
 const run=async()=>{
  const before=await api.collect(options);mark('before');
  const proof=await verifyLegacyEmailDeliveryExecution(f.proposal,f.txHash,{client:transport.client,expectedRootConfigurationDigest:f.deps.expectedRootConfigurationDigest,
   readRootConfiguration:(client,block)=>api.readRootClosure(client,block,review),verifyRoot:async()=>{const ens=await readEns('bittrees.eth',{client:transport.client});if(ens.resolution.address?.toLowerCase()!==ROOT)throw Error('Root ENS mismatch');},now:()=>now});mark('proof');
  const after=await api.collect(options);mark('after');
  return {before,after,proof,stage,usage:base.usage(),counts,cache:transport.cacheUsage?.()};
 };
 return {run,transport,base,stage,counts,options,proposal:f.proposal,transactionHash:f.txHash,capsule,policy:r.policy,packet,final,latest,hash,readRootConfiguration:(client,block)=>api.readRootClosure(client,block,review)};
}
