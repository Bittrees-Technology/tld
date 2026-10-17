import {safeNetwork,withSafeNetwork,networkClient,networkRpc,networkService} from './safe-network.mjs';
import {buildCallBatch,simulateCallBatch} from './safe-batch.mjs';
import {AsyncLocalStorage} from 'node:async_hooks';
import {randomBytes} from 'node:crypto';
import {projectSafeSchema,safeCreationSchema} from './project-safe-config.mjs';
import Safe,{EthSafeTransaction,EthSafeSignature,generateTypedData,getSignMessageLibContract} from '@safe-global/protocol-kit';
import {getAddress,decodeEventLog,parseAbi,hashMessage,encodeFunctionData,recoverTypedDataAddress,zeroAddress,formatEther} from 'viem';
import {z} from 'zod';
import {ROOT,SOURCES,fail} from './policy.mjs';
import {readEns,readSafe,observedEns,observedSafe,cachedObservation} from './live.mjs';
export const SAFES=[{name:'bittrees.eth',label:'Root controller',address:ROOT},...SOURCES];
const address=z.string().regex(/^0x[0-9a-fA-F]{40}$/).transform(v=>getAddress(v.toLowerCase()));
const hex=z.string().regex(/^0x(?:[0-9a-fA-F]{2})*$/).max(64000),uint=z.string().regex(/^(0|[1-9][0-9]{0,77})$/).refine(v=>/^(0|[1-9][0-9]{0,77})$/.test(v)&&BigInt(v)<2n**256n);
export const transactionSchema=z.object({to:address,value:uint,data:hex,operation:z.union([z.literal(0),z.literal(1)]),safeTxGas:uint,baseGas:uint,gasPrice:uint,gasToken:address,refundReceiver:address,nonce:z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER)}).strict();
export const safeAbi=parseAbi(['function execTransaction(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,bytes signatures) payable returns(bool success)','event ExecutionSuccess(bytes32 txHash,uint256 payment)','event ExecutionFailure(bytes32 txHash,uint256 payment)']);
const registryContext=new AsyncLocalStorage();
export const registeredSafes=document=>[...SAFES,...(document.projectSafes||[]).map(s=>({...s,name:s.label,projectSafe:true}))];
export const withSafeRegistry=(list,run)=>registryContext.run(list,run);
const currentSafes=()=>(registryContext.getStore()||SAFES).filter(s=>(s.chainId??1)===safeNetwork().id);
export async function selectedSafe(value,{display=false}={}){const s=currentSafes().find(s=>s.address===String(value).toLowerCase());if(!s)throw fail('Choose a registered Bittrees Safe');const name=s.projectSafe?s.ens:s.name;const ens=name?await (s.projectSafe?(display?cachedObservation('project-ens:'+name,()=>readEns(name,{allowExternal:true})):readEns(name,{allowExternal:true})):(display?observedEns(name):readEns(name))):null;if(name&&ens.resolution.address?.toLowerCase()!==s.address)throw fail('ENS destination changed. Safe access is paused.',503);return s;}
export async function protocol(safe){if(await networkClient().getChainId()!==safeNetwork().id)throw fail('RPC network mismatch');return Safe.init({provider:networkRpc(),safeAddress:getAddress(safe)});}
export async function safeRequest(path,{method='GET',body}={}){
 if(!path.startsWith('/api/')||path.includes('..'))throw fail('Invalid Safe service path');
 const headers={Accept:'application/json'};if(body)headers['Content-Type']='application/json';if(process.env.SAFE_TRANSACTION_API_KEY)headers.Authorization='Bearer '+process.env.SAFE_TRANSACTION_API_KEY;
 const r=await fetch(networkService()+path,{method,headers,body:body?JSON.stringify(body):undefined,redirect:'error',signal:AbortSignal.timeout(18000)});
 const text=await r.text();let data;try{data=text?JSON.parse(text):{};}catch{data={};}
 if(!r.ok)throw fail(`Safe service rejected this request (${r.status}). ${r.status===401||r.status===403?'The service may require a configured Safe API key.':r.status===429?'Retry after the rate limit clears.':JSON.stringify(data).slice(0,350)}`,r.status===404?404:502);
 return data;
}
export async function safeDashboard(safe,view='pending',offset=0){
 const core=await cachedObservation('dashboard-core:'+safeNetwork().id+':'+safe,async()=>{
  await selectedSafe(safe,{display:true});
  const [state,balance,config]=await Promise.all([
   observedSafe(safe,safeNetwork().id),networkClient().getBalance({address:safe}),
   cachedObservation('dashboard-config:'+safeNetwork().id+':'+safe,async()=>{const kit=await protocol(safe);const [modules,guard,fallback]=await Promise.all([kit.getModules(),kit.getGuard(),kit.getFallbackHandler()]);return {modules,guard,fallback}},Date.now(),60000)
  ]);
  if(state.nonce===null)throw fail('Safe nonce temporarily unavailable',503);
  return {state,balance:formatEther(balance),...config};
 },Date.now(),15000);
 const list=await cachedObservation(`dashboard-list:${safeNetwork().id}:${safe}:${view}:${offset}:${core.state.nonce}`,()=>safeRequest(`/api/v1/safes/${getAddress(safe)}/multisig-transactions/?executed=${view==='history'?'true':'false'}${view==='history'?'':'&nonce__gte='+core.state.nonce}&limit=20&offset=${offset}&ordering=${view==='history'?'-executionDate':'nonce'}`).then(value=>({ok:true,...value})),Date.now(),10000).catch(e=>({ok:false,error:e.message,results:[],count:null}));
 return {...core,list};
}
export async function memberOf(safe,actor,{ownerOnly=false}={}){const state=await readSafe(safe,{chainId:safeNetwork().id});if(state.status!=='observed')throw fail('Safe membership unavailable',503);const owner=state.owners.some(x=>x.toLowerCase()===actor);const proposer=state.proposers?.status==='complete'&&state.proposers.delegates.some(x=>x.status==='current'&&x.delegate.toLowerCase()===actor&&(!x.expiresAt||Date.parse(x.expiresAt)>Date.now()));if(!owner&&(ownerOnly||!proposer))throw fail(ownerOnly?'A current signer of this Safe is required':'A signer or proposer of this Safe is required',403);return state;}
export async function describeTransaction(safe,data){const clean=transactionSchema.parse(data),kit=await protocol(safe),tx=new EthSafeTransaction(clean);return {chainId:safeNetwork().id,safe,transaction:clean,safeTxHash:await kit.getTransactionHash(tx),typedData:generateTypedData({safeAddress:getAddress(safe),safeVersion:kit.getContractVersion(),chainId:BigInt(safeNetwork().id),data:clean})};}
export async function nextSafeNonce(safe,kit){const current=await kit.getNonce();const queue=await safeRequest(`/api/v1/safes/${getAddress(safe)}/multisig-transactions/?executed=false&nonce__gte=${current}&limit=1&ordering=-nonce`);if(!Array.isArray(queue.results))throw fail('Safe nonce queue unavailable',502);const last=queue.results[0]?.nonce;if(last!==undefined&&(!Number.isSafeInteger(last)||last<0||last>current+100))throw fail('Invalid pending nonce',502);return Math.max(current,last===undefined?current:last+1);}
export async function prepareTransaction(input){
 if(!['add-owner','remove-owner','threshold','reject','call','batch'].includes(input.kind))throw fail('Unsupported transaction type');
 const safe=(await selectedSafe(input.safe)).address,kit=await protocol(safe);
 const nonce=z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER).parse(input.nonce??await nextSafeNonce(safe,kit));const options={nonce};let tx;
 if(input.kind==='batch'){
  const batch=await buildCallBatch(kit,input.calls,nonce);
  const prepared=await describeTransaction(safe,batch.tx.data);
  const simulation=await simulateCallBatch(networkClient(),safe,prepared.transaction);
  return {...prepared,kind:'batch',calls:batch.calls,simulation};
 }
 const threshold=()=>z.number().int().min(1).max(256).parse(input.threshold);
 if(input.kind==='add-owner')tx=await kit.createAddOwnerTx({ownerAddress:address.parse(input.owner),threshold:threshold()},options);
 else if(input.kind==='remove-owner')tx=await kit.createRemoveOwnerTx({ownerAddress:address.parse(input.owner),threshold:threshold()},options);
 else if(input.kind==='threshold')tx=await kit.createChangeThresholdTx(threshold(),options);
 else if(input.kind==='reject'){
  const original=await transactionDetail(safe,input.hash);
  validateRejection(original,nonce,await kit.getNonce());
  tx=await kit.createRejectionTransaction(nonce);
 }
 else if(input.kind==='call'){tx=await kit.createTransaction({transactions:[{to:address.parse(input.to),value:uint.parse(input.value),data:hex.parse(input.data||'0x'),operation:0}],options});}
 else throw fail('Unsupported transaction type');
 return {...await describeTransaction(safe,tx.data),kind:input.kind};
}
export async function policyTransaction(message,nonce){
 if(safeNetwork().id!==1)throw fail('Controller approvals require Ethereum mainnet');
 const kit=await protocol(ROOT),lib=await getSignMessageLibContract({safeProvider:kit.getSafeProvider(),safeVersion:kit.getContractVersion()});
 const tx=await kit.createTransaction({transactions:[{to:await lib.getAddress(),value:'0',operation:1,data:encodeFunctionData({abi:parseAbi(['function signMessage(bytes message)']),functionName:'signMessage',args:[hashMessage(message)]})}],options:{nonce:nonce??await nextSafeNonce(ROOT,kit)}});
 return {...await describeTransaction(ROOT,tx.data),kind:'policy',message};
}
export async function publishTransaction({safe,transaction,signature},actor){
 await selectedSafe(safe);await memberOf(safe,actor);const prepared=await describeTransaction(safe,transaction);
 if((await recoverTypedDataAddress({...prepared.typedData,signature})).toLowerCase()!==actor)throw fail('Transaction signature does not match the signed-in wallet',403);
 const kit=await protocol(safe);if(transaction.nonce<await kit.getNonce())throw fail('Safe nonce has already been consumed',409);
 await safeRequest(`/api/v1/safes/${getAddress(safe)}/multisig-transactions/`,{method:'POST',body:{...prepared.transaction,contractTransactionHash:prepared.safeTxHash,sender:getAddress(actor),signature,origin:'tld.bittrees.org'}});
 return {status:'proposed',safeTxHash:prepared.safeTxHash};
}
// Normalize the service response only; wallet submissions retain the strict schema.
export function serviceTransactionData(tx){
 const data=Object.fromEntries(Object.keys(transactionSchema.shape).map(k=>[k,tx[k]??(k==='data'?'0x':undefined)]));
 for(const key of ['value','safeTxGas','baseGas','gasPrice']){
  const value=data[key];
  if(typeof value==='number'){
   if(!Number.isSafeInteger(value)||value<0)throw fail('Safe service returned an invalid transaction number',502);
   data[key]=String(value);
  }
 }
 const result=transactionSchema.safeParse(data);
 if(!result.success)throw fail('Safe service returned invalid transaction data',502);
 return result.data;
}
export async function transactionDetail(safe,hash){await selectedSafe(safe);if(!/^0x[0-9a-f]{64}$/i.test(hash))throw fail('Invalid transaction hash');const tx=await safeRequest(`/api/v1/multisig-transactions/${hash}/`);if(tx.safe?.toLowerCase()!==safe.toLowerCase())throw fail('Transaction belongs to a different Safe',403);const description=await describeTransaction(safe,serviceTransactionData(tx));if(description.safeTxHash.toLowerCase()!==hash.toLowerCase())throw fail('Safe service transaction hash mismatch',502);return {...description,details:tx};}
export async function confirmTransaction({safe,hash,signature},actor){await memberOf(safe,actor,{ownerOnly:true});const tx=await transactionDetail(safe,hash);if(tx.details.isExecuted)throw fail('Transaction is already executed',409);if((await recoverTypedDataAddress({...tx.typedData,signature})).toLowerCase()!==actor)throw fail('Signer signature rejected',403);await safeRequest(`/api/v1/multisig-transactions/${hash}/confirmations/`,{method:'POST',body:{signature}});return {status:'signed',safeTxHash:hash};}
export async function executionTransaction({safe,hash},actor){const tx=await transactionDetail(safe,hash),kit=await protocol(safe);if(tx.details.isExecuted)throw fail('Already executed',409);if(tx.transaction.nonce!==await kit.getNonce())throw fail('Earlier Safe transactions must execute first',409);
 const owners=(await kit.getOwners()).map(a=>a.toLowerCase()),threshold=await kit.getThreshold(),stx=new EthSafeTransaction(tx.transaction);
 for(const c of tx.details.confirmations||[])if(owners.includes(c.owner.toLowerCase()))stx.addSignature(new EthSafeSignature(c.owner,c.signature,c.signatureType==='CONTRACT_SIGNATURE'));
 if(stx.signatures.size<threshold)throw fail('More current signer confirmations are required',409);
 const data=await kit.getEncodedTransaction(stx);const result=await networkClient().call({account:actor,to:safe,data,value:0n});
 if(!result.data||BigInt(result.data)!==1n)throw fail('Safe execution simulation failed',409);
 return {from:actor,to:safe,data,value:'0x0',chainId:'0x'+safeNetwork().id.toString(16),safeTxHash:hash};
}
export function delegateTypedData(delegate,totp=Math.floor(Date.now()/3600000)){return {domain:{name:'Safe Transaction Service',version:'1.0',chainId:safeNetwork().id},types:{Delegate:[{name:'delegateAddress',type:'address'},{name:'totp',type:'uint256'}]},primaryType:'Delegate',message:{delegateAddress:address.parse(delegate),totp}};}
export async function delegateAction(input,actor){const safe=(await selectedSafe(input.safe)).address;await memberOf(safe,actor,{ownerOnly:true});const delegate=address.parse(input.delegate),totp=z.number().int().parse(input.totp);if(totp!==Math.floor(Date.now()/3600000))throw fail('Delegation signature expired; sign again',409);if((await recoverTypedDataAddress({...delegateTypedData(delegate,totp),signature:input.signature})).toLowerCase()!==actor)throw fail('Delegation signature rejected',403);
 if(input.kind==='add'){const label=z.string().trim().min(1).max(50).parse(input.label);await safeRequest('/api/v2/delegates/',{method:'POST',body:{safe:getAddress(safe),delegate,delegator:getAddress(actor),label,signature:input.signature}});}
 else if(input.kind==='remove')await safeRequest(`/api/v2/delegates/${delegate}`,{method:'DELETE',body:{delegator:getAddress(actor),signature:input.signature}});
 else throw fail('Unknown delegate action');
 return {status:input.kind==='add'?'proposer-added':'proposer-removed',note:input.kind==='remove'?'Safe removes this delegation for your owner address across its scopes. Other owners’ delegations are unchanged.':null};}

export function receiptStatus(receipt,safe,safeTxHash){
 if(receipt.to?.toLowerCase()!==safe.toLowerCase())throw fail('Receipt belongs to a different account',400);
 if(receipt.status==='reverted')return 'failed';
 for(const log of receipt.logs){
  if(log.address.toLowerCase()!==safe.toLowerCase())continue;
  try{
   const abi=log.topics.length===2?parseAbi(['event ExecutionSuccess(bytes32 indexed txHash,uint256 payment)','event ExecutionFailure(bytes32 indexed txHash,uint256 payment)']):safeAbi;
   const event=decodeEventLog({abi,data:log.data,topics:log.topics});
   if(event.args.txHash?.toLowerCase()===safeTxHash.toLowerCase())return event.eventName==='ExecutionSuccess'?'success':'failed';
  }catch{}
 }
 throw fail('Receipt does not contain this Safe transaction',400);
}
export async function executionReceipt({safe,hash,safeTxHash}){
 if(!currentSafes().some(s=>s.address===String(safe).toLowerCase())||!/^0x[0-9a-f]{64}$/i.test(hash)||!/^0x[0-9a-f]{64}$/i.test(safeTxHash))throw fail('Invalid execution reference');
 let receipt;try{receipt=await networkClient().getTransactionReceipt({hash})}catch(e){if(e.name==='TransactionReceiptNotFoundError')return {status:'pending'};throw e}
 return {status:receiptStatus(receipt,safe,safeTxHash),hash,blockNumber:String(receipt.blockNumber)};
}

export async function inspectProjectSafe(input){
 const config=projectSafeSchema.parse(input);
 return withSafeNetwork(config.chainId,async()=>{const state=await readSafe(config.address,{chainId:config.chainId,includeProposers:false});
 if(state.status!=='observed'||!state.version||state.nonce===null)throw fail('Address is not a readable deployed Safe',400);
 const kit=await protocol(config.address);await kit.getOwners();
 if(config.ens){const ens=await readEns(config.ens,{allowExternal:true});if(ens.resolution.address?.toLowerCase()!==config.address)throw fail('The ENS Ethereum address record does not resolve to this Safe. Leave the optional ENS field blank or update its address record before registering.');}
 return {config,owners:state.owners,threshold:state.threshold,version:state.version};});
}
export async function prepareProjectSafe(input){
 const config=safeCreationSchema.parse(input),saltNonce=BigInt('0x'+randomBytes(16).toString('hex')).toString();
 return withSafeNetwork(config.chainId,async()=>{
 // Check the RPC identity before constructing any deployment calldata.
 if(await networkClient().getChainId()!==config.chainId)throw fail('RPC network mismatch');
 const predicted=await Safe.init({provider:networkRpc(),predictedSafe:{safeAccountConfig:{owners:config.owners.map(a=>getAddress(a)),threshold:config.threshold},safeDeploymentConfig:{safeVersion:'1.4.1',saltNonce}}});
 const address=await predicted.getAddress(),deployment=await predicted.createSafeDeploymentTransaction();
 if(await predicted.isSafeDeployed())throw fail('Predicted Safe already exists',409);
 if(config.chainId!==1)return {chainId:config.chainId,kind:'project-safe-deployment',deploymentTransaction:{to:deployment.to,data:deployment.data,value:'0x0',chainId:'0x'+config.chainId.toString(16)},projectSafe:{...config,address,saltNonce},message:'Deploy on '+safeNetwork().name+' with your wallet. This does not register the Safe or grant TLD authority. After deployment, registration requires a separate bittrees.eth approval on Ethereum.'};
 const kit=await protocol(ROOT),tx=await kit.createTransaction({transactions:[{to:deployment.to,value:String(deployment.value||'0'),data:deployment.data,operation:0}],options:{nonce:await nextSafeNonce(ROOT,kit)}});
 return {...await describeTransaction(ROOT,tx.data),kind:'project-safe-deployment',projectSafe:{...config,address,saltNonce},message:'Deploy project Safe on Ethereum. After execution, register the deployed address with a separate controller approval. ENS assignment is separate.'};
 });
}

export function validateRejection(original,nonce,currentNonce){
 if(original.details.isExecuted||original.transaction.nonce<currentNonce)throw fail('This transaction is already executed or its nonce was consumed',409);
 if(original.transaction.nonce!==nonce)throw fail('Rejection must use the original transaction nonce');
}

// A read-only diagnostic. A matching name never grants access or changes Safe selection rules.
export async function safeEnsStatus(value,{read=readEns}={}){
 const safe=currentSafes().find(s=>s.address.toLowerCase()===String(value).toLowerCase());
 if(!safe)throw fail('Choose a registered Bittrees Safe');
 const name=safe.projectSafe?safe.ens:safe.name;
 if(!name)return {status:'not-configured',name:null,address:safe.address};
 try{
  const observed=await read(name,{allowExternal:true});
  if(observed.resolution.status==='unavailable'||observed.status!=='observed')return {status:'unavailable',name,address:safe.address};
  const resolved=observed.resolution.address||null;
  return {status:resolved?.toLowerCase()===safe.address.toLowerCase()?'matching':'mismatch',name,address:safe.address,resolvedAddress:resolved,owner:observed.wrapper?.owner||observed.registryOwner||null,checkedAt:observed.checkedAt,blockNumber:observed.blockNumber};
 }catch{return {status:'unavailable',name,address:safe.address};}
}
