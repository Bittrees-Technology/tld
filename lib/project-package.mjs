import {policyExpirySeconds} from '../shared/policy-expiry.mjs';
import {randomBytes,randomUUID,createHash} from 'node:crypto';
import {z} from 'zod';
import {encodeFunctionData,parseAbi,namehash,hashMessage,keccak256,zeroAddress} from 'viem';
import Safe,{getSignMessageLibContract} from '@safe-global/protocol-kit';
import {ROOT,apply,decide,fail} from './policy.mjs';
import {canonical} from '../shared/signed-action.mjs';
import {networkClient,networkRpc} from './safe-network.mjs';
import {protocol,nextSafeNonce,describeTransaction} from './safes.mjs';
import {ENS_REGISTRY,NAME_WRAPPER} from './live.mjs';
import {policyMessage} from './shared-authority.mjs';
import registry from '../shared/site-authority-deployment.json' with {type:'json'};
export const packageSchema=z.object({project:z.string().regex(/^[a-z][a-z0-9-]{1,47}$/),label:z.string().trim().min(1).max(80),ens:z.string().regex(/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.bittrees\.eth$/),address:z.string().regex(/^0x[a-fA-F0-9]{40}$/).optional(),createSafe:z.boolean().default(false),document:z.unknown().optional()}).strict().refine(x=>Boolean(x.address)!==x.createSafe,'Choose an existing Safe or create a new Safe');
export const packageAbi=parseAbi(['function owner(bytes32) view returns(address)','function resolver(bytes32) view returns(address)','function getData(uint256) view returns(address,uint32,uint64)','function addr(bytes32) view returns(address)','function setAddr(bytes32,address)','function setSubnodeRecord(bytes32,string,address,address,uint64,uint32,uint64) returns(bytes32)','function setSubnodeOwner(bytes32,string,address,uint32,uint64) returns(bytes32)','function getOwners() view returns(address[])','function getThreshold() view returns(uint256)','function setPolicy(bytes32,uint64)','function policyDigest() view returns(bytes32)','function policyExpiresAt() view returns(uint64)','function signMessage(bytes)','function simulateAndRevert(address,bytes)']);
const call=(to,fn,args)=>({to,value:'0',operation:0,data:encodeFunctionData({abi:packageAbi,functionName:fn,args})});
export function ensCalls({ens,address,parentOwner,owner,resolver,addressRecord,parentExpiry}){
 if(parentOwner.toLowerCase()!==ROOT)throw fail('The root Safe must control this wrapped parent. Separate parent approval is required.',409);
 const labels=ens.split('.'),label=labels.shift(),parent=namehash(labels.join('.')),node=namehash(ens);
 if(owner.toLowerCase()===address.toLowerCase()&&addressRecord?.toLowerCase()===address.toLowerCase())return [];
 if(owner!==zeroAddress&&owner.toLowerCase()!==ROOT)throw fail('ENS is already controlled by another account. Review its existing authority separately.',409);
 if(resolver===zeroAddress)throw fail('The parent needs a verified resolver before preparing this package.',409);
 return [call(NAME_WRAPPER,'setSubnodeRecord',[parent,label,ROOT,resolver,0n,0,BigInt(parentExpiry)]),call(resolver,'setAddr',[node,address]),call(NAME_WRAPPER,'setSubnodeOwner',[parent,label,address,0,BigInt(parentExpiry)])];
}
export function simulationResult(error){
 let e=error;for(let i=0;e&&i<12;i++,e=e.cause){const data=typeof e.data==='string'?e.data:e.data?.data;if(typeof data==='string'&&/^0x[0-9a-f]+$/i.test(data)&&data.length>=130){const success=BigInt('0x'+data.slice(2,66)),length=BigInt('0x'+data.slice(66,130));if(success===1n&&length===0n&&data.length===130)return true;}}
 return false;
}
export async function simulatePackage(client,transaction){
 // StorageAccessible deliberately reverts after simulating the batch in Safe storage.
 try{await client.call({to:ROOT,data:encodeFunctionData({abi:packageAbi,functionName:'simulateAndRevert',args:[transaction.to,transaction.data]})});}catch(e){if(simulationResult(e))return {passed:true,readOnly:true};throw fail('Atomic package simulation failed or RPC did not return a verifiable simulation result.',409);}
 throw fail('Simulation did not return the expected revert proof.',409);
}
export async function buildProjectPlan(input,{client=networkClient(1),create=async config=>{const saltNonce=BigInt('0x'+randomBytes(16).toString('hex')).toString();const safe=await Safe.init({provider:networkRpc(1),predictedSafe:{safeAccountConfig:{owners:[ROOT],threshold:1},safeDeploymentConfig:{safeVersion:'1.4.1',saltNonce}}});return {address:await safe.getAddress(),transaction:await safe.createSafeDeploymentTransaction(),saltNonce};}}={}){
 const config=packageSchema.parse(input);const expected=['technology','business','community'].includes(config.project)?config.project+'.gov.bittrees.eth':config.project+'.bittrees.eth';if(config.ens!==expected)throw fail('ENS must match this project: '+expected,409);if(await client.getChainId()!==1)throw fail('Ethereum mainnet required');
 const block=await client.getBlock({blockTag:'latest'}),read=(address,functionName,args=[])=>client.readContract({address,abi:packageAbi,functionName,args,blockNumber:block.number});
 let address=config.address?.toLowerCase(),deployment=null,owners,threshold;
 if(config.createSafe){deployment=await create(config);address=deployment.address.toLowerCase();if((await client.getCode({address,blockNumber:block.number})||'0x')!=='0x')throw fail('Predicted Safe is already deployed. Reconcile it before preparing.',409);owners=[ROOT];threshold=1;}
 else{const existing=await protocol(address);await existing.getOwners();owners=(await read(address,'getOwners')).map(x=>x.toLowerCase());threshold=Number(await read(address,'getThreshold'));if(!owners.length||threshold<1||threshold>owners.length)throw fail('Invalid Safe configuration');}
 const parent=config.ens.split('.').slice(1).join('.'),parentNode=namehash(parent),node=namehash(config.ens);
 if((await read(ENS_REGISTRY,'owner',[parentNode])).toLowerCase()!==NAME_WRAPPER.toLowerCase())throw fail('This package requires a wrapped ENS parent.',409);
 const [parentOwner,,parentExpiry]=await read(NAME_WRAPPER,'getData',[BigInt(parentNode)]);if(parentExpiry<=block.timestamp)throw fail('ENS parent has expired.',409);const registryOwner=await read(ENS_REGISTRY,'owner',[node]);let owner=registryOwner;
 if(registryOwner.toLowerCase()===NAME_WRAPPER.toLowerCase()){const data=await read(NAME_WRAPPER,'getData',[BigInt(node)]);owner=data[0];if(data[1]!==0)throw fail('Existing ENS restrictions require separate review.',409);}
 const existingResolver=await read(ENS_REGISTRY,'resolver',[node]),resolver=await read(ENS_REGISTRY,'resolver',[parentNode]);const addressRecord=existingResolver===zeroAddress?zeroAddress:await read(existingResolver,'addr',[node]);
 if((await client.getCode({address:existingResolver===zeroAddress?resolver:existingResolver,blockNumber:block.number})||'0x')==='0x')throw fail('ENS resolver is not deployed.',409);
 const ens=ensCalls({ens:config.ens,address,parentOwner,owner,resolver:existingResolver===zeroAddress?resolver:existingResolver,addressRecord,parentExpiry});
 const calls=deployment?[{to:deployment.transaction.to,value:'0',data:deployment.transaction.data,operation:0},...ens]:ens;
 return {config:{chainId:1,project:config.project,label:config.label,ens:config.ens,address},owners,threshold,calls,deploying:Boolean(deployment),saltNonce:deployment?.saltNonce||null,ensChanges:ens.length>0,observedBlock:String(block.number)};
}
export async function preparePackage(sql,input,actor,state,{validatePolicy,governanceDigest,lifecycle,context,verifyRoot}){
 const config=packageSchema.parse(input);await verifyRoot();
 const pending=await sql`SELECT * FROM tld_proposals WHERE status='prepared'`;
 for(const p of pending){if(!lifecycle(p,context).actionable)continue;const project=p.payload.plan?.config.project||p.payload.action?.project;if(project===config.project||(config.document&&(p.payload.kind==='shared-policy'||p.payload.document)))throw fail('A related approval is already pending. Finalize or reconcile it before preparing a package.',409);}
 const reviewed=config.document?await validatePolicy(sql,config.document):null;
 const plan=await buildProjectPlan(config);const action={type:'safe.register',...plan.config};apply(state.document,action,ROOT,decide(state.document,ROOT),randomUUID());
 const calls=[...plan.calls],client=networkClient(1),kit=await protocol(ROOT);
 if(reviewed){await verifyRegistry(client);calls.push(call(registry.address,'setPolicy',['0x'+reviewed.digest,policyExpirySeconds(reviewed.document.expiresAt)]));}
 const id=randomUUID(),payload={kind:'project-package',version:1,governanceScope:'project-registration',audience:'https://tld.bittrees.org',chainId:1,id,governanceDigest:governanceDigest(state.document),issuedAt:new Date().toISOString(),expiresAt:new Date(Date.now()+7*86400000).toISOString(),plan,action,document:reviewed?.document||null,calls};
 const message='Bittrees project package v1\n'+canonical(payload);const lib=await getSignMessageLibContract({safeProvider:kit.getSafeProvider(),safeVersion:kit.getContractVersion()});
 const libAddress=await lib.getAddress();
 const approvals=[message,...(reviewed?[policyMessage(reviewed.document)]:[])].map(m=>({...call(libAddress,'signMessage',[hashMessage(m)]),operation:1}));
 const tx=await kit.createTransaction({transactions:[...calls,...approvals],onlyCalls:false,options:{nonce:await nextSafeNonce(ROOT,kit)}});
 const prepared=await describeTransaction(ROOT,tx.data);const simulation=await simulatePackage(client,prepared.transaction);
 const digest=createHash('sha256').update(message).digest('hex');await sql`INSERT INTO tld_proposals(id,actor,payload,message,digest,safe_tx_hash,transaction_data) VALUES(${id},${actor},${JSON.stringify(payload)}::jsonb,${message},${digest},${prepared.safeTxHash},${JSON.stringify(prepared.transaction)}::jsonb)`;
 return {...prepared,id,kind:'project-package',message,payload,simulation,summary:{project:config.project,address:plan.config.address,ens:config.ens,deploying:plan.deploying,owners:plan.owners,threshold:plan.threshold,ensChanges:plan.ensChanges,policyRevision:reviewed?.document.revision||null,impact:reviewed?.impact||null,calls:calls.length+approvals.length}};
}

export async function verifyPackageState(payload,blockNumber,{client=networkClient(1),verifyMessage}={}){
 if(payload.kind!=='project-package'||payload.version!==1||payload.chainId!==1||payload.audience!=='https://tld.bittrees.org')throw fail('Invalid project package',409);
 const plan=payload.plan,address=plan.config.address,node=namehash(plan.config.ens);
 const read=(target,functionName,args=[])=>client.readContract({address:target,abi:packageAbi,functionName,args,blockNumber});
 const owners=(await read(address,'getOwners')).map(x=>x.toLowerCase()).sort(),threshold=Number(await read(address,'getThreshold'));
 if(canonical(owners)!==canonical([...plan.owners].map(x=>x.toLowerCase()).sort())||threshold!==plan.threshold)throw fail('Project Safe owners or threshold differ from the approved package.',409);
 if((await read(ENS_REGISTRY,'owner',[node])).toLowerCase()!==NAME_WRAPPER.toLowerCase()||(await read(NAME_WRAPPER,'getData',[BigInt(node)]))[0].toLowerCase()!==address.toLowerCase())throw fail('Project Safe does not own the approved ENS name.',409);
 const resolver=await read(ENS_REGISTRY,'resolver',[node]);
 if(resolver===zeroAddress||(await read(resolver,'addr',[node])).toLowerCase()!==address.toLowerCase())throw fail('ENS address record does not match the approved Safe.',409);
 if(payload.document){
  await verifyRegistry(client,blockNumber);
  // Use the canonical policy digest rather than relying on registry events alone.
  const {policyDigest}=await import('./shared-authority.mjs');
  if((await read(registry.address,'policyDigest')).toLowerCase()!=='0x'+policyDigest(payload.document)||await read(registry.address,'policyExpiresAt')!==policyExpirySeconds(payload.document.expiresAt))throw fail('Registry policy differs from the approved package.',409);
  if(!verifyMessage||!await verifyMessage({address:ROOT,message:policyMessage(payload.document),signature:'0x',blockNumber},client))throw fail('Exact shared policy approval is missing.',403);
 }
 return true;
}

async function verifyRegistry(client,blockNumber){
 for(const [address,hash] of [[registry.address,registry.runtimeCodeHash],[registry.implementation,registry.implementationCodeHash],[registry.proxyAdmin,registry.proxyAdminCodeHash]]){
  const code=await client.getCode({address,blockNumber});if(!code||code==='0x'||keccak256(code)!==hash)throw fail('Authority registry code differs from the reviewed deployment.',409);
 }
 for(const [slot,address] of [['0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc',registry.implementation],['0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103',registry.proxyAdmin]]){
  const value=await client.getStorageAt({address:registry.address,slot,blockNumber});if(value?.slice(-40).toLowerCase()!==address.slice(2).toLowerCase())throw fail('Authority registry implementation or administrator changed.',409);
 }
}
