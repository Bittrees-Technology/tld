import {requireCompleteControllerContinuity,verifyControllerRegistry,verifyControllerPolicyRegistry} from './controller-registry-guard.mjs';
import {controllerResources,projectResource,requirePreparation} from './proposal-authority.mjs';
import {requireRegistryTransition} from './registry-transition.mjs';
import {controllerReceipt} from './controller-receipt.mjs';
import {NO_POLICY_EXPIRY} from '../shared/policy-expiry.mjs';
import {preparePackage,verifyPackageState} from './project-package.mjs';
import {ecosystemAccess} from './ecosystem-client.mjs';
import {policyImpact} from './policy-lifecycle.mjs';
import {verifyWalletMessage} from './signatures.mjs';
import {randomBytes,randomUUID,createHash} from 'node:crypto';
import {hashMessage,decodeEventLog,parseAbi} from 'viem';
import {canonical} from '../shared/signed-action.mjs';
import {ROOT,apply,decide,fail} from './policy.mjs';
import {ethereumClient,verifyRoot} from './membership.mjs';
import {policyTransaction,safeAbi,protocol,inspectProjectSafe} from './safes.mjs';
import {parsePolicy,policyMessage,policyDigest,currentPolicy,decide as sharedDecision} from './shared-authority.mjs';
export const governanceDigest=state=>createHash('sha256').update(canonical({roles:state.roles,permissions:state.permissions,grants:state.grants,blocks:state.blocks,...(state.projectSafes?.length?{projectSafes:state.projectSafes}:{}),...(state.projectDirectory?.length?{projectDirectory:state.projectDirectory}:{})})).digest('hex');
export const packageGovernanceDigest=state=>governanceDigest({...state,projectSafes:[]});
const proposalGovernanceDigest=(payload,state)=>payload.kind==='project-package'&&payload.governanceScope==='project-registration'?packageGovernanceDigest(state):governanceDigest(state);
// Derived from current authority on every read; historical signed payloads stay intact.
export function proposalLifecycle(proposal,{head,workspace,now=Date.now()}){
 if(['read-admission-capsule','read-admission-capsule-revocation','legacy-email-delivery-policy','legacy-email-delivery-revocation'].includes(proposal.payload?.kind))return {status:proposal.status,actionable:false,statusReason:'Managed by the separate read approval flow.'};
 if(proposal.status==='activated')return {status:'activated',actionable:false,statusReason:'Controller approval was verified and applied.'};
 const payload=proposal.payload;
 if(payload.kind==='shared-policy'||(payload.kind==='project-package'&&payload.document)){
  const doc=payload.document;
  if(doc.revision<=head.revision||doc.revision!==head.revision+1||doc.previousDigest!==head.digest)return {status:'superseded',actionable:false,statusReason:`The shared policy has advanced to revision ${head.revision}. This proposal cannot be applied. Prepare changes from the current policy.`};
  if(Date.parse(doc.expiresAt)<=now)return {status:'expired',actionable:false,statusReason:'This policy has expired. Prepare a new proposal.'};
 }
 if(payload.kind==='project-package'&&(workspace.document.projectSafes||[]).some(s=>(s.chainId??1)===1&&(s.project===payload.action?.project||s.address?.toLowerCase()===payload.action?.address?.toLowerCase())))return {status:'superseded',actionable:false,statusReason:'This project or Safe has already been registered. Reconcile the existing registration.'};
 if(payload.kind==='workspace-action'||payload.kind==='project-package'){
  if(payload.governanceDigest?payload.governanceDigest!==proposalGovernanceDigest(payload,workspace.document):payload.revision!==workspace.revision)return {status:'superseded',actionable:false,statusReason:'Workspace governance has changed. Prepare a new proposal against the current state.'};
  if(Date.parse(payload.expiresAt)<=now)return {status:'expired',actionable:false,statusReason:'This controller action has expired. Prepare a new proposal.'};
 }
 return {status:'prepared',actionable:true,statusReason:'Saved proposal. Signing, execution and finalized controller verification are separate steps.'};
}
export async function proposalContext(sql){
 const [[head],[workspace]]=await Promise.all([sql`SELECT revision,digest FROM roles_authority_head WHERE singleton=true`,sql`SELECT revision,document FROM tld_state WHERE singleton=true`]);
 return {head:head||{revision:0,digest:null},workspace};
}
export async function assertProposalCurrent(sql,proposal,{continuity=requireCompleteControllerContinuity}={}){
 const lifecycle=proposalLifecycle(proposal,await proposalContext(sql));
 if(!lifecycle.actionable)throw fail(lifecycle.statusReason,409);
 if(proposal.payload.kind==='shared-policy')requireRegistryTransition(proposal.payload.document,proposal.payload.registryTransition);
 if(proposal.payload.kind==='shared-policy'||(proposal.payload.kind==='project-package'&&proposal.payload.document))await continuity(null,proposal.payload.document,proposal.payload.registryTransition);
 return lifecycle;
}
export async function assertControllerTransactionCurrent(sql,hash){
 const proposals=await sql`SELECT * FROM tld_proposals WHERE safe_tx_hash=${hash}`;
 for(const proposal of proposals)await assertProposalCurrent(sql,proposal);
}
export async function authorityState(sql){const [head]=await sql`SELECT revision,digest FROM roles_authority_head WHERE singleton=true`;return {revision:head?.revision||0,digest:head?.digest||null,document:await currentPolicy(sql)};}
export async function accessFor(sql,state,principal,membership){
 const local=decide(state,principal,membership);if(principal===ROOT)return local;
 const shared=await ecosystemAccess('tld',[principal],{authenticatedWallet:principal}).catch(()=>({enrolled:true,authoritative:false,actions:[],expiresAt:0}));
 if(shared.enrolled){const admin=shared.authoritative&&shared.actions.includes('project.admin'),blocked=state.blocks.some(s=>s.principal===principal&&s.status!=='active');return {read:!blocked&&(admin||(membership.length>0&&local.read)),write:!blocked&&membership.length>0&&local.write,manage:!blocked&&admin,sharedAccess:shared,reason:'Shared Roles administration; Safe ownership is required for Safe operations'};}
 const p=await currentPolicy(sql);const [seen]=await sql`SELECT EXISTS(SELECT 1 FROM roles_authority_policies p,jsonb_array_elements(p.document->'scopes') s WHERE s->>'id'='tld' AND s->>'mode'='roles-authoritative') AS configured`;if(!seen?.configured)return local;if(!p?.scopes.some(s=>s.id==='tld'&&s.mode==='roles-authoritative'))return {read:false,write:false,manage:false,reason:'TLD scope removed from controller policy'};
 const check=action=>sharedDecision(p,{principal,scope:'tld',action,resource:'workspace'}).allowed;
 const suspended=p.suspensions.some(s=>s.principal===principal&&s.scope==='tld')||state.blocks.some(s=>s.principal===principal&&s.status!=='active');
 const active=Date.parse(p.expiresAt)>Date.now();
 return {read:active&&!suspended&&(check('site.read')||(membership.length>0&&local.read)),write:active&&!suspended&&(check('site.write')||(membership.length>0&&local.write)),manage:active&&!suspended&&check('roles.manage'),reason:'Controller-approved shared policy'};
}
export async function defaultPolicy(sql){const current=await authorityState(sql);if(current.document)return {...current.document,revision:current.revision+1,previousDigest:current.digest,issuedAt:new Date().toISOString(),expiresAt:NO_POLICY_EXPIRY,nonce:randomBytes(32).toString('hex')};
 const scopes=[['roles','roles.bittrees.eth','directory',['directory.read']],['tld','bittrees.eth','workspace',['site.read','site.write','roles.manage']],['gov','gov.bittrees.eth','community-registry',['community.roles.manage','community.moderation.manage','rooms.manage','rooms.propose']],['research','research.bittrees.eth','community-registry',['community.roles.manage','community.moderation.manage','rooms.manage','rooms.propose']],['capital','capital.bittrees.eth','snapshot',['snapshot.refresh']]];
 const expiresAt=NO_POLICY_EXPIRY,grantExpiry=new Date(Date.now()+30*86400000).toISOString();return {version:1,audience:'https://roles.bittrees.org',chainId:1,revision:1,previousDigest:null,issuedAt:new Date().toISOString(),expiresAt,nonce:randomBytes(32).toString('hex'),scopes:scopes.map(([id,domain])=>({id,domain,mode:'roles-authoritative'})),roles:scopes.map(([id,,resource,actions])=>({id:id+'.admin',scope:id,actions,authentication:'wallet'})),grants:scopes.map(([id,,resource])=>({id:id+'.controller',principal:ROOT,role:id+'.admin',resources:[resource],expiresAt:grantExpiry})),suspensions:[]};}
export async function verifyCurrentControllerRegistry(sql,{verify=verifyControllerRegistry}={}){
 const head=await authorityState(sql);
 if(!head.document||!head.digest)throw fail('Current controller policy is unavailable; registry verification is required.',409);
 const binding=await verify(head.document,head.digest);
 const [current]=await sql`SELECT revision,digest FROM roles_authority_head WHERE singleton=true`;
 if(current?.revision!==head.revision||current.digest!==head.digest)throw fail('The shared policy changed during registry verification. Refresh and recheck.',409);
 return binding;
}
export async function validateSharedPolicy(sql,input,registryTransition,{continuity=requireCompleteControllerContinuity,verifyCurrent=verifyCurrentControllerRegistry}={}){
 const doc=parsePolicy(input);requireRegistryTransition(doc,registryTransition);if(Buffer.byteLength(JSON.stringify(doc))>48000)throw fail('Policy too large');
 const head=await authorityState(sql);if(doc.revision!==head.revision+1||doc.previousDigest!==head.digest)throw fail('Policy revision changed. Refresh before approval.',409);
 await continuity(head.document,doc,registryTransition);await verifyCurrent(sql);
 const [administration]=await sql`SELECT document FROM roles_administration WHERE singleton=true`;
 return {impact:policyImpact(head.document,doc,administration?.document),document:doc,digest:policyDigest(doc),message:policyMessage(doc),currentRevision:head.revision,approvalRequired:true,validation:'schema-and-current-revision',warning:'Validation is not Safe approval or an execution simulation. Review enrolled scopes and retained administrators before signing.'};
}
export async function validatePreparedPolicy(sql,id,{verify=verifyRoot,transaction=policyTransaction,currentNonce=async()=>await(await protocol(ROOT)).getNonce(),continuity=requireCompleteControllerContinuity,verifyCurrent=verifyCurrentControllerRegistry}={}){
 if(!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(id||''))throw fail('Proposal ID required');
 const [proposal]=await sql`SELECT * FROM tld_proposals WHERE id=${id}`;
 if(!proposal||proposal.payload.kind!=='shared-policy'||proposal.status!=='prepared')throw fail('Prepared shared-policy proposal required',404);
 const validated=await validateSharedPolicy(sql,proposal.payload.document,proposal.payload.registryTransition,{continuity,verifyCurrent});
 if(validated.message!==proposal.message||validated.digest!==proposal.digest)throw fail('Stored policy does not match its approval message',409);
 await verify();const expected=await transaction(proposal.message,proposal.transaction_data.nonce);
 if(expected.safeTxHash!==proposal.safe_tx_hash||canonical(expected.transaction)!==canonical(proposal.transaction_data))throw fail('Stored transaction differs from the exact controller policy transaction',409);
 const nonce=await currentNonce();if(proposal.transaction_data.nonce<nonce)throw fail('Safe nonce has already been consumed',409);
 return {id,digest:proposal.digest,safeTxHash:proposal.safe_tx_hash,transaction:expected.transaction,currentNonce:nonce,validation:'policy-revision-message-transaction-and-nonce',safeApprovalRequired:true,simulation:false,warning:'No signing or execution occurred. Revalidate before signing; concurrent Safe proposals may still conflict.'};
}
export async function prepareProjectPackage(sql,input,actor,state,{prepare=preparePackage,legacyAccess=false,verifyCurrent=verifyCurrentControllerRegistry}={}){
 const resources=[projectResource(input.project)];
 if(input.document!==undefined)resources.push('shared-policy');
 await requirePreparation(sql,actor,resources,{legacyAccess});
 if(input.document!==undefined)requireCompleteControllerContinuity();
 await verifyCurrent(sql);
 return prepare(sql,input,actor,state,{validatePolicy:validateSharedPolicy,governanceDigest:packageGovernanceDigest,lifecycle:proposalLifecycle,context:await proposalContext(sql),verifyRoot});
}
export async function inspectRegistrationAction(action,inspect=inspectProjectSafe){
 const configs=action?.type==='safe.register-batch'?action.safes:['safe.register','safe.update'].includes(action?.type)?[Object.fromEntries(Object.entries(action).filter(([key])=>!['type','previousAddress'].includes(key)))]:[];
 if(!Array.isArray(configs)||configs.length>20)throw fail('Invalid Safe registration batch');
 for(const config of configs)await inspect(config);
}
export async function prepareController(sql,input,actor,state,{verify=verifyRoot,transaction=policyTransaction,legacyAccess=false,continuity=requireCompleteControllerContinuity,verifyCurrent=verifyCurrentControllerRegistry}={}){
 await requirePreparation(sql,actor,controllerResources(input),{legacyAccess});
 await verify();let payload,message;
 if(input.kind==='shared-policy'){
 const {document:doc}=await validateSharedPolicy(sql,input.document,input.registryTransition,{continuity,verifyCurrent});
 payload={kind:'shared-policy',document:doc,...(input.registryTransition?{registryTransition:requireRegistryTransition(doc,input.registryTransition)}:{})};message=policyMessage(doc);
 }else if(input.kind==='workspace-action'){
 await verifyCurrent(sql);
 await inspectRegistrationAction(input.action);
 apply(state.document,input.action,ROOT,decide(state.document,ROOT),randomUUID());
 payload={kind:'workspace-action',version:1,audience:'https://tld.bittrees.org',chainId:1,revision:state.revision,governanceDigest:governanceDigest(state.document),action:input.action,id:randomUUID(),nonce:randomBytes(32).toString('hex'),issuedAt:new Date().toISOString(),expiresAt:new Date(Date.now()+7*86400000).toISOString()};
 message='Bittrees TLD controller action v1\n'+canonical(payload);
 }else throw fail('Unknown controller approval type');
 const prepared=await transaction(message,input.nonce),id=randomUUID(),digest=createHash('sha256').update(message).digest('hex');
 await sql`INSERT INTO tld_proposals(id,actor,payload,message,digest,safe_tx_hash,transaction_data) VALUES(${id},${actor},${JSON.stringify(payload)}::jsonb,${message},${digest},${prepared.safeTxHash},${JSON.stringify(prepared.transaction)}::jsonb)`;
 return {id,digest,payload,...prepared};
}
export async function verifyExecution(proposal,txHash,{client=ethereumClient(),verify=verifyRoot,receiptFallback}={}){
 if(!/^0x[a-f0-9]{64}$/i.test(txHash||''))throw fail('Ethereum execution transaction hash required');
 await verify();const receipt=await controllerReceipt(txHash,client,{fallback:receiptFallback});
 if(receipt.status!=='success')throw fail('Execution transaction failed',409);
 const final=await client.getBlock({blockTag:'finalized'});if(receipt.blockNumber>final.number)throw fail('Execution is not finalized yet. Retry after Ethereum finality.',409);
 const canonicalBlock=await client.getBlock({blockNumber:receipt.blockNumber});if(canonicalBlock.hash!==receipt.blockHash)throw fail('Execution is no longer on the canonical chain',409);
 if(!canonicalBlock.transactions?.some(t=>(typeof t==='string'?t:t.hash)?.toLowerCase()===txHash.toLowerCase()))throw fail('Canonical block does not contain this controller execution',409);
 const success=receipt.logs.some(log=>{if(log.address.toLowerCase()!==ROOT)return false;try{const e=decodeEventLog({abi:log.topics.length===2?parseAbi(['event ExecutionSuccess(bytes32 indexed txHash,uint256 payment)']):safeAbi,data:log.data,topics:log.topics});return e.eventName==='ExecutionSuccess'&&e.args.txHash.toLowerCase()===proposal.safe_tx_hash.toLowerCase();}catch{return false;}});
 if(!success)throw fail('Receipt does not prove this controller proposal executed successfully',403);
 if(!await verifyWalletMessage({address:ROOT,message:proposal.message,signature:'0x',blockNumber:final.number},client))throw fail('Controller has not approved the exact policy message',403);
 return {transactionHash:txHash,blockNumber:receipt.blockNumber.toString(),blockHash:receipt.blockHash,finalizedBlockNumber:final.number.toString()};
}
export async function activateController(sql,id,txHash,{verify=verifyExecution,verifyRegistry=verifyControllerPolicyRegistry,recheck=false,continuity=requireCompleteControllerContinuity,verifyCurrent=verifyCurrentControllerRegistry}={}){
 const [proposal]=await sql`SELECT * FROM tld_proposals WHERE id=${id}`;if(!proposal)throw fail('Proposal not found',404);
 if(recheck){
  if(proposal.status!=='activated'||proposal.payload.kind!=='shared-policy')throw fail('Choose the currently enforced shared policy for rechecking',409);
  const p=parsePolicy(proposal.payload.document),digest=policyDigest(p),[head]=await sql`SELECT revision,digest FROM roles_authority_head WHERE singleton=true`;
  if(head?.revision!==p.revision||head.digest!==digest)throw fail('This approval is no longer the current shared policy',409);
  if(policyMessage(p)!==proposal.message)throw fail('Stored policy mismatch',503);
  requireRegistryTransition(p,proposal.payload.registryTransition);
  const savedHash=proposal.proof?.transactionHash;
  if(typeof savedHash!=='string'||(txHash&&txHash.toLowerCase()!==savedHash.toLowerCase()))throw fail('Use the saved controller execution receipt',409);
  const proof=await verify(proposal,savedHash),registryProof=await verifyRegistry(p,proposal.payload.registryTransition,digest);
  if(registryProof)proof.registryTransition=registryProof;
  const [current]=await sql`SELECT revision,digest FROM roles_authority_head WHERE singleton=true`;
  if(current?.revision!==p.revision||current.digest!==digest)throw fail('The shared policy changed during verification. Refresh and recheck.',409);
  return {status:'activated',id,revision:p.revision,proof,verified:true};
 }
 if(proposal.status==='activated'){
  const head=await authorityState(sql);
  if(proposal.payload.kind==='shared-policy'&&head.digest===proposal.digest)return activateController(sql,id,txHash,{verify,verifyRegistry,recheck:true,continuity,verifyCurrent});
  return {status:'activated',id,proof:proposal.proof,historical:true,verified:false};
 }
 await assertProposalCurrent(sql,proposal,{continuity});
 const proof=await verify(proposal,txHash);
 let revision;
 if(proposal.payload.kind==='project-package'){
 return activatePackage(sql,proposal,proof,{continuity,verifyCurrent});
 }else if(proposal.payload.kind==='shared-policy'){
 const p=parsePolicy(proposal.payload.document),digest=policyDigest(p);if(policyMessage(p)!==proposal.message)throw fail('Stored policy mismatch',503);
 await continuity(null,p,proposal.payload.registryTransition);
 const registryProof=await verifyRegistry(p,proposal.payload.registryTransition,digest);if(registryProof)proof.registryTransition=registryProof;
 const rows=await sql`WITH advanced AS (UPDATE roles_authority_head SET revision=${p.revision},digest=${digest} WHERE singleton=true AND revision=${p.revision-1} AND digest IS NOT DISTINCT FROM ${p.previousDigest} RETURNING revision), saved AS (INSERT INTO roles_authority_policies(digest,revision,document,signature) SELECT ${digest},revision,${JSON.stringify(p)}::jsonb,'0x' FROM advanced RETURNING revision), logged AS (INSERT INTO roles_audit(id,actor,action) SELECT gen_random_uuid(),${ROOT},${'tld_controller_policy:'+digest} FROM saved), marked AS (UPDATE tld_proposals SET status='activated',proof=${JSON.stringify(proof)}::jsonb WHERE id=${id} AND EXISTS(SELECT 1 FROM saved) RETURNING id) SELECT revision FROM saved`;
 if(!rows.length)throw fail('Shared policy advanced. Prepare a replacement proposal.',409);revision=rows[0].revision;
 }else{
 await verifyCurrent(sql);
 const p=proposal.payload;if(Date.parse(p.expiresAt)<=Date.now())throw fail('Controller action expired');
 const [state]=await sql`SELECT revision,document FROM tld_state WHERE singleton=true`;if(p.governanceDigest?governanceDigest(state.document)!==p.governanceDigest:state.revision!==p.revision)throw fail('Governance changed. Prepare a new proposal.',409);
 await inspectRegistrationAction(p.action);
 const next=apply(state.document,p.action,ROOT,decide(state.document,ROOT),p.id);
 const rows=await sql`WITH changed AS (UPDATE tld_state SET document=${JSON.stringify(next)}::jsonb,revision=revision+1 WHERE singleton=true AND revision=${state.revision} RETURNING revision),logged AS (INSERT INTO tld_audit(id,actor,action,revision) SELECT ${p.id},${ROOT},${JSON.stringify({...p.action,controllerTransaction:txHash})}::jsonb,revision FROM changed RETURNING revision),marked AS (UPDATE tld_proposals SET status='activated',proof=${JSON.stringify(proof)}::jsonb WHERE id=${id} AND EXISTS(SELECT 1 FROM logged)) SELECT revision FROM logged`;
 if(!rows.length)throw fail('Workspace changed. Prepare a new proposal.',409);revision=rows[0].revision;
 }
 return {status:'activated',id,revision,proof};
}
export async function synchronizeController(sql,{continuity=requireCompleteControllerContinuity}={}){
 const context=await proposalContext(sql);
 const candidates=await sql`SELECT * FROM tld_proposals WHERE status='prepared' ORDER BY checked_at ASC NULLS FIRST,created_at ASC`;
 const pending=candidates.filter(p=>proposalLifecycle(p,context).actionable).slice(0,2);
 const outcomes=[];
 for(const p of pending){
  if(p.payload.kind==='shared-policy'||(p.payload.kind==='project-package'&&p.payload.document)){
   try{await continuity(null,p.payload.document,p.payload.registryTransition);}catch(e){outcomes.push({id:p.id,status:'pending',reason:e.message});continue;}
  }
  await sql`UPDATE tld_proposals SET checked_at=now() WHERE id=${p.id}`;
  try{const {safeRequest}=await import('./safes.mjs');const tx=await safeRequest(`/api/v1/multisig-transactions/${p.safe_tx_hash}/`);
   if(!tx.isExecuted||!tx.isSuccessful||!tx.transactionHash){outcomes.push({id:p.id,status:'awaiting-execution'});continue;}
   outcomes.push(await activateController(sql,p.id,tx.transactionHash));
  }catch(e){outcomes.push({id:p.id,status:'pending',reason:e.status===409?e.message:'Approval not ready or source unavailable'});}
 }
 return {checked:outcomes.length,outcomes};
}

export async function activatePackage(sql,proposal,proof,{verifyState=verifyPackageState,continuity=requireCompleteControllerContinuity,verifyCurrent=verifyCurrentControllerRegistry}={}){
 const p=proposal.payload;
 if(p.document)await continuity(null,p.document);
 await verifyCurrent(sql);
 if(proposal.message!=='Bittrees project package v1\n'+canonical(p))throw fail('Stored project package mismatch',503);
 await verifyState(p,BigInt(proof.finalizedBlockNumber),{verifyMessage:verifyWalletMessage});
 const [state]=await sql`SELECT revision,document FROM tld_state WHERE singleton=true`;
 if(proposalGovernanceDigest(p,state.document)!==p.governanceDigest||Date.parse(p.expiresAt)<=Date.now())throw fail('Project package is stale or expired.',409);
 const next=apply(state.document,p.action,ROOT,decide(state.document,ROOT),p.id);
 const doc=p.document?parsePolicy(p.document):null,digest=doc?policyDigest(doc):null;
 // Lock both heads before either write; the same eligibility row gates every mutation.
 const rows=await sql`WITH workspace AS MATERIALIZED (SELECT revision FROM tld_state WHERE singleton=true FOR UPDATE), head AS MATERIALIZED (SELECT revision,digest FROM roles_authority_head WHERE singleton=true FOR UPDATE), eligible AS MATERIALIZED (SELECT workspace.revision FROM workspace CROSS JOIN head WHERE workspace.revision=${state.revision} AND (${!doc} OR (head.revision=${doc?doc.revision-1:0} AND head.digest IS NOT DISTINCT FROM ${doc?.previousDigest||null}))), changed AS (UPDATE tld_state SET document=${JSON.stringify(next)}::jsonb,revision=tld_state.revision+1 WHERE singleton=true AND EXISTS(SELECT 1 FROM eligible) RETURNING revision), advanced AS (UPDATE roles_authority_head SET revision=${doc?.revision||0},digest=${digest} WHERE singleton=true AND ${!!doc} AND EXISTS(SELECT 1 FROM changed) RETURNING revision), saved AS (INSERT INTO roles_authority_policies(digest,revision,document,signature) SELECT ${digest},revision,${JSON.stringify(doc)}::jsonb,'0x' FROM advanced RETURNING revision), policy_audit AS (INSERT INTO roles_audit(id,actor,action) SELECT gen_random_uuid(),${ROOT},${'tld_controller_policy:'+digest} FROM saved), logged AS (INSERT INTO tld_audit(id,actor,action,revision) SELECT ${p.id},${ROOT},${JSON.stringify({...p.action,controllerTransaction:proof.transactionHash,package:true})}::jsonb,revision FROM changed RETURNING revision), marked AS (UPDATE tld_proposals SET status='activated',proof=${JSON.stringify(proof)}::jsonb WHERE id=${proposal.id} AND EXISTS(SELECT 1 FROM logged) RETURNING id) SELECT revision FROM logged`;
 if(!rows.length)throw fail('Workspace or policy changed. Reconcile this package before activation.',409);
 return {status:'activated',id:proposal.id,revision:rows[0].revision,policyRevision:doc?.revision||null,proof};
}
