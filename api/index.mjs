import {preparationOptions,projectResource,requirePreparation,safeResource} from '../lib/proposal-authority.mjs';
import {tldPublicationDatabase} from '../lib/tld-publication-database.mjs';
import {readAssuranceHttp} from '../lib/read-assurance-http.mjs';
import {readAssuranceConfigured,isReadAssuranceKind} from '../lib/read-assurance-runtime.mjs';
import {projectRolePackageStatus, verifyProjectRoleExecution} from '../lib/project-role-review.mjs';
import {observeProject} from '../lib/project-observations.mjs';
import {projectSafeDirectory} from '../lib/project-directory.mjs';
import {proposalLifecycle,assertProposalCurrent,assertControllerTransactionCurrent} from '../lib/controller.mjs';
import {withSafeNetwork,safeNetwork} from '../lib/safe-network.mjs';
import {tldSso} from '../lib/shared-sign-in.mjs';
import {nodeRequest,nodeResponse,suppressSso} from '../shared/sso/client.mjs';
import {administrationTemplate,administrationBoundaries} from '../lib/administration-template.mjs';
import {buildBootstrapPolicy} from '../lib/bootstrap-policy.mjs';
import {mcpHttp} from '../lib/mcp-http.mjs';
import {issueMcpCredential,listMcpCredentials,revokeMcpCredential} from '../lib/mcp-credentials.mjs';
import {invalidateSafeObservations} from '../lib/live.mjs';
import {memberNames} from '../lib/member-names.mjs';
import {prepareCapital,submitCapital} from '../lib/capital-actions.mjs';
import {verifyWalletMessage} from '../lib/signatures.mjs';
import {generateTypedData} from '@safe-global/protocol-kit';
import {hashMessage} from 'viem';
import {safeEnsStatus,registeredSafes,withSafeRegistry,inspectProjectSafe,prepareProjectSafe,SAFES,describeTransaction,safeDashboard,prepareTransaction,publishTransaction,transactionDetail,confirmTransaction,executionTransaction,executionReceipt,delegateTypedData,delegateAction,protocol} from '../lib/safes.mjs';
import {synchronizeController,accessFor,authorityState,defaultPolicy,validateSharedPolicy,prepareProjectPackage,prepareController,activateController} from '../lib/controller.mjs';
import {handleRoleFeed} from '../lib/roles-feed.mjs';
import {neon} from '@neondatabase/serverless';
import {randomBytes,createHash,randomUUID,timingSafeEqual} from 'node:crypto';
import {createSiweMessage} from 'viem/siwe';
import {getAddress} from 'viem';
import {ROOT,SOURCES,decide,apply,fail} from '../lib/policy.mjs';
import {membershipSources,displaySources,memberships,ethereumClient,verifyRoot} from '../lib/membership.mjs';
const origin=()=>process.env.APP_ORIGIN||'https://tld.bittrees.org',hash=v=>createHash('sha256').update(v).digest('hex'),token=()=>randomBytes(32).toString('hex');
const cookie=(req,name)=>String(req.headers.cookie||'').split(';').map(v=>v.trim()).find(v=>v.startsWith(name+'='))?.slice(name.length+1)||'';
const setCookie=(res,name,value,age)=>res.setHeader('Set-Cookie',`${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`);
export default async function handler(req,res){
 const startedAt=Date.now();
 res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');
 const send=(code,value)=>res.status(code).json(JSON.parse(JSON.stringify(value,(_,v)=>typeof v==='bigint'?v.toString():v)));
 try{
 const route=new URL(req.url,origin()).pathname.replace(/^\/api\/?/,'');
 if(route.startsWith('controller/read-assurance/')&&process.env.TLD_READ_ASSURANCE_ADMIN_ENABLED!=='1')return send(404,{error:'Not found'});
 if(route==='shared-roles-health'&&req.method==='GET')return send(200,{protocol:'bittrees-roles-ecosystem-v1',project:'tld',configured:!!process.env.ROLES_ECOSYSTEM_REQUEST_PRIVATE_KEY&&!!process.env.ROLES_ECOSYSTEM_DECISION_PUBLIC_KEY});
 if(route==='health'&&req.method==='GET')return send(200,{ok:true,site:'tld.bittrees.org',controller:'bittrees.eth',scope:'controller-signed-connected-policy',safeDashboard:true,projectRolePackage:projectRolePackageStatus(),mcp:{endpoint:"/api/mcp",mode:"authenticated-preparation-only",safeApprovalRequired:true}});
 if(route==='mcp')return mcpHttp(req,res,{sql:process.env.DATABASE_URL?neon(process.env.DATABASE_URL):null,origin:origin()});
 if(route==='roles-feed')return handleRoleFeed(req,res);
 if(route.startsWith('sso/')){
  const sql=process.env.DATABASE_URL?neon(process.env.DATABASE_URL):null;
  if(process.env.BITTREES_SSO_ENABLED==='1'&&sql){
   const key=hash(`sso|${req.headers['x-forwarded-for']||'unknown'}|${Math.floor(Date.now()/600000)}`);
   const [limit]=await sql`INSERT INTO tld_limits(key,count,expires_at) VALUES(${key},1,now()+interval '10 minutes') ON CONFLICT(key) DO UPDATE SET count=tld_limits.count+1 RETURNING count`;
   if(limit.count>100)throw fail('Too many requests. Retry shortly.',429);
  }
  return nodeResponse(await tldSso(sql)(await nodeRequest(req,origin())),res);
 }

 if(route==='workspace'&&req.method==='GET'&&!/^[0-9a-f]{64}$/.test(cookie(req,'__Host-tld')))throw fail('Connect and sign in to access the workspace.',401);
 if(!['GET','POST'].includes(req.method))return send(405,{error:'Method not allowed'});
 if(req.method==='POST'&&req.headers.origin!==origin())throw fail('Request origin rejected',403);
 if(!process.env.DATABASE_URL)throw fail('Storage is not configured',503);
 const sql=neon(process.env.DATABASE_URL);
 let body=req.body||{};if(Buffer.byteLength(typeof body==='string'?body:JSON.stringify(body))>96000)throw fail('Request too large',413);
 if(typeof body==='string'){try{body=JSON.parse(body||'{}');}catch{throw fail('Invalid JSON');}}
 if(!body||typeof body!=='object'||Array.isArray(body))throw fail('Invalid request');
 if(req.method==='POST'){
 const key=hash(`${route}|${req.headers['x-forwarded-for']||'unknown'}|${Math.floor(Date.now()/300000)}`);
 const [limit]=await sql`INSERT INTO tld_limits(key,count,expires_at) VALUES(${key},1,now()+interval '5 minutes') ON CONFLICT(key) DO UPDATE SET count=tld_limits.count+1 RETURNING count`;
 if(limit.count>40)throw fail('Too many requests. Try again in five minutes.',429);
 }
 if(route==='cron/policies'&&req.method==='GET'){const expected='Bearer '+(process.env.CRON_SECRET||'');const actual=String(req.headers.authorization||'');if(!process.env.CRON_SECRET||Buffer.byteLength(expected)!==Buffer.byteLength(actual)||!timingSafeEqual(Buffer.from(expected),Buffer.from(actual)))throw fail('Unauthorized',401);return send(200,await synchronizeController(sql));}
 if(route==='auth/challenge'&&req.method==='POST'){
 let address;try{address=getAddress(String(body.address).toLowerCase());}catch{throw fail('Valid Ethereum address required');}
 const nonce=token(),message=createSiweMessage({address,chainId:1,domain:new URL(origin()).host,uri:origin(),version:'1',nonce,statement:'Sign in to the TLD Bittrees workspace.',issuedAt:new Date(),expirationTime:new Date(Date.now()+300000)});
 await sql`DELETE FROM tld_challenges WHERE expires_at<now()`;
 await sql`DELETE FROM tld_sessions WHERE expires_at<now()`;
 await sql`DELETE FROM tld_limits WHERE expires_at<now()`;
 await sql`INSERT INTO tld_challenges(hash,address,message,expires_at) VALUES(${hash(nonce)},${address.toLowerCase()},${message},now()+interval '5 minutes')`;
 setCookie(res,'__Host-tld-nonce',nonce,300);const kit=address.toLowerCase()===ROOT?await protocol(ROOT):null;return send(200,{message,...(kit?{controllerTypedData:generateTypedData({safeAddress:ROOT,safeVersion:kit.getContractVersion(),chainId:1n,data:message}),controllerOwners:await kit.getOwners(),controllerThreshold:await kit.getThreshold()}: {})});
 }
 if(route==='auth/verify'&&req.method==='POST'){
 const nonce=cookie(req,'__Host-tld-nonce');if(!nonce)throw fail('Sign-in challenge expired',401);
 const [challenge]=await sql`DELETE FROM tld_challenges WHERE hash=${hash(nonce)} AND expires_at>now() RETURNING address,message`;
 if(!challenge||typeof body.signature!=='string'||!/^0x[0-9a-f]*$/i.test(body.signature))throw fail('Invalid sign-in challenge',401);
 if(!await verifyWalletMessage({address:challenge.address,message:challenge.message,signature:body.signature}))throw fail('Signature rejected',401);
 const [state]=await sql`SELECT document FROM tld_state WHERE singleton=true`;
 if(challenge.address===ROOT)await verifyRoot();
 const sources=challenge.address===ROOT?[]:await membershipSources(),access=await accessFor(sql,state.document,challenge.address,memberships(challenge.address,sources));
 if(!access.read)throw fail('This wallet has no active TLD access.',403);
 const sid=token();
 if(challenge.address===ROOT&&process.env.TLD_READ_ASSURANCE_ADMIN_ENABLED==='1'){
  const proofDigest=hash(JSON.stringify({method:'tld-native-root-safe-v1',principal:ROOT,message:challenge.message,signature:body.signature}));
  await sql.transaction([
   sql.query("INSERT INTO public.tld_sessions(hash,principal,expires_at,authenticated_at) VALUES($1,$2,now()+interval '8 hours',now())",[hash(sid),ROOT]),
   sql.query("INSERT INTO public.tld_read_native_sessions(session_hash,principal,authenticated_at,expires_at,method,proof_digest) SELECT hash,principal,authenticated_at,expires_at,'tld-native-root-safe-v1',$2 FROM public.tld_sessions WHERE hash=$1",[hash(sid),proofDigest])
  ]);
 }else await sql`INSERT INTO tld_sessions(hash,principal,expires_at,authenticated_at) VALUES(${hash(sid)},${challenge.address},now()+interval '8 hours',now())`;
 setCookie(res,'__Host-tld',sid,28800);return send(200,{ok:true});
 }
 if(route==='auth/logout'&&req.method==='POST'){await sql`DELETE FROM tld_sessions WHERE hash=${hash(cookie(req,'__Host-tld'))}`;setCookie(res,'__Host-tld','',0);suppressSso(res,origin(),'bt-sso-tld');return send(200,{ok:true});}
 const [session]=await sql`SELECT principal,authenticated_at FROM tld_sessions WHERE hash=${hash(cookie(req,'__Host-tld'))} AND expires_at>now()`;
 if(!session)throw fail('Connect and sign in to access the workspace.',401);
 if(route.startsWith('controller/read-assurance/')){const result=await readAssuranceHttp(route,{method:req.method,body,session,sessionHash:hash(cookie(req,'__Host-tld')),tldDb:tldPublicationDatabase(sql),startedAt});return send(result.status,result.body);}
 const [state]=await sql`SELECT revision,document FROM tld_state WHERE singleton=true`;
 if(session.principal===ROOT)await verifyRoot();
 const sources=await membershipSources(),member=memberships(session.principal,sources),access=await accessFor(sql,state.document,session.principal,member);
 if(!access.read)throw fail('Access is paused, revoked, or no longer verified.',403);
 const preparationAccess={legacyAccess:Boolean(access.write||access.manage)};
 if(route==='mcp/connections'&&req.method==='GET')return send(200,{items:await listMcpCredentials(sql,session.principal),canPrepare:Boolean(access.write||access.manage)});
 if(route==='mcp/connections'&&req.method==='POST')return send(200,await issueMcpCredential(sql,hash(cookie(req,'__Host-tld')),body));
 if(route==='mcp/revoke'&&req.method==='POST')return send(200,await revokeMcpCredential(sql,session.principal,body.id));
 if(route==='members/names'&&req.method==='POST'){
 const allowed=new Set([ROOT,...state.document.grants.map(g=>g.principal),...state.document.blocks.map(b=>b.principal),...sources.flatMap(s=>[...s.owners,...s.proposers.map(p=>p.address)])].map(a=>a.toLowerCase()));
 if(!Array.isArray(body.addresses)||body.addresses.length>20||body.addresses.some(a=>typeof a!=='string'||!/^0x[a-f0-9]{40}$/i.test(a)||!allowed.has(a.toLowerCase())))throw fail('Choose up to 20 member wallets');
 return send(200,{names:await memberNames([...new Set(body.addresses.map(a=>a.toLowerCase()))])});
 }
 if(route.startsWith('safe/'))return await withSafeNetwork(req.method==='GET'?(new URL(req.url,origin()).searchParams.get('chainId')||1):(body.chainId??1),()=>withSafeRegistry(registeredSafes(state.document),async()=>{
 if(route==='safe/project-status'&&req.method==='POST'){
 if(!Array.isArray(body.projects)||body.projects.length<1||body.projects.length>3||body.projects.some(id=>typeof id!=='string'))throw fail('Choose up to three projects');
 const rows=projectSafeDirectory(registeredSafes(state.document),safeNetwork().id,state.document.projectDirectory||[]);
 const selected=body.projects.map(id=>rows.find(p=>p.id===id));if(selected.some(p=>!p))throw fail('Unknown project');
 return send(200,{items:await Promise.all(selected.map(async p=>({project:p.id,ens:p.ens,...await observeProject(p,safeNetwork().id)})))});
 }
 if(route==='safe/ens'&&req.method==='GET')return send(200,await safeEnsStatus(new URL(req.url,origin()).searchParams.get('safe')));
 if(route==='safe/inspect'&&req.method==='POST')return send(200,await inspectProjectSafe(body));
 if(route==='safe/create'&&req.method==='POST'){
  if(!access.write&&!access.manage)throw fail('Preparation access required',403);
  await requirePreparation(sql,session.principal,[projectResource(body.project)],preparationAccess);
  return send(200,await prepareProjectSafe(body));
 }
 if(route==='safe/dashboard'&&req.method==='GET'){
 const q=new URL(req.url,origin()).searchParams;const offset=Number(q.get('offset')||0);if(!Number.isSafeInteger(offset)||offset<0||offset>10000)throw fail('Invalid page');return send(200,await safeDashboard(String(q.get('safe')).toLowerCase(),q.get('view')==='history'?'history':'pending',offset));
 }
 if(route==='safe/receipt'&&req.method==='POST'){const result=await executionReceipt(body);if(result.status!=='pending')invalidateSafeObservations();return send(200,result);}
 if(route==='safe/detail'&&req.method==='POST')return send(200,await transactionDetail(String(body.safe).toLowerCase(),body.hash));
 if(['safe/describe','safe/prepare'].includes(route)&&req.method==='POST'){
  // Both routes build signing data from caller input. Stored proposal review is separate.
  const target=safeResource(registeredSafes(state.document),safeNetwork().id,body.safe);
  await requirePreparation(sql,session.principal,[target],preparationAccess);
  if(route==='safe/prepare')return send(200,await prepareTransaction(body));
  const tx=await describeTransaction(body.safe,body.transaction);
  if(safeNetwork().id===1&&body.safe.toLowerCase()===ROOT)await assertControllerTransactionCurrent(sql,tx.safeTxHash);
  return send(200,tx);
 }
 if(route==='safe/delegate-prepare'&&req.method==='POST')return send(200,delegateTypedData(body.delegate));
 if(['safe/propose','safe/confirm','safe/execute','safe/delegate'].includes(route)&&req.method==='POST'){
 if(safeNetwork().id===1&&body.safe?.toLowerCase()===ROOT&&route!=='safe/delegate'){const hash=route==='safe/propose'?(await describeTransaction(body.safe,body.transaction)).safeTxHash:body.hash;await assertControllerTransactionCurrent(sql,hash);}
 const fn={'safe/propose':publishTransaction,'safe/confirm':confirmTransaction,'safe/execute':executionTransaction,'safe/delegate':delegateAction}[route];const sender=session.principal===ROOT?String(body.sender||'').toLowerCase():session.principal;if(!/^0x[a-f0-9]{40}$/.test(sender))throw fail('Connected signing wallet required');const result=await fn(body,sender);if(route!=='safe/execute')invalidateSafeObservations();
 await sql`INSERT INTO tld_safe_activity(actor,action,safe,reference) VALUES(${session.principal},${route+':chain:'+safeNetwork().id},${body.safe},${result.safeTxHash||body.delegate||null})`;
 return send(200,result);
 }
 return send(404,{error:'Unknown Safe operation'});
 }));
 if(route==='capital/prepare'&&req.method==='POST')return send(200,await prepareCapital(session.principal));
 if(route==='capital/submit'&&req.method==='POST')return send(200,await submitCapital(body,session.principal));
 if(route==='controller'&&req.method==='GET'){
 const proposals=await sql`SELECT id,actor,payload,message,digest,safe_tx_hash,transaction_data,status,proof,created_at FROM tld_proposals ORDER BY created_at DESC LIMIT 50`;
 const current=await authorityState(sql);return send(200,{current,template:await defaultPolicy(sql),administrationBoundaries,projectRolePackage:projectRolePackageStatus(),readAssuranceEnabled:session.principal===ROOT&&readAssuranceConfigured(),proposals:proposals.filter(p=>!isReadAssuranceKind(p.payload?.kind)).map(p=>({...p,...proposalLifecycle(p,{head:current,workspace:state})}))});
 }
 if(route==='controller/project-roles/verify'&&req.method==='POST'){
  if(!access.manage)throw fail('Controller administration access required',403);
  return send(200,await verifyProjectRoleExecution(sql,body,{verifyRoot}));
 }
 if(route==='controller/review'&&req.method==='POST'){
 const [proposal]=await sql`SELECT * FROM tld_proposals WHERE id=${body.id}`;
 if(!proposal)throw fail('Proposal not found',404);await assertProposalCurrent(sql,proposal);
 const tx=body.mode==='submitted'?await transactionDetail(ROOT,proposal.safe_tx_hash):await describeTransaction(ROOT,proposal.transaction_data);
 return send(200,{...tx,kind:proposal.payload.kind==='project-package'?'project-package':'policy',message:proposal.message,payload:proposal.payload});
 }
 if(route==='controller/workflow-template'&&req.method==='GET'){
 if(!access.write&&!access.manage)throw fail('Controller preparation access required',403);
 const head=await authorityState(sql);const rows=await sql`SELECT document FROM workflow_definitions WHERE status<>'removed'`;
 const document=buildBootstrapPolicy(head,rows.map(r=>r.document));return send(200,{document,summary:{administrator:'raging.eth',administratorWallet:'0xe5350d96fc3161bf5c385843ec5ee24e8b465b2f',deciders:document.partnership.initialPartners,rule:'Strict majority of active full partners',juniorPartnersVote:false,associatesVote:false,activation:'Controller Safe signatures, execution and finalized proof required'}});
 }
 if(route==='controller/administration-template'&&req.method==='POST'){if(!access.write&&!access.manage)throw fail('Write access required',403);return send(200,{document:administrationTemplate(await defaultPolicy(sql),body),safeApprovalRequired:true});}
 if(route==='controller/validate'&&req.method==='POST')return send(200,await validateSharedPolicy(sql,body.document,body.registryTransition));
 if(route==='controller/package'&&req.method==='POST'){if(!access.write&&!access.manage)throw fail('Write access required',403);return send(200,await prepareProjectPackage(sql,body,session.principal,state,preparationAccess));}
 if(route==='controller/prepare'&&req.method==='POST'){if(!access.write&&!access.manage)throw fail('Write access required',403);return send(200,await prepareController(sql,body,session.principal,state,preparationAccess));}
 if(route==='controller/sync'&&req.method==='POST')return send(200,await synchronizeController(sql));
 if(route==='controller/activate'&&req.method==='POST'){
 if(typeof body.id!=='string'||!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(body.id))throw fail('Choose a saved controller approval');
 if(typeof body.transactionHash!=='string'||!/^0x[a-f0-9]{64}$/i.test(body.transactionHash))throw fail('Ethereum execution transaction hash required');
 if(body.recheck!==undefined&&typeof body.recheck!=='boolean')throw fail('Invalid approval recheck');
 return send(200,await activateController(sql,body.id,body.transactionHash,{recheck:body.recheck===true}));
 }
 if(route==='workspace'&&req.method==='GET'){
 const audit=await sql`SELECT actor,action,revision,created_at FROM tld_audit ORDER BY revision DESC LIMIT 100`;
 const safes=registeredSafes(state.document);
 const preparation=await preparationOptions(sql,session.principal,access,safes);
 return send(200,{...state,principal:session.principal,access,preparation,memberships:member,sources:displaySources(sources),audit,safes,controller:{name:'bittrees.eth',address:ROOT}});
 }
 if(route==='action'&&req.method==='POST'){
 if(body.action?.type!=='entry.create')throw fail('Role changes require a controller transaction. Prepare an approval in Controller policies.',403);
 if(!Number.isSafeInteger(body.revision)||body.revision!==state.revision)throw fail('Workspace changed. Refresh before saving.',409);
 const next=apply(state.document,body.action,session.principal,access,randomUUID());
 const rows=await sql`WITH changed AS (UPDATE tld_state SET document=${JSON.stringify(next)}::jsonb,revision=revision+1 WHERE singleton=true AND revision=${body.revision} RETURNING revision), logged AS (INSERT INTO tld_audit(id,actor,action,revision) SELECT ${randomUUID()},${session.principal},${JSON.stringify(body.action)}::jsonb,revision FROM changed RETURNING revision) SELECT revision FROM logged`;
 if(!rows.length)throw fail('Workspace changed. Refresh before saving.',409);
 return send(200,{ok:true,revision:rows[0].revision});
 }
 return send(404,{error:'Not found'});
 }catch(e){const status=e.status|| (e.name==='ZodError'?400:503);
 if(new URL(req.url,origin()).pathname==='/api/controller/activate'&&status>=500)console.error('TLD_CONTROLLER_ACTIVATION_FAILED',{name:String(e.name||'Error').replace(/[^a-zA-Z0-9_]/g,'').slice(0,64),code:typeof e.code==='string'&&/^[A-Z0-9_]{1,50}$/.test(e.code)?e.code:'UNEXPECTED'});
 return send(status,{error:e.code==='CONTROLLER_RECEIPT_UNAVAILABLE'?e.message:status===503?'Service unavailable. Retry shortly; access remains protected.':e.name==='ZodError'?'Invalid action fields':e.message});}
}
