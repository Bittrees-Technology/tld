import {verifyAndFreezeReadPublication} from '../lib/read-publication-preverify.mjs';
// Isolated physical PostgreSQL acceptance; no hosted DB, live chain or wallet.
import {execFile,spawn} from 'node:child_process';
import {promisify} from 'node:util';
import {mkdtemp,writeFile,statfs} from 'node:fs/promises';
import {join} from 'node:path';
import assert from 'node:assert/strict';
import {deliveryFixture} from '../tests/legacy-email-delivery-fixture.mjs';
import {tldReadLocalFixture} from '../tests/tld-read-local-fixture.mjs';
import {narrowReadApprover} from '../tests/narrow-read-approver-fixture.mjs';
import {createTldReadPublicationOutbox} from '../lib/tld-read-publication-outbox.mjs';
import {readTldNativeEntry} from '../lib/tld-read-native-entry.mjs';
import {createLegacyEmailDeliveryStore} from '../lib/legacy-email-delivery-store.mjs';
import {activateLegacyEmailDelivery} from '../lib/legacy-email-delivery-lifecycle.mjs';
import {verifyLegacyEmailDeliveryExecution} from '../lib/legacy-email-delivery-proof.mjs';
import {inspectApproverDatabase,inspectTldPublicationDatabase} from '../lib/read-assurance-database.mjs';
import {parseReadPublicationCommand,readPublicationCommandDigest,registerReadPublicationIntent} from '../lib/read-publication-contract.mjs';
import {ROOT} from '../lib/policy.mjs';
const exec=promisify(execFile),bin='/opt/homebrew/opt/postgresql@16/bin';
const space=await statfs(process.cwd());if(space.bavail*space.bsize<20*1024**3+128*1024**2)throw Error('Physical fixture requires 128 MiB beyond the 20 GiB reserve');
const dir=await mkdtemp(join(process.cwd(),'.local-read-publication-pg-')),data=join(dir,'data'),port='55449';let started=false;
await exec('/Users/jhineline/.local/bin/nasdev',['register-artifact','--repo',process.cwd(),'--path',dir],{maxBuffer:64000});
const run=(name,args)=>exec(join(bin,name),args,{maxBuffer:2*1024*1024,timeout:60000});
const quote=v=>v==null?'NULL':Array.isArray(v)?'ARRAY['+v.map(quote).join(',')+']':typeof v==='number'||typeof v==='bigint'?String(v):typeof v==='boolean'?(v?'TRUE':'FALSE'):"'"+String(v).replaceAll("'","''")+"'";
const sql=(q,p=[])=>q.replace(/\$(\d+)/g,(_,n)=>quote(p[Number(n)-1]));
function csv(text){const rows=[];let row=[],field='',quoted=false;for(let i=0;i<text.length;i++){const c=text[i];if(c==='"'){if(quoted&&text[i+1]==='"'){field+='"';i++;}else quoted=!quoted;}else if(!quoted&&(c===','||c==='\n')){row.push(field);field='';if(c==='\n'){rows.push(row);row=[];}}else if(c!=='\r')field+=c;}if(field||row.length){row.push(field);rows.push(row);}return rows;}
function db(name,user='fixture_owner'){
 const raw=q=>run('psql',['-X','-q','--csv','-v','ON_ERROR_STOP=1','-h','/tmp','-p',port,'-U',user,'-d',name,'-c',("SET statement_timeout='3s';SET lock_timeout='500ms';SET search_path="+(user==='fixture_owner'?'public,pg_catalog,pg_temp':'pg_catalog,public,pg_temp')+';')+q]);
 return {exec:async q=>{await raw(q);},query:async(q,p=[])=>{
  const out=csv((await raw(sql(q,p))).stdout);if(!out.length)return {rows:[]};const headers=out.shift();
  return {rows:out.filter(r=>r.length===headers.length).map(r=>Object.fromEntries(headers.map((k,i)=>{let v=r[i];if(v==='')v=null;else if(v==='t'||v==='f')v=v==='t';else if(['revision','generation','chain_id','n','count','readable'].includes(k))v=Number(v);else if(v.startsWith('{')||v.startsWith('[')){try{v=JSON.parse(v);}catch{}}return [k,v];})))};
 },close:async()=>{}};
}
try{
 await run('initdb',['-D',data,'--encoding=UTF8','--locale=C','--username=fixture_owner','--auth-local=trust','--auth-host=reject']);
 await run('pg_ctl',['-D',data,'-o',`-k /tmp -h '' -p ${port} -F -c unix_socket_permissions=0700 -c log_min_messages=warning`,'-l',join(dir,'server.log'),'-w','start']);started=true;
 await run('createdb',['-h','/tmp','-p',port,'-U','fixture_owner','roles_fixture']);
 await run('createdb',['-h','/tmp','-p',port,'-U','fixture_owner','tld_fixture']);
 const rolesOwner=db('roles_fixture'),tldOwner=db('tld_fixture');
 const s=await deliveryFixture({db:rolesOwner,saveDelivery:false});
 await rolesOwner.exec('CREATE TABLE public.fixture_existing_appointments(id int PRIMARY KEY);INSERT INTO public.fixture_existing_appointments SELECT generate_series(1,64)');
 const local=await tldReadLocalFixture({db:tldOwner,proposal:s.f.proposal});
 await narrowReadApprover(rolesOwner);await rolesOwner.exec('ALTER ROLE tld_approver LOGIN');
 await tldOwner.exec('CREATE ROLE tld_native_app LOGIN;GRANT USAGE ON SCHEMA public TO tld_native_app;GRANT SELECT,INSERT,UPDATE ON public.tld_sessions,public.tld_proposals,public.tld_read_native_sessions,public.tld_read_publication_outbox TO tld_native_app;GRANT EXECUTE ON FUNCTION public.tld_read_finalize_publication(uuid,text,jsonb) TO tld_native_app');
 const roles=db('roles_fixture','tld_approver'),tld=db('tld_fixture','tld_native_app');
 assert.equal((await inspectApproverDatabase(roles,{controllerLockOwner:'fixture_controller_lock_owner'})).verified,true);
 assert.equal((await inspectTldPublicationDatabase(tld)).verified,true);
 assert.equal((await roles.query("SELECT to_regclass('public.tld_proposals') AS relation")).rows[0].relation,null);
 assert.equal((await tld.query("SELECT to_regclass('public.roles_authority_head') AS relation")).rows[0].relation,null);
 await assert.rejects(()=>db('roles_fixture','tld_native_app').query('SELECT * FROM public.roles_authority_head'));
 const native=()=>readTldNativeEntry(tld,{sessionHash:local.sessionHash,authenticatedAt:local.authenticatedAt});
 const at=new Date().toISOString(),p=s.f.proposal;
 const command={version:1,kind:'roles-read-publication-command',source:'bittrees-tld.vercel.app',target:'roles-read-publication-intents-v1',operationId:p.id,fence:1,frozenAt:at,
  authentication:{principal:ROOT,authenticatedAt:local.authenticatedAt},controller:p.payload.document.controller,transactionHash:s.f.txHash,
  proposal:Object.fromEntries(['id','payload','message','digest','safe_tx_hash','transaction_data'].map(k=>[k,p[k]]))};
 command.controller={revision:command.controller.revision,digest:command.controller.digest};
 const outbox=createTldReadPublicationOutbox({db:tld,parseCommand:parseReadPublicationCommand,commandDigest:readPublicationCommandDigest});
 await verifyAndFreezeReadPublication({command,outbox,deps:{...s.f.deps,operationScope:Object.freeze({})},authenticationProofDigest:(await native()).proofDigest});
 await assert.rejects(()=>tld.query('UPDATE public.tld_proposals SET message=message||$2 WHERE id=$1',[p.id,'changed']));
 await assert.rejects(()=>tld.query('DELETE FROM public.tld_proposals WHERE id=$1',[p.id]));
 await registerReadPublicationIntent(roles,command);
 // A real Roles lock outlives an actual TLD native-session expiry. The final
 // CAS must deny on its own DB clock, even though its proof was fresh at entry.
 let lockDone,locked=false;
 const delayed={query:async(q,v)=>{
  if(q.includes('SELECT public.roles_read_finalize_publication_intent(')&&!locked){
   locked=true;let ready,notReady;const gotLock=new Promise((r,j)=>{ready=r;notReady=j;});
   const child=spawn(join(bin,'psql'),['-X','-qAt','-v','ON_ERROR_STOP=1','-h','/tmp','-p',port,'-U','fixture_owner','-d','roles_fixture'],{stdio:['pipe','pipe','pipe']});let error='',marker=false;
   const timer=setTimeout(()=>notReady(Error('Fixture lock acquisition exceeded two seconds')),2000);
   child.stdout.on('data',b=>{if(String(b).includes('LOCKED')){marker=true;clearTimeout(timer);ready();}});child.stderr.on('data',b=>{error+=b});
   lockDone=new Promise((resolve,reject)=>{child.on('error',reject);child.on('exit',n=>n===0?resolve():reject(Error(error)));});
   lockDone.then(()=>{clearTimeout(timer);if(!marker)notReady(Error('Fixture exited without acquiring its lock'));},e=>{clearTimeout(timer);notReady(e);});
   child.stdin.end("BEGIN;SELECT singleton FROM public.roles_email_delivery_head FOR UPDATE;\\echo LOCKED\nSELECT pg_sleep(0.25);COMMIT;\n");await gotLock;
  }
  return roles.query(q,v);
 }};
 const expireNative=async()=>{await tldOwner.query("UPDATE public.tld_sessions SET expires_at=clock_timestamp()+interval '100 milliseconds' WHERE hash=$1",[local.sessionHash]);return native();};
 const expiredStore=createLegacyEmailDeliveryStore({db:delayed,policy:s.policy,readDependencies:s.readDependencies,readRootDependencies:s.readRootDependencies,readNativeEntry:expireNative});
 await assert.rejects(()=>activateLegacyEmailDelivery(p,s.f.txHash,{...expiredStore,verifyExecution:(q,h)=>verifyLegacyEmailDeliveryExecution(q,h,s.f.deps)}));await lockDone;
 assert(locked);assert.equal((await roles.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,0);
 await tldOwner.query("UPDATE public.tld_sessions SET expires_at=clock_timestamp()+interval '1 hour' WHERE hash=$1",[local.sessionHash]);
 let lost=false;
 const lostRoleReply={query:async(q,v)=>{const r=await roles.query(q,v);if(q.includes('SELECT public.roles_read_finalize_publication_intent(')&&!lost){lost=true;throw Error('Fixture: committed Roles reply lost');}return r;}};
 const publication=createLegacyEmailDeliveryStore({db:lostRoleReply,policy:s.policy,readDependencies:s.readDependencies,readRootDependencies:s.readRootDependencies,readNativeEntry:native});
 await assert.rejects(()=>activateLegacyEmailDelivery(p,s.f.txHash,{...publication,verifyExecution:(q,h)=>verifyLegacyEmailDeliveryExecution(q,h,s.f.deps)}));
 assert(lost);assert.equal((await outbox.load(p.id)).state,'frozen');
 const noRpc=()=>{throw Error('Historical reconciliation must not query chain');};
 await native();const recovery=createLegacyEmailDeliveryStore({db:roles,readDependencies:noRpc,readNativeEntry:native});
 const receipt=await activateLegacyEmailDelivery(p,s.f.txHash,{...recovery,verifyExecution:noRpc});assert(receipt.reconciled);
 // Actual local finalizer waits on a TLD row lock; its transaction-local
 // 500 ms server bound must cancel it, leaving the Roles receipt intact.
 let localReady,localReject,localMarker=false;
 const localAcquired=new Promise((r,j)=>{localReady=r;localReject=j;});
 const localLock=spawn(join(bin,'psql'),['-X','-qAt','-v','ON_ERROR_STOP=1','-h','/tmp','-p',port,'-U','fixture_owner','-d','tld_fixture'],{stdio:['pipe','pipe','pipe']});let localError='';
 const localTimer=setTimeout(()=>localReject(Error('Local fixture lock acquisition exceeded two seconds')),2000);
 localLock.stdout.on('data',b=>{if(String(b).includes('LOCAL_LOCKED')){localMarker=true;clearTimeout(localTimer);localReady();}});
 localLock.stderr.on('data',b=>{localError+=b;});
 const localDone=new Promise((r,j)=>{localLock.on('error',j);localLock.on('exit',n=>n===0?r():j(Error(localError)));});
 localDone.then(()=>{clearTimeout(localTimer);if(!localMarker)localReject(Error('Local lock marker missing'));},e=>{clearTimeout(localTimer);localReject(e);});
 localLock.stdin.end("BEGIN;SELECT id FROM public.tld_proposals FOR UPDATE;\n\\echo LOCAL_LOCKED\nSELECT pg_sleep(0.9);COMMIT;\n");
 await localAcquired;const localStarted=Date.now();
 await assert.rejects(()=>outbox.complete(command,receipt.receipt),/lock timeout/);
 const localLockElapsedMs=Date.now()-localStarted;await localDone;
 assert.equal((await outbox.load(p.id)).state,'frozen');
 assert.equal((await roles.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,1);
 await tldOwner.exec("CREATE FUNCTION public.fixture_skip_local_mark() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NULL;END$$;CREATE TRIGGER aaa_fixture_skip_local_mark BEFORE UPDATE ON public.tld_proposals FOR EACH ROW EXECUTE FUNCTION public.fixture_skip_local_mark()");
 await assert.rejects(()=>outbox.complete(command,receipt.receipt));
 assert.equal((await outbox.load(p.id)).state,'frozen');
 assert.equal((await roles.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,1);
 await tldOwner.exec('DROP TRIGGER aaa_fixture_skip_local_mark ON public.tld_proposals;DROP FUNCTION public.fixture_skip_local_mark()');
 let localLost=false;
 const lostTldReply={query:async(q,v)=>{const r=await tld.query(q,v);if(q.includes('SELECT public.tld_read_finalize_publication(')&&!localLost){localLost=true;throw Error('Fixture: committed TLD reply lost');}return r;}};
 const pending=createTldReadPublicationOutbox({db:lostTldReply,parseCommand:parseReadPublicationCommand,commandDigest:readPublicationCommandDigest});
 await assert.rejects(()=>pending.complete(command,receipt.receipt));assert(localLost);
 assert.equal((await outbox.complete(command,receipt.receipt)).state,'applied');
 assert.equal((await tld.query('SELECT status FROM public.tld_proposals WHERE id=$1',[p.id])).rows[0].status,'activated');
 assert.equal((await roles.query('SELECT revision FROM public.roles_email_delivery_head')).rows[0].revision,1);
 assert.equal((await rolesOwner.query('SELECT count(*) AS n FROM public.fixture_existing_appointments')).rows[0].n,64);
 assert.equal((await roles.query("SELECT count(*) AS n FROM public.roles_audit WHERE action LIKE 'tld_email_delivery:%'")).rows[0].n,1);
 await assert.rejects(()=>outbox.freeze({...command,transactionHash:'0x'+'9'.repeat(64)},{authenticationProofDigest:'a'.repeat(64)}));
 const acceptance={physicalPostgres:true,separateDatabases:true,actualRestrictedLogin:true,foreignTables:0,frozenProposalImmutable:true,nativeExpiryDuringRealLockDenied:true,
  lostRolesReplyReconciled:true,lostTldReplyReconciled:true,zeroRowLocalMarkRolledBack:true,localLockTimeoutEnforced:true,localLockElapsedMs,publicationGenerations:1,existingFixtureAppointmentsPreserved:64,liveRpcCalls:0,liveWalletCalls:0};
 await writeFile(join(dir,'acceptance.json'),JSON.stringify(acceptance,null,2));console.log(JSON.stringify(acceptance));
}finally{if(started)await run('pg_ctl',['-D',data,'-m','fast','-w','stop']);console.log('Retained isolated stopped fixture at '+dir);}
