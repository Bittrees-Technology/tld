import {TLD_READ_OUTBOX_GUARD_DIGEST,TLD_READ_PROPOSAL_GUARD_DIGEST,TLD_READ_FINALIZER_DIGEST} from './tld-read-database-contract.mjs';
// Existing explicit approver credential only. No owner fallback or provisioning.
import * as contract from './roles-read-assurance-vendor.mjs';
import {neon} from '@neondatabase/serverless';
export function approverDatabase(url) {
 if(typeof url!=='string'||!/^postgres(?:ql)?:\/\//.test(url))throw Error('Explicit approver connection required');
 const sql=neon(url);
 return {query:async(text,params=[],{signal}={})=>sql.query(text,params,{fullResults:true,fetchOptions:{signal}})};
}
const tables=['roles_authority_head','roles_authority_policies','roles_read_capsule_head','roles_read_capsules','roles_read_sync_state',
 'roles_read_source_bindings','roles_read_evidence','roles_email_delivery_head','roles_email_delivery_policies','roles_audit','roles_read_publication_intents'];
const mutable=['roles_read_capsule_head','roles_read_capsules','roles_read_sync_state','roles_read_source_bindings','roles_email_delivery_head','roles_email_delivery_policies','roles_read_publication_intents'];
const forbidden=['roles_authority_head','roles_authority_policies','roles_read_evidence','roles_administration','roles_identity_links','roles_profiles','roles_members','roles_partnership_councils'];
const milliseconds=value=>{const m=/^(\d+)(ms|s|min)?$/.exec(value??'');return m?Number(m[1])*(m[2]==='s'?1000:m[2]==='min'?60000:1):Infinity;};
export async function inspectApproverDatabase(db,{controllerLockOwner}={}) {
 if(typeof controllerLockOwner!=='string'||!controllerLockOwner)throw Object.assign(Error('Reviewed controller lock owner required'),{status:503});
 const controllerLockDigest=contract.READ_PUBLICATION_CONTROLLER_LOCK_BODY_DIGEST;
 const finalizerDigest=contract.READ_PUBLICATION_FINALIZER_BODY_DIGEST,guardDigest=contract.READ_PUBLICATION_INTENT_GUARD_BODY_DIGEST;
 if([controllerLockDigest,finalizerDigest,guardDigest].some(d=>!/^[a-f0-9]{64}$/.test(d??'')))throw Object.assign(Error('Reviewed publication SQL contract required'),{status:503});
 const {rows}=await db.query(`WITH reachable AS (SELECT * FROM pg_catalog.pg_roles WHERE pg_catalog.pg_has_role(current_user,oid, 'MEMBER')),
 reviewed_helper AS (SELECT p.oid FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang
 WHERE n.nspname='public' AND p.proname='roles_read_lock_controller' AND p.pronargs=0 AND p.prokind='f'
 AND p.prosecdef AND p.provolatile='v' AND l.lanname='sql' AND p.proretset AND p.prorettype='record'::regtype
 AND p.proallargtypes=ARRAY['jsonb'::regtype::oid,'jsonb'::regtype::oid]
 AND p.proargmodes=ARRAY['t','t']::"char"[] AND p.proargnames=ARRAY['authority','policy']::text[]
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']::text[]
 AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=$4
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE')
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_roles owner WHERE owner.oid=p.proowner AND owner.rolname=$5 AND NOT owner.rolcanlogin AND NOT owner.rolsuper AND NOT owner.rolcreaterole AND NOT owner.rolbypassrls AND NOT owner.rolcreatedb AND NOT owner.rolreplication)
 AND NOT pg_catalog.pg_has_role(current_user,p.proowner,'MEMBER'))
 SELECT session_user=current_user AS native_session,EXISTS(SELECT 1 FROM reachable WHERE rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication) AS rolsuper,EXISTS(SELECT 1 FROM reachable WHERE rolbypassrls) AS rolbypassrls,pg_catalog.current_setting('statement_timeout') AS statement_timeout,
 pg_catalog.current_setting('lock_timeout') AS lock_timeout,pg_catalog.current_setting('search_path') AS search_path,
 (SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='public' AND c.relname=ANY($1::text[]) AND c.relkind='r'
  AND pg_catalog.has_table_privilege(current_user,c.oid,'SELECT')) AS readable,
 EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='public' AND c.relname=ANY($1::text[]) AND c.relowner IN (SELECT oid FROM reachable)) AS owns,
 EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='public' AND c.relname=ANY($3::text[]) AND EXISTS(SELECT 1 FROM reachable r WHERE pg_catalog.has_table_privilege(r.oid,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
   OR pg_catalog.has_any_column_privilege(r.oid,c.oid,'INSERT,UPDATE'))) AS broad_write,
 NOT EXISTS(SELECT 1 FROM unnest($2::text[]) name WHERE NOT pg_catalog.has_table_privilege(current_user,'public.'||name,'UPDATE'))
 AND pg_catalog.has_table_privilege(current_user,'public.roles_read_capsules','INSERT')
 AND pg_catalog.has_table_privilege(current_user,'public.roles_read_sync_state','INSERT')
 AND pg_catalog.has_table_privilege(current_user,'public.roles_read_source_bindings','INSERT')
 AND pg_catalog.has_table_privilege(current_user,'public.roles_email_delivery_policies','INSERT')
 AND pg_catalog.has_table_privilege(current_user,'public.roles_read_publication_intents','INSERT')
 AND pg_catalog.has_table_privilege(current_user,'public.roles_audit','INSERT') AS can_publish,
 EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='public' AND c.relname=ANY($1::text[]) AND EXISTS(SELECT 1 FROM reachable r WHERE pg_catalog.has_table_privilege(r.oid,c.oid,'DELETE,TRUNCATE'))) AS destructive,
 EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='public' AND p.prosecdef AND p.oid NOT IN (SELECT oid FROM reviewed_helper) AND EXISTS(SELECT 1 FROM reachable r WHERE pg_catalog.has_function_privilege(r.oid,p.oid,'EXECUTE'))) AS definer_access,
 EXISTS(SELECT 1 FROM reviewed_helper p WHERE pg_catalog.has_function_privilege(current_user,p.oid,'EXECUTE')) AS helper_reviewed,
 EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang JOIN pg_catalog.pg_roles owner ON owner.oid=p.proowner
 WHERE n.nspname='public' AND p.proname='roles_read_finalize_publication_intent' AND p.pronargs=4
 AND p.proargtypes='25 3802 3802 3802'::oidvector AND p.prorettype='uuid'::regtype AND NOT p.proretset
 AND p.prokind='f' AND NOT p.prosecdef AND p.provolatile='v' AND l.lanname='plpgsql'
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']::text[]
 AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=$6
 AND owner.rolname=$5 AND NOT owner.rolcanlogin AND NOT owner.rolsuper AND NOT owner.rolcreaterole
 AND NOT owner.rolcreatedb AND NOT owner.rolreplication AND NOT owner.rolbypassrls
 AND NOT pg_catalog.pg_has_role(current_user,p.proowner,'MEMBER')
 AND pg_catalog.has_function_privilege(current_user,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE')) AS finalizer_reviewed,
 EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang JOIN pg_catalog.pg_roles owner ON owner.oid=p.proowner
 JOIN pg_catalog.pg_trigger t ON t.tgfoid=p.oid
 WHERE n.nspname='public' AND p.proname='roles_read_publication_intent_guard' AND p.pronargs=0
 AND p.prorettype='trigger'::regtype AND p.prokind='f' AND NOT p.prosecdef AND p.provolatile='v' AND l.lanname='plpgsql'
 AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']::text[]
 AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=$7
 AND owner.rolname=$5 AND NOT owner.rolcanlogin AND NOT pg_catalog.pg_has_role(current_user,p.proowner,'MEMBER')
 AND t.tgrelid='public.roles_read_publication_intents'::regclass AND t.tgname='roles_read_publication_intent_guard'
 AND t.tgenabled='O' AND t.tgtype=31 AND NOT t.tgisinternal
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE')) AS guard_reviewed,
 EXISTS(SELECT 1 FROM reachable r WHERE pg_catalog.has_schema_privilege(r.oid,'public','CREATE')) AS schema_create
 FROM pg_catalog.pg_roles r WHERE r.rolname=current_user`,[tables,mutable,forbidden,controllerLockDigest,controllerLockOwner,finalizerDigest,guardDigest]);
 const r=rows[0];
 const verified=!!r&&r.native_session&&!r.rolsuper&&!r.rolbypassrls&&!r.owns&&!r.broad_write&&!r.destructive&&!r.definer_access&&!r.schema_create&&r.helper_reviewed&&r.finalizer_reviewed&&r.guard_reviewed&&r.can_publish&&Number(r.readable)===tables.length&&
  milliseconds(r.statement_timeout)>0&&milliseconds(r.statement_timeout)<=3000&&milliseconds(r.lock_timeout)>0&&milliseconds(r.lock_timeout)<=500&&
  r.search_path.replace(/[\s"]/g,'')==='pg_catalog,public,pg_temp';
 if(!verified)throw Object.assign(Error('Approver database boundary is not verified'),{status:503});
 return {verified:true};
}

// Whole HTTP job bound with response reserve; server timeouts remain required.
export function approverJob(raw,{startedAt=Date.now(),now=Date.now}={}) {
 const deadline=startedAt+14000,controller=new AbortController();
 if(!Number.isSafeInteger(startedAt)||startedAt>now()||deadline<=now())throw Error('Read approval deadline exceeded');
 const check=()=>{if(controller.signal.aborted||now()>=deadline)throw Error('Read approval deadline exceeded');};
 const timer=setTimeout(()=>controller.abort(),deadline-now());
 return {signal:controller.signal,remaining:()=>{check();return deadline-now();},
  query:async(text,params=[])=>{
   check();let abort;
   const stopped=new Promise((_,reject)=>{abort=()=>reject(Error('Read approval deadline exceeded'));controller.signal.addEventListener('abort',abort,{once:true});});
   try{const result=await Promise.race([Promise.resolve().then(()=>raw.query(text,params,{signal:controller.signal})),stopped]);check();return result;}
   finally{controller.signal.removeEventListener('abort',abort);}
  },close(){clearTimeout(timer);controller.abort();}};
}

// Existing TLD native-app handle only; it is never used for Roles publication.
export async function inspectTldPublicationDatabase(db) {
 const names=['tld_sessions','tld_proposals','tld_read_native_sessions','tld_read_publication_outbox'];
 const {rows}=await db.query(`SELECT c.relname,c.relkind,session_user=current_user AS native_session,pg_catalog.current_setting('statement_timeout') AS statement_timeout,pg_catalog.current_setting('lock_timeout') AS lock_timeout,pg_catalog.current_setting('search_path') AS search_path
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relname=ANY($1::text[]) AND pg_catalog.has_table_privilege(current_user,c.oid,'SELECT')`,[names]);
 const publicAccess=(await db.query(`SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace,
 LATERAL pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))) acl
 WHERE n.nspname='public' AND c.relname IN ('tld_read_native_sessions','tld_read_publication_outbox') AND acl.grantee=0) AS present`)).rows[0];
 if(publicAccess?.present!==false)throw Object.assign(Error('TLD publication PUBLIC privileges are not verified'),{status:503});
 if(rows.length!==names.length||rows.some(r=>r.relkind!=='r'||!r.native_session||!(milliseconds(r.statement_timeout)>0&&milliseconds(r.statement_timeout)<=3000)||!(milliseconds(r.lock_timeout)>0&&milliseconds(r.lock_timeout)<=500)||r.search_path?.replace(/[\s"]/g,'')!=='pg_catalog,public,pg_temp'))throw Object.assign(Error('TLD local publication storage is not verified'),{status:503});
 const guards=(await db.query(`SELECT count(*) AS n FROM pg_catalog.pg_trigger t
 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid JOIN pg_catalog.pg_namespace ns ON ns.oid=c.relnamespace
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang
 WHERE n.nspname='public' AND ns.nspname='public' AND t.tgenabled='O' AND t.tgtype=27 AND NOT t.tgisinternal
 AND NOT p.prosecdef AND p.pronargs=0 AND p.prorettype='trigger'::regtype AND l.lanname='plpgsql'
 AND p.proowner=c.relowner AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']::text[]
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE')
 AND ((t.tgname='tld_read_publication_outbox_immutable' AND c.relname='tld_read_publication_outbox'
 AND p.proname='tld_guard_read_publication_outbox' AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=$1)
 OR (t.tgname='tld_frozen_read_proposal_immutable' AND c.relname='tld_proposals'
 AND p.proname='tld_guard_frozen_read_proposal' AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=$2))`,
 [TLD_READ_OUTBOX_GUARD_DIGEST,TLD_READ_PROPOSAL_GUARD_DIGEST])).rows[0];
 if(Number(guards?.n)!==2)throw Object.assign(Error('TLD immutable publication guards are not verified'),{status:503});
 const finalizer=(await db.query(`SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p
 JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace JOIN pg_catalog.pg_language l ON l.oid=p.prolang
 WHERE n.nspname='public' AND p.proname='tld_read_finalize_publication' AND p.proargtypes='2950 25 3802'::oidvector
 AND p.pronargs=3 AND p.prokind='f' AND p.prorettype='uuid'::regtype AND NOT p.proretset AND NOT p.prosecdef
 AND p.provolatile='v' AND l.lanname='plpgsql' AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']::text[]
 AND p.proowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.tld_read_publication_outbox'::regclass)
 AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=$1
 AND pg_catalog.has_function_privilege(current_user,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) acl WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE')) AS verified`,[TLD_READ_FINALIZER_DIGEST])).rows[0];
 if(finalizer?.verified!==true)throw Object.assign(Error('TLD local receipt finalizer is not verified'),{status:503});
 return {verified:true};
}
