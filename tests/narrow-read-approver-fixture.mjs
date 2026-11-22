// Local PGlite fixture only. Never used by runtime or migrations.
const tables=['roles_authority_head','roles_authority_policies','roles_read_capsule_head','roles_read_capsules','roles_read_sync_state','roles_read_source_bindings','roles_read_evidence','roles_email_delivery_head','roles_email_delivery_policies','roles_audit','roles_read_publication_intents'];
export async function narrowReadApprover(db){
 await db.exec('CREATE ROLE fixture_controller_lock_owner NOLOGIN;GRANT USAGE ON SCHEMA public TO fixture_controller_lock_owner;GRANT SELECT,UPDATE ON public.roles_authority_head,public.roles_authority_policies TO fixture_controller_lock_owner;ALTER FUNCTION public.roles_read_lock_controller() OWNER TO fixture_controller_lock_owner;ALTER FUNCTION public.roles_read_finalize_publication_intent(text,jsonb,jsonb,jsonb) OWNER TO fixture_controller_lock_owner;ALTER FUNCTION public.roles_read_publication_intent_guard() OWNER TO fixture_controller_lock_owner');
 await db.exec('CREATE ROLE tld_approver NOLOGIN');
 await db.exec('GRANT USAGE ON SCHEMA public TO tld_approver');
 await db.exec('GRANT EXECUTE ON FUNCTION public.roles_read_lock_controller(),public.roles_read_finalize_publication_intent(text,jsonb,jsonb,jsonb) TO tld_approver');
 await db.exec('GRANT SELECT ON '+tables.map(n=>'public.'+n).join(',')+' TO tld_approver');
 await db.exec('GRANT UPDATE ON public.roles_read_capsule_head,public.roles_read_capsules,public.roles_read_sync_state,public.roles_read_source_bindings,public.roles_email_delivery_head,public.roles_email_delivery_policies,public.roles_read_publication_intents TO tld_approver');
 await db.exec('GRANT INSERT ON public.roles_read_capsules,public.roles_read_sync_state,public.roles_read_source_bindings,public.roles_email_delivery_policies,public.roles_read_publication_intents,public.roles_audit TO tld_approver');
 await db.exec("SET SESSION AUTHORIZATION tld_approver;SET statement_timeout='3s';SET lock_timeout='500ms';SET search_path=pg_catalog,public,pg_temp");
}
