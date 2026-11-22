-- Operator-reviewed sidecar only; never included by automatic migrations.
-- Parameterless read/lock capability. No authority write, role or credential.
BEGIN;
CREATE OR REPLACE FUNCTION public.roles_read_lock_controller()
RETURNS TABLE(authority jsonb,policy jsonb) LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
 SELECT pg_catalog.pg_advisory_xact_lock(780012933::bigint);
 SELECT pg_catalog.to_jsonb(h),pg_catalog.to_jsonb(p)
 FROM public.roles_authority_head h JOIN public.roles_authority_policies p ON p.digest=h.digest
 WHERE h.singleton=true FOR SHARE OF h,p
$$;
REVOKE ALL ON FUNCTION public.roles_read_lock_controller() FROM PUBLIC;
COMMIT;
