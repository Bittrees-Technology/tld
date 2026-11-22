-- Dormant, separately approved delivery-only policy. Not in migration runner.
CREATE TABLE IF NOT EXISTS public.roles_email_delivery_policies (
 digest text PRIMARY KEY CHECK(digest ~ '^[a-f0-9]{64}$'),revision bigint NOT NULL UNIQUE CHECK(revision>0),previous_digest text,
 document jsonb NOT NULL CHECK(octet_length(document::text)<=32768),
 approval jsonb NOT NULL CHECK(octet_length(approval::text)<=32768),
 status text NOT NULL CHECK(status IN ('pending','active','revoked')),approved_at timestamptz,revoked_at timestamptz
);
CREATE TABLE IF NOT EXISTS public.roles_email_delivery_head (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),revision bigint NOT NULL DEFAULT 0 CHECK(revision>=0),
 digest text REFERENCES public.roles_email_delivery_policies(digest),generation bigint NOT NULL DEFAULT 0 CHECK(generation>=0),
 status text NOT NULL DEFAULT 'empty' CHECK(status IN ('empty','active','revoked')),
 CHECK((revision=0 AND digest IS NULL AND generation=0 AND status='empty') OR
 (revision>0 AND digest IS NOT NULL AND generation>0 AND status IN ('active','revoked')))
);
INSERT INTO public.roles_email_delivery_head(singleton) VALUES(true) ON CONFLICT DO NOTHING;
CREATE OR REPLACE FUNCTION public.roles_email_delivery_capacity() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public,pg_temp AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(73821944);
 IF NOT EXISTS(SELECT 1 FROM roles_email_delivery_policies WHERE digest=NEW.digest) AND
  (SELECT count(*) FROM roles_email_delivery_policies)>=1024 THEN RAISE EXCEPTION 'Delivery policy history capacity unavailable'; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS roles_email_delivery_capacity ON public.roles_email_delivery_policies;
CREATE TRIGGER roles_email_delivery_capacity BEFORE INSERT ON public.roles_email_delivery_policies
FOR EACH ROW EXECUTE FUNCTION public.roles_email_delivery_capacity();
REVOKE ALL ON public.roles_email_delivery_policies,public.roles_email_delivery_head FROM PUBLIC;
REVOKE ALL ON FUNCTION public.roles_email_delivery_capacity() FROM PUBLIC;
