-- Preparation only. No production migration or authority activation implied.
-- New purpose-specific storage; observation tables are never authoritative.
CREATE TABLE IF NOT EXISTS roles_read_capsules (
 digest text PRIMARY KEY CHECK(digest ~ '^[a-f0-9]{64}$'),
 revision bigint NOT NULL UNIQUE CHECK(revision>0), previous_digest text,
 document jsonb NOT NULL CHECK(octet_length(document::text)<=32768),
 approval jsonb NOT NULL CHECK(octet_length(approval::text)<=32768),
 status text NOT NULL CHECK(status IN ('pending','active','revoked')),
 approved_at timestamptz, revoked_at timestamptz
);
CREATE TABLE IF NOT EXISTS roles_read_capsule_head (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 revision bigint NOT NULL DEFAULT 0 CHECK(revision>=0), digest text REFERENCES roles_read_capsules(digest),
 generation bigint NOT NULL DEFAULT 0 CHECK(generation>=0),status text NOT NULL DEFAULT 'empty' CHECK(status IN ('empty','active','revoked')),
 CHECK((revision=0 AND digest IS NULL AND generation=0 AND status='empty') OR
  (revision>0 AND digest IS NOT NULL AND generation>0 AND status IN ('active','revoked')))
);
INSERT INTO roles_read_capsule_head(singleton,revision) VALUES(true,0) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS roles_read_sync_state (
 watch_digest text PRIMARY KEY CHECK(watch_digest ~ '^[a-f0-9]{64}$'),
 policy_digest text NOT NULL CHECK(policy_digest ~ '^[a-f0-9]{64}$'),
 chain_id integer NOT NULL CHECK(chain_id=1), generation bigint NOT NULL DEFAULT 1 CHECK(generation>0),
 canonical_generation bigint NOT NULL DEFAULT 1 CHECK(canonical_generation>0),
 root_configuration_digest text NOT NULL CHECK(root_configuration_digest ~ '^[a-f0-9]{64}$'),
 health text NOT NULL DEFAULT 'initializing' CHECK(health IN ('initializing','healthy','unavailable','invalidated')),
 latest_block bigint NOT NULL CHECK(latest_block>=0), latest_block_hash text NOT NULL CHECK(latest_block_hash ~ '^0x[a-f0-9]{64}$'),
 finalized_block bigint NOT NULL CHECK(finalized_block>=0 AND finalized_block<=latest_block),
 finalized_block_hash text NOT NULL CHECK(finalized_block_hash ~ '^0x[a-f0-9]{64}$'),
 contiguous boolean NOT NULL DEFAULT false, dependencies_reviewed boolean NOT NULL DEFAULT false,
 last_event_poll_at timestamptz, last_full_reconcile_at timestamptz,
 lease_owner uuid, lease_fence bigint NOT NULL DEFAULT 0 CHECK(lease_fence>=0), lease_until timestamptz,
 CHECK((lease_owner IS NULL)=(lease_until IS NULL))
);
CREATE TABLE IF NOT EXISTS roles_read_evidence (
 context_digest text PRIMARY KEY CHECK(context_digest ~ '^[a-f0-9]{64}$'),
 capsule_digest text NOT NULL REFERENCES roles_read_capsules(digest),
 policy_digest text NOT NULL CHECK(policy_digest ~ '^[a-f0-9]{64}$'),
 watch_digest text NOT NULL REFERENCES roles_read_sync_state(watch_digest),
 generation bigint NOT NULL CHECK(generation>0), canonical_generation bigint NOT NULL CHECK(canonical_generation>0),
 project text NOT NULL CHECK(project='insights'), purpose text NOT NULL CHECK(purpose IN ('admission','read')),
 subject_digest text NOT NULL CHECK(subject_digest ~ '^[a-f0-9]{64}$'),
 identity_binding_digest text NOT NULL CHECK(identity_binding_digest ~ '^[a-f0-9]{64}$'),
 deployment_digest text NOT NULL CHECK(deployment_digest ~ '^[a-f0-9]{64}$'),
 manifest_digest text NOT NULL CHECK(manifest_digest ~ '^0x[a-f0-9]{64}$'),
 verified_at timestamptz NOT NULL, expires_at timestamptz NOT NULL, hard_not_after timestamptz NOT NULL,
 health text NOT NULL CHECK(health IN ('healthy','unavailable','invalidated')), invalidated_at timestamptz,
 payload jsonb NOT NULL CHECK(octet_length(payload::text)<=65536),
 CHECK(expires_at>verified_at AND expires_at<=verified_at+interval '15 minutes' AND expires_at<=hard_not_after)
);
CREATE INDEX IF NOT EXISTS roles_read_evidence_expiry ON roles_read_evidence(expires_at);
CREATE INDEX IF NOT EXISTS roles_read_evidence_generation ON roles_read_evidence(watch_digest,generation);
CREATE TABLE IF NOT EXISTS roles_read_invalidations (
 context_digest text PRIMARY KEY CHECK(context_digest ~ '^[a-f0-9]{64}$'),
 generation bigint NOT NULL CHECK(generation>0), reason text NOT NULL CHECK(reason IN ('revoked','suspended','identity-changed','policy-changed','root-revoked')),
 invalidated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
-- One enrolled source, three fixed counters, bounded replay storage. These are
-- separate from established authentication/role tables and inactive by default.
CREATE TABLE IF NOT EXISTS roles_read_source_bindings (
 project text PRIMARY KEY CHECK(project='insights'),
 key_digest text NOT NULL CHECK(key_digest ~ '^[a-f0-9]{64}$'),
 generation bigint NOT NULL CHECK(generation>0),
 expires_at timestamptz NOT NULL, enabled boolean NOT NULL DEFAULT false,
 revoked_at timestamptz
);
CREATE TABLE IF NOT EXISTS roles_read_requests (
 source text NOT NULL CHECK(source='insights.bittrees.org'),request_id uuid NOT NULL,
 request_digest text NOT NULL CHECK(request_digest ~ '^[a-f0-9]{64}$'),
 expires_at timestamptz NOT NULL,PRIMARY KEY(source,request_id)
);
CREATE INDEX IF NOT EXISTS roles_read_requests_expiry ON roles_read_requests(expires_at);
CREATE TABLE IF NOT EXISTS roles_read_budgets (
 kind text PRIMARY KEY CHECK(kind IN ('watch','reconcile','request')),
 window_start timestamptz NOT NULL,used integer NOT NULL CHECK(used>=0)
);
CREATE TABLE IF NOT EXISTS roles_read_reconcile_lease (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),owner uuid,fence bigint NOT NULL DEFAULT 0 CHECK(fence>=0),
 lease_until timestamptz,started_at timestamptz,guard text CHECK(guard ~ '^[a-f0-9]{64}$'),
 CHECK((owner IS NULL)=(lease_until IS NULL))
);
INSERT INTO roles_read_reconcile_lease(singleton) VALUES(true) ON CONFLICT DO NOTHING;
CREATE OR REPLACE FUNCTION roles_read_claim_budget(p_kind text) RETURNS boolean
LANGUAGE plpgsql SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE n integer; max_n integer; window_at timestamptz;
BEGIN
 max_n:=CASE p_kind WHEN 'watch' THEN 60 WHEN 'reconcile' THEN 8 WHEN 'request' THEN 1200 ELSE 0 END;
 IF max_n=0 THEN RETURN false; END IF;
 -- Fixed lock namespace; at most three rows. No caller-supplied lock keys.
 PERFORM pg_advisory_xact_lock(73821941);
 window_at:=date_trunc('hour',clock_timestamp());
 INSERT INTO roles_read_budgets(kind,window_start,used) VALUES(p_kind,window_at,1)
 ON CONFLICT(kind) DO UPDATE SET window_start=excluded.window_start,
 used=CASE WHEN roles_read_budgets.window_start<excluded.window_start THEN 1 ELSE roles_read_budgets.used+1 END
 WHERE roles_read_budgets.window_start<=excluded.window_start AND
  (roles_read_budgets.window_start<excluded.window_start OR roles_read_budgets.used<max_n)
 RETURNING used INTO n;
 RETURN n IS NOT NULL;
END $$;
CREATE OR REPLACE FUNCTION roles_read_cardinality_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE n integer; max_n integer; exists_row boolean;
BEGIN
 PERFORM pg_advisory_xact_lock(73821943);
 CASE TG_TABLE_NAME
 WHEN 'roles_read_capsules' THEN
  SELECT count(*),bool_or(digest=NEW.digest) INTO n,exists_row FROM roles_read_capsules;max_n:=1024;
 WHEN 'roles_read_sync_state' THEN
  SELECT count(*),bool_or(watch_digest=NEW.watch_digest) INTO n,exists_row FROM roles_read_sync_state;max_n:=4;
 WHEN 'roles_read_evidence' THEN
  SELECT count(*),bool_or(context_digest=NEW.context_digest) INTO n,exists_row FROM roles_read_evidence;max_n:=256;
 WHEN 'roles_read_invalidations' THEN
  SELECT count(*),bool_or(context_digest=NEW.context_digest) INTO n,exists_row FROM roles_read_invalidations;max_n:=256;
 WHEN 'roles_read_requests' THEN
  SELECT count(*),bool_or(source=NEW.source AND request_id=NEW.request_id) INTO n,exists_row FROM roles_read_requests;max_n:=4096;
 ELSE RAISE EXCEPTION 'Unknown read storage inventory';
 END CASE;
 IF NOT coalesce(exists_row,false) AND n>=max_n THEN RAISE EXCEPTION 'Read storage capacity unavailable'; END IF;
 RETURN NEW;
END $$;
DO $$DECLARE name text;BEGIN
 FOREACH name IN ARRAY ARRAY['roles_read_capsules','roles_read_sync_state','roles_read_evidence','roles_read_invalidations','roles_read_requests'] LOOP
  EXECUTE format('DROP TRIGGER IF EXISTS roles_read_cardinality ON %I',name);
  EXECUTE format('CREATE TRIGGER roles_read_cardinality BEFORE INSERT ON %I FOR EACH ROW EXECUTE FUNCTION roles_read_cardinality_guard()',name);
 END LOOP;
END $$;
CREATE OR REPLACE FUNCTION roles_read_consume_request(p_id uuid,p_digest text) RETURNS boolean
LANGUAGE plpgsql SET search_path=pg_catalog,public,pg_temp AS $$
BEGIN
 IF p_digest !~ '^[a-f0-9]{64}$' THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(73821942);
 IF EXISTS(SELECT 1 FROM roles_read_requests WHERE source='insights.bittrees.org' AND request_id=p_id) THEN RETURN false; END IF;
 DELETE FROM roles_read_requests WHERE (source,request_id) IN
  (SELECT source,request_id FROM roles_read_requests WHERE expires_at<clock_timestamp() ORDER BY expires_at LIMIT 256);
 IF (SELECT count(*) FROM roles_read_requests)>=4096 THEN RETURN false; END IF;
 IF NOT roles_read_claim_budget('request') THEN RETURN false; END IF;
 INSERT INTO roles_read_requests(source,request_id,request_digest,expires_at)
 VALUES('insights.bittrees.org',p_id,p_digest,clock_timestamp()+interval '2 minutes');
 RETURN true;
END $$;
REVOKE ALL ON FUNCTION roles_read_claim_budget(text),roles_read_cardinality_guard(),roles_read_consume_request(uuid,text) FROM PUBLIC;
REVOKE ALL ON roles_read_capsules,roles_read_capsule_head,roles_read_sync_state,roles_read_evidence,roles_read_invalidations,
 roles_read_source_bindings,roles_read_requests,roles_read_budgets,roles_read_reconcile_lease FROM PUBLIC;
