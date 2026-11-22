-- Explicit newfeature ledger in the Roles AUTHORITY database only. Not an
-- automatic migration, not a copy/view/foreign link of TLD's proposal queue.
BEGIN;
CREATE TABLE IF NOT EXISTS public.roles_read_publication_intents(
 operation_id uuid PRIMARY KEY,id uuid UNIQUE NOT NULL,
 command_digest text NOT NULL CHECK(command_digest ~ '^[a-f0-9]{64}$'),
 command jsonb NOT NULL CHECK(octet_length(command::text)<=110000),
 status text NOT NULL DEFAULT 'prepared' CHECK(status IN ('prepared','activated')),
 payload jsonb NOT NULL,message text NOT NULL,digest text NOT NULL CHECK(digest ~ '^[a-f0-9]{64}$'),
 safe_tx_hash text UNIQUE NOT NULL CHECK(safe_tx_hash ~ '^0x[a-f0-9]{64}$'),transaction_data jsonb NOT NULL,
 proof jsonb CHECK(proof IS NULL OR octet_length(proof::text)<=65536),
 receipt jsonb CHECK(receipt IS NULL OR octet_length(receipt::text)<=100000),created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(command->>'kind' IS NOT DISTINCT FROM 'roles-read-publication-command' AND command->>'source' IS NOT DISTINCT FROM 'bittrees-tld.vercel.app'
  AND command->>'target' IS NOT DISTINCT FROM 'roles-read-publication-intents-v1' AND command->'version' IS NOT DISTINCT FROM '1'::jsonb),
 CHECK((status='prepared' AND proof IS NULL AND receipt IS NULL) OR
       (status='activated' AND proof IS NOT NULL AND receipt IS NOT NULL)),
 CHECK((command->>'operationId') IS NOT DISTINCT FROM operation_id::text AND (command->'proposal'->>'id') IS NOT DISTINCT FROM id::text),
 CHECK(command->'proposal'->'payload' IS NOT DISTINCT FROM payload AND command->'proposal'->>'message' IS NOT DISTINCT FROM message
   AND command->'proposal'->>'digest' IS NOT DISTINCT FROM digest AND command->'proposal'->>'safe_tx_hash' IS NOT DISTINCT FROM safe_tx_hash
   AND command->'proposal'->'transaction_data' IS NOT DISTINCT FROM transaction_data),
 CHECK(status='prepared' OR (receipt->'version' IS NOT DISTINCT FROM '1'::jsonb AND receipt->>'kind' IS NOT DISTINCT FROM 'roles-read-publication-receipt'
  AND receipt->>'operationId' IS NOT DISTINCT FROM operation_id::text AND receipt->>'commandDigest' IS NOT DISTINCT FROM command_digest
  AND receipt->>'proposalId' IS NOT DISTINCT FROM id::text AND receipt->>'action' IS NOT DISTINCT FROM payload->>'kind'
  AND receipt->>'transactionHash' IS NOT DISTINCT FROM command->>'transactionHash' AND receipt->'proof' IS NOT DISTINCT FROM proof
  AND receipt->'applied'->'revision' IS NOT DISTINCT FROM payload->'document'->'revision'
  AND receipt->'applied'->>'digest' IS NOT DISTINCT FROM digest
  AND (receipt->'applied'->>'generation')::bigint IS NOT DISTINCT FROM (command->'proposal'->'payload'->'expectedHead'->>'generation')::bigint+1
  AND receipt->'applied'->>'status' IS NOT DISTINCT FROM CASE WHEN payload->>'kind' LIKE '%revocation' THEN 'revoked' ELSE 'active' END
  AND receipt->>'committedAt' IS NOT NULL AND receipt->>'committedAt' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$')),
 CHECK(payload->>'kind' IN ('read-admission-capsule','read-admission-capsule-revocation',
   'legacy-email-delivery-policy','legacy-email-delivery-revocation'))
);
REVOKE ALL ON TABLE public.roles_read_publication_intents FROM PUBLIC;
CREATE OR REPLACE FUNCTION public.roles_read_publication_intent_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Publication operation history cannot be deleted'; END IF;
 IF TG_OP='UPDATE' THEN
  IF (pg_catalog.to_jsonb(NEW)-ARRAY['status','proof','receipt']) IS DISTINCT FROM
     (pg_catalog.to_jsonb(OLD)-ARRAY['status','proof','receipt']) OR OLD.status='activated' THEN
   RAISE EXCEPTION 'Publication operation identity/receipt is immutable'; END IF;
  RETURN NEW;
 END IF;
 -- All importers use one fixed feature lock; no DELETE/eviction of live history.
 PERFORM pg_catalog.pg_advisory_xact_lock(780012933::bigint);
 IF EXISTS(SELECT 1 FROM public.roles_read_publication_intents WHERE operation_id=NEW.operation_id
  AND command_digest=NEW.command_digest AND command=NEW.command) THEN RETURN NEW; END IF;
 IF (SELECT count(*) FROM public.roles_read_publication_intents)>=
  (CASE WHEN NEW.status='activated' AND NEW.payload->>'kind' LIKE '%revocation' THEN 1024 ELSE 1022 END) THEN
  RAISE EXCEPTION 'Publication history capacity exhausted'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.roles_read_publication_intent_guard() FROM PUBLIC;
DROP TRIGGER IF EXISTS roles_read_publication_intent_guard ON public.roles_read_publication_intents;
CREATE TRIGGER roles_read_publication_intent_guard BEFORE INSERT OR UPDATE OR DELETE
 ON public.roles_read_publication_intents FOR EACH ROW EXECUTE FUNCTION public.roles_read_publication_intent_guard();
CREATE OR REPLACE FUNCTION public.roles_read_finalize_publication_intent(
 p_command_digest text,p_command jsonb,p_proof jsonb,p_receipt jsonb) RETURNS uuid
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE saved public.roles_read_publication_intents%ROWTYPE;
 op uuid:=(p_command->>'operationId')::uuid;
 pid uuid:=(p_command->'proposal'->>'id')::uuid;
 expected_action text;
BEGIN
 PERFORM pg_catalog.pg_advisory_xact_lock(780012933::bigint);
 IF p_proof->>'mode' IS DISTINCT FROM 'safe-1.4.1-recorded-message-v1' OR
  p_proof->>'transactionHash' IS DISTINCT FROM p_command->>'transactionHash' OR
  p_proof->>'safeTxHash' IS DISTINCT FROM p_command->'proposal'->>'safe_tx_hash' THEN
  RAISE EXCEPTION 'Publication proof identity mismatch'; END IF;
 expected_action:=CASE WHEN p_command->'proposal'->'payload'->>'kind' LIKE 'read-admission-%'
  THEN 'tld_read_capsule:' ELSE 'tld_email_delivery:' END ||
  pg_catalog.jsonb_build_object('actor','0x1b6c450fadb7c77191f152473fc2f79dc515fa77',
   'action',p_command->'proposal'->'payload'->>'kind',
   'revision',p_command->'proposal'->'payload'->'document'->'revision',
   'digest',p_command->'proposal'->>'digest')::text;
 PERFORM 1 FROM public.roles_audit WHERE id=(p_receipt->>'auditId')::uuid
  AND actor='0x1b6c450fadb7c77191f152473fc2f79dc515fa77' AND action=expected_action;
 IF NOT FOUND THEN RAISE EXCEPTION 'Successful local publication audit required'; END IF;
 SELECT * INTO saved FROM public.roles_read_publication_intents WHERE operation_id=op FOR UPDATE;
 IF FOUND THEN
  IF saved.command_digest IS DISTINCT FROM p_command_digest OR saved.command IS DISTINCT FROM p_command THEN
   RAISE EXCEPTION 'Publication operation identity conflict'; END IF;
  IF saved.status='activated' THEN
   IF saved.proof IS DISTINCT FROM p_proof OR saved.receipt IS DISTINCT FROM p_receipt THEN
    RAISE EXCEPTION 'Publication receipt conflict'; END IF;
   RETURN saved.id;
  END IF;
  UPDATE public.roles_read_publication_intents SET status='activated',proof=p_proof,receipt=p_receipt WHERE operation_id=op;
 ELSE
  IF p_command->'proposal'->'payload'->>'kind' NOT LIKE '%revocation' THEN
   RAISE EXCEPTION 'Positive publication requires an existing prepared intent'; END IF;
  INSERT INTO public.roles_read_publication_intents(operation_id,id,command_digest,command,status,payload,message,digest,safe_tx_hash,transaction_data,proof,receipt)
  VALUES(op,pid,p_command_digest,p_command,'activated',p_command->'proposal'->'payload',p_command->'proposal'->>'message',
   p_command->'proposal'->>'digest',p_command->'proposal'->>'safe_tx_hash',p_command->'proposal'->'transaction_data',p_proof,p_receipt);
 END IF;
 RETURN pid;
END $$;
REVOKE ALL ON FUNCTION public.roles_read_finalize_publication_intent(text,jsonb,jsonb,jsonb) FROM PUBLIC;
COMMIT;
