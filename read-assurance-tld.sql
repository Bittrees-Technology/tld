-- TLD-owned local sidecars only. Operator-reviewed; NOT an automatic migration.
BEGIN;
CREATE TABLE IF NOT EXISTS public.tld_read_native_sessions (
 session_hash text PRIMARY KEY REFERENCES public.tld_sessions(hash) ON DELETE CASCADE,
 principal text NOT NULL,
 authenticated_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 method text NOT NULL CHECK (method='tld-native-root-safe-v1'),
 proof_digest text NOT NULL CHECK (proof_digest ~ '^[a-f0-9]{64}$'),
 CHECK (expires_at>authenticated_at)
);
CREATE TABLE IF NOT EXISTS public.tld_read_publication_outbox (
 operation_id uuid PRIMARY KEY,
 proposal_id uuid NOT NULL UNIQUE REFERENCES public.tld_proposals(id) ON DELETE RESTRICT,
 fence bigint NOT NULL CHECK (fence>0),
 command_digest text NOT NULL UNIQUE CHECK (command_digest ~ '^[a-f0-9]{64}$'),
 command jsonb NOT NULL CHECK (jsonb_typeof(command)='object' AND octet_length(command::text)<=192000),
 authentication_proof_digest text NOT NULL CHECK (authentication_proof_digest ~ '^[a-f0-9]{64}$'),
 state text NOT NULL DEFAULT 'frozen' CHECK (state IN ('frozen','applied')),
 receipt jsonb,
 frozen_at timestamptz NOT NULL,
 completed_at timestamptz,
 CHECK ((state='frozen' AND receipt IS NULL AND completed_at IS NULL) OR
        (state='applied' AND jsonb_typeof(receipt)='object' AND completed_at IS NOT NULL))
);
CREATE OR REPLACE FUNCTION public.tld_guard_read_publication_outbox()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Read publication identity cannot be deleted'; END IF;
 IF ROW(NEW.operation_id,NEW.proposal_id,NEW.fence,NEW.command_digest,NEW.command,NEW.authentication_proof_digest,NEW.frozen_at)
 IS DISTINCT FROM ROW(OLD.operation_id,OLD.proposal_id,OLD.fence,OLD.command_digest,OLD.command,OLD.authentication_proof_digest,OLD.frozen_at)
 OR OLD.state='applied' OR NEW.state<>'applied' THEN RAISE EXCEPTION 'Read publication identity is immutable'; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS tld_read_publication_outbox_immutable ON public.tld_read_publication_outbox;
CREATE TRIGGER tld_read_publication_outbox_immutable BEFORE UPDATE OR DELETE ON public.tld_read_publication_outbox
FOR EACH ROW EXECUTE FUNCTION public.tld_guard_read_publication_outbox();
CREATE OR REPLACE FUNCTION public.tld_guard_frozen_read_proposal()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM public.tld_read_publication_outbox WHERE proposal_id=OLD.id) THEN
  IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Frozen read proposal cannot be deleted'; END IF;
  IF ROW(NEW.id,NEW.actor,NEW.payload,NEW.message,NEW.digest,NEW.safe_tx_hash,NEW.transaction_data,NEW.created_at)
  IS DISTINCT FROM ROW(OLD.id,OLD.actor,OLD.payload,OLD.message,OLD.digest,OLD.safe_tx_hash,OLD.transaction_data,OLD.created_at)
  THEN RAISE EXCEPTION 'Frozen read proposal cannot be edited'; END IF;
  IF ROW(NEW.status,NEW.proof) IS DISTINCT FROM ROW(OLD.status,OLD.proof) AND NOT EXISTS(
   SELECT 1 FROM public.tld_read_publication_outbox o WHERE o.proposal_id=OLD.id AND o.state='applied'
   AND NEW.status='activated' AND NEW.proof=o.receipt->'proof')
  THEN RAISE EXCEPTION 'Frozen read proposal requires a matching publication receipt'; END IF;
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS tld_frozen_read_proposal_immutable ON public.tld_proposals;
CREATE TRIGGER tld_frozen_read_proposal_immutable BEFORE UPDATE OR DELETE ON public.tld_proposals
FOR EACH ROW EXECUTE FUNCTION public.tld_guard_frozen_read_proposal();
CREATE OR REPLACE FUNCTION public.tld_read_finalize_publication(p_operation uuid,p_digest text,p_receipt jsonb)
RETURNS uuid LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE saved public.tld_read_publication_outbox%ROWTYPE;proposal public.tld_proposals%ROWTYPE;
BEGIN
 SELECT p.* INTO proposal FROM public.tld_proposals p JOIN public.tld_read_publication_outbox o ON o.proposal_id=p.id
 WHERE o.operation_id=p_operation FOR UPDATE OF p;
 IF NOT FOUND THEN RAISE EXCEPTION 'Original local proposal missing'; END IF;
 SELECT * INTO saved FROM public.tld_read_publication_outbox WHERE operation_id=p_operation FOR UPDATE;
 IF NOT FOUND OR saved.command_digest IS DISTINCT FROM p_digest OR
  p_receipt->>'operationId' IS DISTINCT FROM p_operation::text OR p_receipt->>'commandDigest' IS DISTINCT FROM p_digest
  OR p_receipt->>'proposalId' IS DISTINCT FROM proposal.id::text
  OR pg_catalog.jsonb_build_object('id',proposal.id::text,'payload',proposal.payload,'message',proposal.message,'digest',proposal.digest,'safe_tx_hash',proposal.safe_tx_hash,'transaction_data',proposal.transaction_data) IS DISTINCT FROM saved.command->'proposal'
  OR proposal.actor<>'0x1b6c450fadb7c77191f152473fc2f79dc515fa77'
 THEN RAISE EXCEPTION 'Local publication identity conflict'; END IF;
 IF saved.state='applied' THEN
  IF saved.receipt IS DISTINCT FROM p_receipt OR proposal.status<>'activated' OR proposal.proof IS DISTINCT FROM p_receipt->'proof'
  THEN RAISE EXCEPTION 'Recorded receipt and original proposal differ'; END IF;
  RETURN saved.operation_id;
 END IF;
 IF saved.state<>'frozen' OR proposal.status<>'prepared' THEN RAISE EXCEPTION 'Original local publication is not pending'; END IF;
 UPDATE public.tld_read_publication_outbox SET state='applied',receipt=p_receipt,completed_at=pg_catalog.clock_timestamp()
 WHERE operation_id=p_operation AND state='frozen' AND command_digest=p_digest;
 IF NOT FOUND THEN RAISE EXCEPTION 'Local receipt transition lost'; END IF;
 UPDATE public.tld_proposals SET status='activated',proof=p_receipt->'proof' WHERE id=proposal.id AND status='prepared';
 IF NOT FOUND THEN RAISE EXCEPTION 'Local proposal finalization lost'; END IF;
 RETURN saved.operation_id;
END $$;
REVOKE ALL ON FUNCTION public.tld_read_finalize_publication(uuid,text,jsonb) FROM PUBLIC;
REVOKE ALL ON TABLE public.tld_read_native_sessions,public.tld_read_publication_outbox FROM PUBLIC;
REVOKE ALL ON FUNCTION public.tld_guard_read_publication_outbox(),public.tld_guard_frozen_read_proposal(),public.tld_read_finalize_publication(uuid,text,jsonb) FROM PUBLIC;
COMMIT;
