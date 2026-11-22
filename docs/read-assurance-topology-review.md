# Publication across the verified TLD / Roles database boundary

Status: direct two-handle v1 accepted for local source implementation on 22 November 2026. This document does not authorize production DDL, roles, grants, credentials, a bridge, workers or feature enablement.

## Finding and evidence

The deployed default-off publisher cannot activate against the inspected topology. `createReadAssuranceRuntime` assumes one connection has both a local `tld_proposals` table and local Roles authority, audit, and read sidecars. Neither inspected handle satisfies that assumption:

| Handle | Local ordinary tables | Missing / foreign inputs |
| --- | --- | --- |
| Roles | controller head/policies, identity links, administration, councils, BGOV, audit | `tld_proposals` absent; new read sidecars and lock helper absent |
| TLD | `tld_proposals` | controller head/policies, audit and administration are foreign tables; new sidecars/helper absent |

The inspected existing application credentials are broader than the intended publisher boundary. They are not approved narrow credentials and must not become a fallback.

Private evidence (outside this repository): `operations/roles-completion-2026-10-28/roles-existing-handle-metadata-20261122.private.json`, SHA256 `452cea0b219532fd34bf5db373a6dbb70c73f44d95a5a241818bbfa4de3eb2e5`, and corresponding `tld-existing-handle-metadata-20261122.private.json`, SHA256 `72a6469023ac1e9d7f6f4882066247f24c8b979613aa32c008d0b86e955f4586`. Both report `narrowReadinessProven:false`. Their application binding is based on historical exact-purpose cutover, live inventory and unchanged environment-metadata timestamp, not a current decrypted-DSN byte comparison. Do not overstate that evidence or open another handle merely to repeat it.

## Recommendation: direct restricted Roles connection plus TLD outbox

Retain the already planned TLD server trust class: native TLD authentication and actual typed Safe execution verification run in TLD, using the canonical Roles collectors. Give the publisher two explicit existing-service connections, with separate inspectors and responsibilities:

1. **TLD handle:** native session/challenge and proposal preparation stay local to TLD. Freeze the exact saved proposal and create a durable local publication outbox row in one TLD transaction. No Roles foreign relation participates.
2. **Roles approver handle:** the previously planned explicit restricted connection points to the Roles database. Roles owns the publication-command schema, SQL adapter, canonical dependency contract and receipt format. A feature-only command replaces the erroneous assumption that Roles has `tld_proposals`.
3. **Roles-local commit:** current controller locks, independent sidecars, source/watch changes, command transition, audit and durable receipt are committed in one Roles statement/transaction. No TLD connection, foreign-table lock or network callback is used inside it.
4. **TLD reconciliation:** after reading the exact durable Roles receipt, TLD completes the matching frozen local proposal. Failure here leaves an uncertain/frozen TLD request, not a rollback or second authority write.

This is a two-step durable workflow, not a distributed atomic transaction. Roles is the sole authority for whether publication committed. TLD owns preparation and presentation. The new local command is not a clone of the legacy TLD queue and contains no copied controller, membership or identity tables.

The existing broad app handles remain ineligible for publication. No new credential is created, selected or installed by this design. Until an actually approved narrow Roles role and exact database binding exist, publication remains off.

## Exact command contract

The strict canonical contract is owned by Roles `lib/read-publication-intents.mjs`, packaged from clean commit `c1626609a27d694ed2a4bc058ecf21fe8095dcc8`. Unknown fields are rejected:

| Field | Exact meaning |
| --- | --- |
| `version`, `kind` | `1`, `roles-read-publication-command` |
| `source`, `target` | `bittrees-tld.vercel.app`, `roles-read-publication-intents-v1`; no silent identity rename |
| `operationId`, `fence`, `frozenAt` | stable UUID, positive freeze fence and original ISO timestamp |
| `authentication` | `{principal: Root Safe, authenticatedAt: original ISO timestamp}`; native method/proof digest stay in TLD's local provenance records |
| `controller` | exact current `{revision,digest}` |
| `transactionHash` | original Ethereum execution hash, never replaced after uncertainty |
| `proposal` | exact `{id,payload:{kind,document,expectedHead},message,digest,safe_tx_hash,transaction_data}`; four existing purposes and ten existing Safe transaction fields only |

`commandDigest = SHA256(canonical(command))`, as implemented by the canonical Roles model. It is not a new Safe message or signature. Canonical command bytes are bounded to 100,000; the current HTTP input bound stays 96,000 bytes. Roles SQL command storage is separately bounded to 110,000 JSONB-text bytes. Every command/document/typed hash is checked at its appropriate existing proof boundary. No browser-supplied proof, collector callback, DB URL, transport URL, key, current policy, healthy flag or publication result is accepted.

**Signature distinction:** the existing Root native SafeMessage signs the exact purpose/document. The Safe transaction EIP-712 hash binds the nonce and native SignMessage transaction fields. It does **not** separately sign a TLD UUID, `fence`, or the entire `expectedHead` object. Those fields are immutable command identity / CAS preconditions, not new Root-signed grants. The signed document's controller digest, revision and previous digest must independently match current Roles state. Do not wrap the document in a different Safe message, alter the transaction, or claim a database identity hash is a Root signature.

The direct-connection design authenticates the trusted TLD publisher by the approved restricted DB identity; no new service signature is necessary. As in the existing intended design, code holding that write credential is trusted to run the actual verifier. Database permissions alone do not prove an RPC check happened or cryptographically withstand compromise of that publisher. A stronger source-verifier boundary is a separate design decision, not a property of this option.

## Durable records and state transitions

Proposed minimal new ordinary tables (names provisional, schemas owned/reviewed by their source owners):

**TLD: `tld_read_publication_outbox`**

- Primary key `operation_id`; immutable `proposal_id`, `fence`, `command_digest`, complete bounded command, original native-session provenance and `frozen_at`.
- Unique `(proposal_id,fence)` and one live intent per proposal. Foreign key to local `tld_proposals` with deletion restricted.
- State `frozen` -> `applied`; frozen also represents an uncertain result; exact receipt JSON/digest and database completion timestamp retained.
- Creation and freeze of the exact proposal happen in one local transaction with fixed row-lock order. A DB-level guard prevents editing/deleting its actor, payload, message, digest, Safe hash and transaction data while frozen or applied. Every existing proposal mutation path must respect this guard.
- Network send markers never mean committed. No automatic cancel, replacement UUID, incremented fence or new execution hash after a timeout.

**Roles: `roles_read_publication_intents`**

- Columns `operation_id` primary key, unique proposal `id`, immutable `command_digest`, complete `command`, purpose `payload/message/digest/safe_tx_hash/transaction_data`, `status`, `proof`, `receipt`, `created_at`. The Root/chain are fixed; unique Safe transaction hash prevents a new identity alias from publishing the same native transaction twice.
- `prepared` -> `activated`. Proof and receipt become non-null together, once; terminal fields and original identity cannot be changed or deleted.
- Normal registration of **all prepared purposes** stops at 1,022 rows. Two remaining slots are available only for inserting a successful activated negative result, one for each independent head. Failed proofs do not occupy these protected slots.
- At normal capacity, a negative frozen TLD command has no pre-imported Roles row. The actual native verifier and current Root dependency checks still run. Only the final successful Roles CAS can insert its activated command, proof and receipt.
- Canonical INVOKER `roles_read_finalize_publication_intent(text,jsonb,jsonb,jsonb)` is called only from the successful publication audit CTE. It validates the matching local audit/proof/receipt and raises on identity or receipt conflict, rolling back the entire head/source/audit transaction. Prepared positive intents remain mandatory. Exact committed retries read their receipt before any capacity-consuming insert.
- The ledger guard, finalizer and controller lock function bodies, configuration and bindings are pinned to canonical Roles source. Controller helper acquires the shared ledger advisory lock before controller/head locks; each first mutable head CTE depends on that helper. No network work occurs under those locks.
- No TLD cookie/session token, email, identity-link copy or private roster is stored in Roles.

Exact same intent plus same digest is an idempotent lookup. Same intent with different bytes is a 409 conflict. Same native transaction under another identity cannot consume another generation. History capacity and bounded retention are reviewed explicitly; committed/tombstoned identities cannot expire in a way that permits replay.

## Publication algorithm and proof boundary

1. TLD rechecks its actual current native Root session, same-origin/CSRF rules and unchanged original authentication timestamp. It reads the local saved proposal and rejects any altered typed transaction or payload. No SSO handoff, member session, controller label or service key becomes Root authentication.
2. Obtain only the current independent head/controller summary from Roles. Treat it as a review snapshot; the final Roles CAS is authoritative. A local TLD save cannot lock a remote head atomically. If the head changes, fail for review rather than silently regenerate the document or transaction.
3. For an existing frozen operation, look for its committed Roles receipt **before any RPC**. Otherwise first verify the actual typed finalized native Safe execution. Wrong or pending hashes create no outbox or Roles intent and leave the same saved review editable. The genuine proof receives a private request-scoped WeakMap brand binding every immutable proposal field and transaction hash; edits between proof and freeze fail the local SQL equality guard. Freeze/import only after that proof succeeds. Retain and consume the same proof within the original bounded operation; do not add a second native verification.
4. If no receipt exists, retain the actual verified execution above and use canonical Roles collectors with the same operation-scoped bounded transport/cache and current actual Roles controller policy. Reused proof must match its request scope, original five-second observation and canonical collector anchors; JSON/caller assertions cannot acquire that brand. Root ENS/control, Safe code/configuration/threshold, exact native message and transaction, canonical finality, registry epoch/policy, source/watch and recorded slots remain mandatory as appropriate to the purpose. No TLD-supplied current-policy copy or proof JSON substitutes for them.
5. Keep RPC/network work outside Roles locks. Retain the original observation timestamp and five-second evidence expiry. The final Roles CAS rechecks database time, immutable command, expected independent head/generation, current controller digest/policy, source/watch dependencies and current command state under short fixed-order local locks. Policy expiry and positive eligibility apply to positive publication; independent Root-only recovery still bypasses failed positive eligibility without bypassing current Root proof/controller identity.
6. In one Roles-local transaction write the approved independent history/head, intended source/watch changes, audit and committed command receipt. The genuine first bootstrap remains a separately audited, inactive-only preparation step: empty admission head, inactive source, zero evidence samples and no live watch lease. It is not admission or authority activation. The final Roles CAS rechecks those actual current bindings before enabling the source and advancing the head with its receipt. Failure can retain a genuine inactive baseline; it cannot leave an active head without its receipt.
7. Read back the exact receipt and reconcile TLD. If the HTTP job expires or the local finalization fails, retain the frozen command and original hashes. Reconciliation reads the existing receipt; it never runs a replacement publication just because a response was lost.

The 14-second HTTP usable deadline, bounded 128-call/12-second/2-MiB transport, five-second evidence freshness, database statement/lock timeouts and independent recovery rules are unchanged. Both DB handles observe the same whole-job cancellation/deadline. The feature-only TLD adapter executes local 3s/500ms/path settings and the actual query in one installed-Neon-driver transaction and forwards the same AbortSignal; no separate HTTP SET, global role change or cancellation-as-noncommit inference is allowed. The previous fixture counts of 116/125 calls are not evidence that the new two-handle path fits live latency, cost or capacity; validate the complete new path before enablement.

## Receipt and uncertain outcomes

The canonical receipt is `{version:1,kind:"roles-read-publication-receipt",operationId,commandDigest,proposalId,action,transactionHash,applied:{revision,digest,generation,status},proof,auditId,committedAt}`. Its command digest binds the complete frozen command, and the existing proof separately binds the exact Safe transaction/message. It is historical execution evidence, not an open-ended current-access certificate. It is stored byte-consistently with the Roles CAS and never redated.

For reconciliation, read that immutable receipt and the **current** independent head in one Roles snapshot. Return historical `appliedStatus` plus current `active/revoked/superseded` classification; a newer head never causes replay or false restoration. TLD validates every receipt identity against its frozen command before calling its pinned local INVOKER finalizer. That function locks proposal then outbox, validates the full original proposal, and raises on a zero-row proposal/outbox update, rolling back both local changes. The already-applied path also verifies the original proposal is activated with the identical proof; an applied outbox row alone is insufficient.

- Roles committed, reply lost: same intent reads the original receipt, no RPC/publication replay.
- TLD commit of receipt lost: read local row and compare the same receipt digest before another local update.
- No Roles row/receipt visible: outcome remains uncertain if a request could still arrive; this is not permission to unfreeze.
- Concurrent attempts: one Roles command/head transition wins; others reconcile or receive exact-head conflict. One publication audit/receipt, no second generation.
- Positive document expired after a prior commit: receipt lookup still returns historical evidence before current positive eligibility checks. It does not renew the document or source expiry.
- Negative recovery: current native Root verification is required, but broken positive service/watch/source state cannot prevent the separate recovery path.

Minimal v1 has **no cancel operation**. If cancellation is later needed, Roles must atomically create a terminal fence/tombstone for the same immutable intent and return a durable no-publication receipt before TLD can unfreeze. A timeout, 404 or unsigned error is never such proof. A committed authority change is reversed only by its separately reviewed Root-approved revocation, not by changing a TLD display row.

## Native authentication gap

Current TLD sessions retain principal and original authentication time, but consumed challenges/signatures are not a durable typed native-auth provenance record. Do not invent an authentication-method value from a browser field or treat a Roles read decision as Root sign-in.

The local source defines and persists a server-only native session method/proof digest at the existing successful native verification path and distinguish it from shared sign-in. Preserve original authenticated timestamps and all existing sessions; legacy sessions lacking the required provenance remain usable for their existing scope but cannot silently acquire the new publication capability. Any required fresh native proof follows the existing Safe threshold flow. Do not log/export cookies or private keys. The chosen sidecar stores the verified method and proof digest, without raw signatures or cookies. Publication entry requires actual current native provenance and at most five minutes since original authentication. Immediately before Roles CAS it rechecks TLD and supplies a server-only witness with at most five seconds of residual validity, checked against the Roles database clock. This is bounded attestation, not atomic cross-database logout revocation. TLD rechecks native entry again before storing the returned receipt locally.

## Comparison with a typed HTTP broker

| Choice | Direct restricted Roles handle + frozen intent (recommended minimal v1) | Roles-hosted typed publisher broker |
| --- | --- | --- |
| Verifier owner at runtime | Existing trusted TLD server, canonical Roles proof/collector code | Roles server independently verifies native proof and current local policy |
| Data commits | Same Roles-local CAS/receipt; separate TLD reconciliation | Same; still not a cross-database atomic transaction |
| New access surface | Planned restricted DB connection, no new HTTP write route/source capability | New purpose-specific authenticated mutation endpoint, response signer and source authorization |
| Service trust | Existing planned TLD approver trust class; credential compromise remains material | TLD source signer alone cannot replace independent Roles proof, but needs explicit capability enrollment and strict replay rules |
| Minimality | Reuses current native verifier/collector and planned connection; changes persistence/adapter | Moves dispatcher/orchestrator/proof into Roles, adds protocol/source policy and server budget/hop |

The broker would expose explicit `context`, `publish`, and `receipt` operations under a new default-off publication endpoint. Each strict envelope would sign operation, exact command digest, source/audience, original native-auth provenance, transport request UUID and short issued/expiry timestamps using a separately reviewed existing key. `receipt` responses would bind request nonce and exact durable receipt/current-head snapshot with a purpose-separated Roles signature. Transport replay IDs and durable intent IDs remain separate: retries use fresh authenticated transport requests but the original immutable intent. No source headers, Origin value, browser JSON or generic callback can authenticate publication.

The current ecosystem-decision protocol is read-only and its strict request schema cannot carry this command or native-auth provenance. Existing signing-key availability, shared login, `project.admin`, and current read enrollment do not authorize a new broker mutation. An approved source/key/operation binding and explicit Root policy scope must exist before any such route is enabled. It must not silently rewrite the global controller policy, bump registry epoch, invalidate appointments or rename the existing TLD source identity. Therefore the broker is not the minimal fix and is not authorized merely by this review.

## Concrete implementation / migration gaps (all held)

1. **TLD-owned storage:** reviewed local intent/freeze schema, native-session provenance and immutable proposal guards; update review/save/activate/reconcile handlers to use only the TLD handle for local records. Remove the current cross-database head-lock/audit assumptions from `record()`.
2. **Roles-owned storage:** reviewed local intent/receipt schema and existing independent read sidecars/helper, all ordinary local relations. No local `tld_proposals` clone, copied authority table, foreign synonym or disabled locality check.
3. **Canonical publisher contract:** move/own the Roles command CAS/receipt contract in Roles source. Adapt both current stores and Root bootstrap initializer from `tld_proposals` to the strict feature intent; preserve actual proof validators, command equality and historical reconciliation. Package only that reviewed source closure into TLD.
4. **Connection boundaries:** split current single inspector into TLD-local and Roles-publisher inspectors. Verify explicit existing database identities and session identity, local relation kinds, exact helper body/configuration, approved nonlogin unreachable helper owner, trigger/column/reachable-role negatives and narrow rights. The name-only helper-owner pin still needs an independently approved current name/OID baseline. Existing broad app credentials fail; no fallback, provisioning or grant is authorized here.
5. **Atomic initial publication:** preserve the explicitly inactive-only genuine baseline preparation, and couple every actual publication head/source change with its Roles receipt; never treat bootstrap preparation as activation or copy foreign healthy flags.
6. **Two-handle tests:** physically separate local Postgres databases (not just two schemas on one owner fixture), actual restricted session identities, no FDW or cross-DB transaction, real native fixtures/canonical collectors, one winner under concurrency. Inject losses before/after each local commit, after Roles commit before reply, and after TLD receipt commit; confirm original-ID reconciliation and no replacement calls. Include changed policy/head/epoch, expiry during DB wait, mismatched command, duplicate execution alias, stale/SSO auth, malformed receipt and broken-positive-state negative recovery. Preserve all 64 existing appointments and unrelated records without migrations/reissuance.
7. **Whole-operation budget:** measure both database/network phases with original deadlines, bounded transport and real wire accounting. No third collector, redated observation, raised RPC cap, extra paid service or recurring poller as a workaround.
8. **Separate activation approval:** actual existing narrow role/owner and topology approval, schema/grants review, current full policy/appointment continuity, RPC/service cost basis, consumer acceptance and exact Safe proof/sponsorship gates. No production changes or staged Safe transaction follow automatically from source tests or this design.

The accepted implementation is local and default-off; this review does not deploy or activate it. The deployed dispatcher remains off and the original five-call batch remains unstaged. No proposed intent, migration or broker request has been inserted or sent.
