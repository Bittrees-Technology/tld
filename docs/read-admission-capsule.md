# Dormant read admission capsule support

This local module implements a distinct proposal and activation contract. No API,
production database schema, environment setting, scheduler or production consumer imports it.
The shared message and capsule parser match the Roles working contract reviewed
on 22 November 2026. Changes require parity review. The consumer explicitly pins
`sourceKeyDigest` and `emailCodeEligibility` (`disabled` or
`verified-profile-candidate-only-v1`). The latter only permits a separate delivery
eligibility check for an already verified profile email. It establishes neither
email ownership nor access: native email verification and canonical admission
remain required. No email preflight runtime is enabled by this module.

## Export contract

- `readAdmissionCapsuleRecipe({capsule, expectedHead}, {now})` strictly parses and
  canonicalizes the signed document. It returns the message, digest, separate
  proposal kind, unsigned status and the missing operational evidence. The default
  expiry is signed explicitly after parsing. No Safe nonce or transaction is made.
- `readAdmissionRevocationRecipe({revocation, expectedHead}, {now})` targets the
  current active capsule in a separate root-approved revocation message. It
  advances the independent revision. Restoring admission needs a later revision.
- `readAdmissionCapsuleLifecycle(proposal, context, {now})` rejects stale or
  mismatched prepared proposals. The two capsule kinds are separate from global
  policies, project packages and workspace actions.
- `activateReadAdmissionCapsule(proposal, transactionHash, adapters, {now})`
  verifies the stored exact message and requires the specialized recorded-message
  proof through a trusted adapter. It then rechecks dependency
  closure and atomically publishes the independent head, approval and audit.
  This export must remain unreachable from production until approved integration.

A stored proposal has an immutable id, prepared status, exact Safe transaction
hash, message and digest, plus payload `{kind, document, expectedHead}`.
The server must construct and save those values using its reviewed preparation
path. Browser request fields cannot become verification adapters or a trusted
stored proposal.

## Required trusted adapters

`readContext(storedProposal)` returns fresh verified controller and chain bindings, the current
independent capsule head, reviewed healthy watch configuration, and a durable
publication guard. Controller and chain objects must exactly match the capsule's
pinned objects. The collector owns the primary/finalized evidence, exact root
owner/threshold and contract dependency closure and verified watch descriptor.

`verifyExecution(proposal, hash)` must call `verifyRecordedCapsuleExecution` from
`lib/read-admission-capsule-proof.mjs` with trusted server dependencies. This wrapper
leaves the existing controller verifier unchanged and uses it after its stricter
checks. It requires canonical native `execTransaction` calldata, the independently
derived Safe transaction hash including nonce, exact delegatecall/value/calldata
to the pinned official Safe 1.4.1 SignMessageLib, the matching root `SignMsg`, and
the exact message's recorded bit and EMPTY EIP-1271 proof at finalized and latest
blocks. It verifies the reviewed proxy/singleton/handler/library code, no guard
or modules, and current owners/threshold/code-designator hashes at the block
before execution, execution, finalized and latest. It rechecks canonical anchors.
Native threshold signatures in `execTransaction` are required; they are distinct
from the empty stored-message EIP-1271 read proof. No owner signature hook is
called to validate that recorded message.

Export: `verifyRecordedCapsuleExecution(proposal, hash, {client, verifyRoot,
readRootConfiguration, expectedRootConfigurationDigest, now})`. There is no
client or collector default. `readRootConfiguration(client, blockNumber)` returns
Roles' `readRootClosure` shape `{configuration, digest}`; the independently
reconstructed configuration must match it exactly. Returned proof fields are
`{transactionHash, blockNumber, blockHash, finalizedBlockNumber, mode, safeTxHash,
safeMessageHash, rootConfigurationDigest}` with mode
`safe-1.4.1-recorded-message-v1`. Generic proof metadata cannot publish this mode.
Both activation and distinct revocation use this wrapper.

`compareAndSwapHead(request)` is an atomic storage contract. Within one
transaction it must validate the current controller/watch/root publication guard,
the exact expected independent head and the still-prepared immutable proposal.
It then saves `next`, the approved exact document/message/proof, and the audit,
and marks that proposal applied. Return true only for that committed publication.
It must never advance the global controller head or mutate registry policy,
appointments, workspace grants or alias-to-wallet authority. A lost response
requires durable reconciliation by proposal and digest before retry.

The head shape is `{revision, digest, generation, status}`. Empty state is
revision/generation zero, null digest and empty status. Each approved activation
or revocation advances revision and generation. Runtime revocation and rollback
protection must use the authoritative independent head on every decision.

## Outstanding gates

- Reviewed current controller/registry/deployment/root/watch pins, including the
  exact root configuration digest definition and collector receipts.
- Durable guarded database publication, immutable proposal persistence and
  production recovery integration. Local durable publication and receipt reconciliation
  are implemented and tested but not connected to production.
- Native authenticated preparation/review UI and a purpose-specific API.
- Approved witness collection, alias/source/session expiry clamping, event
  completeness, revocation checks and runtime decision integration.
- Current Safe nonce and queue review, exact transaction hash, fork evidence and
  execution fee coverage. Local recipes deliberately supply none of these facts.
- Any enabling, migration, deployment, signature, execution or activation requires
  its own accepted integration and authorization.

Local tests cover exact-message approval through the existing verifier,
concurrent CAS, stale bindings, unhealthy watch, canonical default expiry,
independent revocation and rejection of replay or generic proposal kinds.

## Dormant durable publication adapter

`createReadAdmissionPublicationStore({db, capsule, readDependencies,
readRootDependencies, now})` returns `readContext`, `compareAndSwapHead`, and
`reconcile`. `capsule` is an optional positive-review pin, never a recovery policy. `db` must be an explicitly injected existing Roles
handle supporting parameterized `query(sql, params)`. Normalized `{rows}` and
row-array results are accepted; callable Neon handles use `fullResults:true`.
All persistent relations are explicitly in `public` and catalog lookups/functions
are explicitly in `pg_catalog`; a mutable search path cannot select a shadow.
There is no connection,
resource provisioning or migration. Ordinary local tables are required; missing,
view-backed or foreign relations fail closed. A deployment with cross-database
read-only mirrors needs an independently approved co-located write boundary.

The adapter uses the actual Roles `roles_read_capsule_head`, `roles_read_capsules`,
`roles_read_sync_state`, `roles_read_source_bindings` and controller head/policies,
plus existing `tld_proposals` and `roles_audit`. Exact schema copies under
`tests/fixtures` are only local PGlite fixtures, never production migrations.
A fixed lock order protects current controller/policy, all four independent head
fields, watch/root generation and canonical stamps, source key/binding and the
prepared proposal. The SQL guard hashes those locked rows. Publication compares
that guard again, exact message/digest/Safe hash/payload/transaction fields and
current deadlines/watch health, then inserts approval and document, advances the
independent head, saves an audit and marks the proposal activated in one atomic
statement. Failure anywhere rolls back every write. Root revocation advances
revision/generation, retires the preceding active record, and leaves a revoked
head that runtime admission rejects. The global controller head, registry,
appointments and role grants are never written. An approved activation enables
the exact pinned read source and clears its revocation marker; approved revocation
disables it and records revocation time. Both advance the source generation in
the same transaction and preserve its existing expiry without extension.

Lost-response recovery uses `reconcile(proposal, transactionHash)`: it compares
the immutable saved id/payload/message/digest/Safe hash/transaction, persisted
approval/proof and audit, then returns the durable receipt. The activation entry
point invokes this before current service eligibility or expiry checks. It never
collects another proof or retries the write. A newer or revoked head returns
`status: superseded` for an old approval, preserving `appliedStatus` as historical
information. A receipt does not establish current access. Production connection,
permission review and recovery UI remain outstanding. Local tests establish
SQL behavior with fixture signatures and code observations; they do not establish
live owner approval, sponsorship or production readiness.

## Fresh independent dependency boundary

The mandatory trusted `readDependencies()` callback runs outside DB locks and
returns the independently collected Roles dependency witness, not fields echoed
from the candidate: `{verified, checkedAt, expiresAt, chain, latestBlock,
latestBlockHash, finalizedBlock, finalizedBlockHash, ...}`. The approved binding
must use `collectReadAdmissionDependencies` with actual current DB policy and the
pinned transport/root review. Original `checkedAt`, expiry and every witness field
(including an existing guard) are retained. The adapter never re-dates evidence.
It requires a live lifetime no longer than five seconds, compares every actual
chain field and canonical anchor with the candidate/current sync rows, and binds
the full witness plus locked DB-row guard into the publication guard. Final SQL
rechecks the same witness, age and expiry against the DB clock; approval storage
retains that exact evidence reference. Changed or expired evidence fails closed.
A collector that returns fresh dependencies does not establish healthy watch
continuity or root approval. A cold or unhealthy cursor still blocks activation.
No live collector call is authorized by a passing local fixture.

The proof wrapper shares a per-proof exact-block cache with the reviewed root
closure reader. It is discarded after the proof; canonical block rechecks always
hit the underlying client. With the current reviewed closure reader its bound is
`63 + 4N` underlying client calls for N owners and four distinct pinned blocks:
71 for two owners, up to 127 for the supported maximum of 16. This includes chain,
transaction/receipt, block reads, code/storage and contract calls. The separately
injected `verifyRoot()` callback and fresh dependency collections before/after
proof and at publication are additional. The whole publication's 128-call budget
is NOT established by this per-proof count and remains a live-use hold. Tests measure the two-owner count and verify that canonical rechecks
remain fresh. These counts do not establish provider billing or sponsorship.

## Negative Root recovery

Operation mode comes from the immutable `public.tld_proposals` row. Caller flags
cannot select recovery. A prepared revocation must target the exact current active
independent head and advance its revision/generation. Its signed controller digest
must match the current DB controller document, even when that document is expired.
The separate mandatory trusted `readRootDependencies()` must independently establish
current Root chain ID, address, configuration digest, canonical finalized/latest
anchors and its original <=5-second observation lifetime. It has the same witness
shape as the positive reader but its `chain` needs only `{chainId, root,
rootConfigurationDigest}`. It must not depend on old NFT/member/service eligibility
or a not-yet-approved message. The exact finalized native Root proof is still
required. This reader never runs inside a DB lock.

Recovery does not require the old capsule's expiry, parent/controller binding,
watch health, continuity, enabled source, unrevoked source or source expiry.
Missing watch/source rows are included as absent in the locked guard and do not
block a negative action. Existing schema relations, current controller integrity,
head/proposal identity, fresh Root proof and atomic audit remain mandatory.
Positive activation retains all current policy, witness, watch, source-key and
expiry requirements; a negative approval cannot reactivate anything. Workers
cannot use either path to enable a source without its finalized Root approval.
