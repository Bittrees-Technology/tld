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

`readContext()` returns fresh verified controller and chain bindings, the current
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
  response-loss reconciliation. The real adapter is locally tested but not connected to production.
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

`createReadAdmissionPublicationStore({db, capsule, now})` returns `readContext`
and `compareAndSwapHead`. `db` must be an explicitly injected existing Roles
handle supporting parameterized `query(sql, params)`. There is no connection,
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
appointments, source enable flag and grants are never written.

Lost-response recovery must reconcile the saved proposal id/digest/head; the
adapter does not retry or issue a replacement write. The production connection,
permission review and recovery UI remain outstanding. Local tests establish
SQL behavior with fixture signatures and code observations; they do not establish
live owner approval, sponsorship or production readiness.
