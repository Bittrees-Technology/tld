# Dormant read admission capsule support

This local module implements a distinct proposal and activation contract. No API,
database schema, environment setting, scheduler or production consumer imports it.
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
  verifies the stored exact message and invokes the existing controller
  `verifyExecution` through a trusted adapter. It then rechecks dependency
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

`verifyExecution(proposal, hash)` wraps the existing controller verifier. It must
retain canonical finalized receipt, root Safe success, exact message EIP-1271
and current root verification. A finality proof remains insufficient until the
other adapters and capsule bindings also pass.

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
  response-loss reconciliation. The test store is only a local fixture.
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
