# Dormant independent email-delivery approval lifecycle

Local source and fixture tests only. No route, migration runner, environment flag,
production SQL, queue, signature or deployment imports or enables this lifecycle.
It grants no role, wallet or signing authority. V2 remains a separate approval.

## Exact domains and recipes

`lib/legacy-email-delivery-schema.mjs` copies Roles' pure strict policy parser and
message format. The immutable proposal kind is `legacy-email-delivery-policy`;
its document kind is `bittrees.legacy-email-delivery.policy`, and its domain is
`Bittrees legacy email delivery approval v1\n`.

`legacyEmailDeliveryRecipe({policy, expectedHead}, {now})` produces an unsigned
canonical document/message/digest and missing evidence list. It creates no Safe
nonce, execution transaction or proposal record. `expectedHead` has revision,
digest, generation and status. Only the next independent revision is accepted.

`legacyEmailDeliveryRevocationRecipe({revocation, expectedHead}, {now})` requires
kind `bittrees.legacy-email-delivery.revocation`, chain 1, Root, consumer
`insights.bittrees.org`, current controllerDigest, exact target revision/digest,
issuedAt and nonce. Its domain is `Bittrees legacy email delivery revocation v1\n`
and stored proposal kind is `legacy-email-delivery-revocation`.

`activateLegacyEmailDelivery(proposal, hash, adapters, {now})` requires canonical
immutable message, specialized native proof, fresh actual dependencies before and
after verification, the same independent head/guard and atomic publication.

## Native proof

`verifyLegacyEmailDeliveryExecution(proposal, hash, dependencies)` is a separate
strict purpose wrapper over `recorded-native-message-proof.mjs`. It uses the
reviewed native Safe 1.4.1 proof mechanics: exact stored transaction/hash/nonce,
pinned SignMessageLib delegatecall/value/calldata, native success and SignMsg,
empty stored-message proof at finalized/latest, owner/configuration/code pins,
canonical inclusion and fresh canonical rechecks. Its output is the same recorded
proof metadata with the exact supplemental Safe message hash and root digest.

V2's existing exported proof function and accepted kinds/domains are unchanged.
The low-level mechanics are shared, but neither typed wrapper accepts the other
purpose. This module does not enable its generic low-level helper as a route.
The existing per-proof RPC count excludes dependency collectors and verifyRoot;
whole-operation limits and paid-provider behavior still require separate review.

## Existing database adapter only

`createLegacyEmailDeliveryStore({db, policy?, readDependencies,
readRootDependencies, now})` returns `readContext(proposal)`,
`compareAndSwapHead(request)` and `reconcile(proposal, executionHash)`. The optional
policy is an additional positive review pin. Mode is determined from the exact
immutable `public.tld_proposals` row, never a browser flag. Existing explicitly
injected parameterized/normalized database handles are required. No connections,
resources, secrets or migrations are created. Views/foreign/missing relations deny.
All persistent relations and catalog functions are explicitly schema-qualified.

The canonical Roles schema is copied only into
`tests/fixtures/legacy-email-delivery.sql`. Independent tables are
`public.roles_email_delivery_policies` and `public.roles_email_delivery_head`,
with pending/active/revoked records and an initial 0/null/0/empty head. Publication
locks controller policy/head, supplemental head/record, V2 head/record, watch,
source and exact prepared proposal; compares the full guard and immutable tuple;
then inserts supplemental approval, advances its head, records audit and marks
that proposal activated in one statement. Any failure rolls back every write.
There is no roles_workflow_policy call in this publisher. The Roles issuer's
VOLATILE projection observation requires its separate repeatable-read boundary.

Positive activation requires current exact controller and Root bindings, active
approved V2 digest, pinned enabled/unrevoked/unexpired source, reviewed healthy
contiguous watch, matching current chain facts and canonical anchors. The original
collector timestamp/expiry is preserved and checked again at DB clock publication.
`readDependencies()` must include the actual V2 chain witness and
`readCapsuleApproval: {digest, finalized, latest}`. Each block proof has
`{mode, messageHash, block}` from independently checking the active V2's exact
stored message at that pinned block. A historical V2 DB record is insufficient.

Root-negative recovery uses only fresh `readRootDependencies()` plus the exact
current controller digest and independent head/proposal guard. Old supplemental
expiry, V2/source/watch service failure, or an expired parent policy cannot block
revocation. Stored native Root proof remains mandatory. Supplemental activation
and revocation NEVER update the common Insights source binding, V2, controller
head, registry, appointments or role grants. Revocation retires only the previous
supplemental record and advances its independent revision/generation.

The 1024-record schema capacity retains audited history. Positive publication
stops at 1023 records, reserving the final slot for Root-negative revocation.
This invariant requires the reviewed publisher to be the sole history writer;
raw/pending record insertion must not be granted to workers or clients.

## Lost responses and holds

The activation entry point first tries read-only durable receipt reconciliation.
Exact saved proposal, canonical historical recipe, specialized proof, approval
and audit must match. It does not recollect authority, sign, retry a mutation or
restore an old head. A newer/revoked head returns superseded for an older receipt;
receipt status is not current permission to access the app.

Local PGlite tests cover strict domains, unchanged V2/source/controller state,
positive dependency rejection, root recovery, atomic rollback, concurrent CAS,
last-moment V2 generation changes, response loss/replay and history recovery space.
They use synthetic threshold signatures and fixture chain observations.

Production credentials/co-location/privileges, actual collector/issuer binding,
server deadlines, UI/API integration, current approved heads and private queue,
whole-operation request/cost bounds, recurring costs and gas sponsorship remain
holds. The unsigned supplemental packet remains unstaged and unapproved; V2 does
not approve it. No current production authority follows from these local tests.
