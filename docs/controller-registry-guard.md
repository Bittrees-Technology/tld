# Controller policy and registry binding

TLD's shared policy head and Ethereum registry are independent records. A successful Root Safe message is not proof that the registry contains the same policy or that its epoch-bound appointments survived a change.

## Mandatory checks

Current shared-policy rechecks, including ordinary policy nonces, use `verifyControllerPolicyRegistry`. It verifies the policy document digest, Ethereum chain, reviewed registry proxy, implementation and proxy-admin code/slots, proxy-admin owner, Root, expiry, unpaused state and each reviewed project's enabled flag at both finalized and latest canonical blocks. It rejects pre-deployment or missing block anchors and manifest/project-epoch disagreement between the two heads, then repeats the canonical anchor checks. A maximum accepted observation age of eight seconds is enforced. This is not a whole-operation cancellation timer: the existing HTTP transport bounds each request to eight seconds with zero retries and no automatic alternate-provider or paid fallback, so a failed multi-step operation can take longer. The configured existing RPC may itself be metered; no new provider or billing fallback is enabled. The dependency list is the union of the reviewed 34-project inventory and current/candidate `ecosystem.*` scopes, including observation scopes. Unknown projects are retained and rejected as unreviewed; they are never implicitly enrolled.

`shared/registry-policy-binding.mjs` is the canonical dependency-free Roles comparison contract (SHA256 `6a157bd8d81a00487cff6d98a8e9a6f07f68357a024d5397580a245cddb88ae2`). Controller deployment pins are separate from older historical project-package pins. Inventory membership is not permission. Gov, Research and Capital keep their native authority, and source/private ownership checks and Safe thresholds remain separate.

Workspace/project preparation and activation require a current controller binding. New shared-policy validation/preparation, stored-draft validation and policy activation require complete continuity. HTTP, MCP and policy sync use the same controller functions. Sync cannot advance a head around this gate. A repeated activation of the current policy now performs its current recheck; old activated records return historical, unverified status instead of claiming current readiness. Historical message/transaction inspection stays available.

## Deliberate hold on new digests

Every registry `setPolicy` advances the policy epoch. V1 omits operational continuity, and V2 is specific to CryptoDirectory definitions. Neither is proof of a complete current all-project roster.

New digest-changing approvals therefore fail closed until a reviewed generic continuity path exists. There is no environment flag, client field or ordinary nonce that turns this hold off. The old project-package constructor no longer emits a standalone `setPolicy`. A generic recovery format has not been invented or represented as reviewed. Existing tests can supply explicit synthetic boundary ports to isolate older schema/transaction/CAS invariants; production entry points do not expose those ports.

This changes availability: TLD will refuse new shared-policy approval preparation and activation, and registry-dependent workspace changes will wait while the binding is mismatched. It does not repair the registry or revoke existing records.

## Existing approval and recovery

Do not alter an already approved policy's nonce, message, digest, predecessor or grants. An existing ordinary-nonce approval can still be inspected and rechecked with mandatory current registry verification. Its stored execution proof must still be verified through the normal native path. Root/Safe read and independent transaction recovery controls remain separate; this change prepares no recovery transaction.

A complete unsigned recovery needs the exact approved document and independently verified Root execution, current policy epoch, project epochs/manifests, definitions and complete appointment history/roster, including operational issuers and admin parents. Its atomic calls must preserve all intended appointments across any epoch change. A matching digest alone does not establish that continuity: binding proofs explicitly report `appointmentContinuityVerified:false` and `grantsAuthority:false`.

## Validation and release boundary

Focused Node tests cover ordinary-nonce verification, either-head drift/expiry/disable/pause, code/root/chain/anchor/freshness failures, unknown-scope retention, default new-policy rejection, current-policy recheck and preparation/activation refusal before writes. No live RPC, wallet, SQL migration or approval mutation is needed for those fixtures.

Full suite, build and browser acceptance remain required before release. Local capacity limits do not waive those checks; existing hosted validation can run the exact candidate. Deployment does not activate a policy or prove recovery complete.
