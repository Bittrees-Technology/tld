# TLD Bittrees

Private wallet workspace at **https://tld.bittrees.org**. GitHub: `Bittrees-Technology/tld`; Vercel: `bittrees-tech/bittrees-tld`.

## Safe dashboard

Ethereum mainnet root, Gov, Capital, and Research destination Safes are pinned to verified ENS destinations. Root is `0x1B6c450FaDB7c77191f152473FC2f79dC515FA77`; Research uses the destination, not the ENS owner.

The dashboard provides balances, current owners and threshold, pending multisig transactions, paginated executed multisig history, confirmations, raw transaction review, ETH transfers / arbitrary contract calls, signer addition/removal, threshold updates, same-nonce rejection proposals, transaction signing and execution, proposer addition/removal, and read-only modules/guard/fallback-handler inspection. Advanced Safe tools remain linked in Safe Wallet. Incoming transfers and module transaction histories are outside the multisig history view.

A current signer or proposer of the selected Safe must sign each submitted transaction. Only a current owner can confirm it or manage their proposer delegations. TLD superadmin status never grants Safe ownership. Execution first simulates the complete signed transaction; the connected wallet separately submits it and pays gas. No backend holds a wallet private key or broadcasts unsigned transactions.

Proposer removal uses Safe's official owner/delegate removal endpoint, which can remove that owner's delegation across multiple Safe scopes. Both the form and review describe this. Independent delegations by other owners remain. Signature collection depends on the Safe Transaction Service; service failures are visible, never empty success states. If Safe starts requiring a key, configure `SAFE_TRANSACTION_API_KEY` server-side.

## Controller login and signed changes

The **Sign in as bittrees.eth controller** button uses a SafeMessage EIP-712 signature when the connected wallet is the sole owner of the root Safe and its threshold is one. The root's EIP-1271 method verifies the signature. Other contract-wallet setups use the explicit contract-signature form. Ordinary signers/proposers use SIWE with one-use, five-minute challenges and eight-hour host-only Secure HttpOnly sessions.

Every TLD role/permission/admin change now becomes a controller transaction proposal. A session alone cannot mutate governance. Shared workspace text updates remain available to authorized writers.

Controller proposals use the official version-appropriate Safe SignMessageLib to approve the exact canonical message. The dashboard collects Safe transaction signatures, submits the proposal to the Safe service, and offers execution. Activation requires:

1. A successful Ethereum receipt emitted by the pinned root Safe for the exact stored Safe transaction hash.
2. Ethereum finality and a canonical receipt block.
3. EIP-1271 approval of the exact message at the finalized block.
4. An unexpired policy/action and its unchanged expected predecessor/revision.

A cron checks two pending proposals every five minutes in fair last-checked order. The UI also offers **Check & sync approvals** and explicit execution-hash verification. Multiple queued proposals can take additional cycles; unavailable sources are retried. A failed, rejected, expired, or superseded transaction never activates a policy. The controller must refresh/re-sign stale proposals. No live grant, owner change, or policy was signed on the user's behalf during deployment.

## Shared enforcement

**Controller policies** edits the same versioned policy that Roles reads from `roles_authority_head` / `roles_authority_policies`. There is no browser-only propagation or independent grant cache.

| Scope | Connected operations | Resource |
| --- | --- | --- |
| tld | site.read, site.write, roles.manage | workspace |
| tld | tld.proposal.prepare | Exact target listed under [Unsigned proposal preparation](#unsigned-proposal-preparation) |
| roles | directory.read | directory |
| gov | community.roles.manage, community.moderation.manage, rooms.manage, rooms.propose | community-registry |
| research | same community/room operations | community-registry |
| capital | snapshot.refresh (manual refresh) | snapshot |

The first signed policy enrolling a scope activates its shared enforcement. Gov/Research use `root-policy-auto`: before enrollment, their existing authorization remains; after enrollment, revocation, expiry, removed scopes, and authority outages never restore legacy access. Historical enrollment is checked durably. Capital's cron remains an independently authorized service operation; the previous manual administrator secret is disabled once Capital is enrolled. Manual signed refresh checks the grant before work and before publication and consumes a durable nonce.

The initial policy template grants only the controller. Add the exact administrators to retain before approval. Grants are scoped, resource-bound and expiring; remove grants to revoke, use suspensions to pause, and submit a replacement policy to update roles or permissions. TLD inherited signer/proposer read/write access remains an independent grant, subject to local restrictions and shared suspensions. Root recovery remains permanent.

TLD-local role definitions/assignments are separate from cross-project scopes in Controller policies. Once the TLD scope is enrolled, shared grants supply administrator authority; stale local administrator grants cannot bypass it. Custom local permission labels authorize no external operation without an explicit shared-scope mapping.

This integration does not change Snapshot's sequencer settings, treasury permissions, blockchain token contracts, bridge policies, or every function on every site. These retain their respective authorities.

## Runtime and security

Node 22+; React/Vite frontend and Vercel server functions. Production database `bittrees_tld` uses login `tld_production` on the `main` branch of Neon project `bittrees-consolidated` (`holy-brook-94367840`, Frankfurt). Local `tld_` tables remain separate from Roles. The `roles_authority_head`, `roles_authority_policies` and `roles_audit` foreign tables reach `bittrees_roles` through the scoped `tld_roles_access` login. Ed25519-authenticated server-to-server decisions; Capital has a separate authority key pair. No identifiers or private workspace contents are embedded in the public frontend. APIs use no-store, exact-origin checks for browser writes, bounded input, schema validation, signature verification, and durable rate limits. Atomic compare-and-swap plus audit insertion prevents stale changes overwriting revocation.

Local membership observations may be cached for up to 30 seconds; source UI updates every minute. Shared policy decisions are read per request; downstream signed-operation decisions have at most a 60-second lifetime and are checked before commit. Changes to ENS destinations fail closed and require a deliberate binding review.

Set `.env.local` from `.env.example`; `npm ci`, `npm run db:migrate`, `node --env-file=.env.local scripts/dev.mjs`. Production sign-in needs HTTPS and the configured origin. Never weaken cookies for development.

## Validation

- `npm test`: access boundaries, revocation, controller recovery, typed-data binding, transaction schema, delegation expiry, failed/unfinalized/wrong-receipt rejection.
- `npm run build`.
- `node scripts/check-api.mjs` (or `TEST_ORIGIN=https://tld.bittrees.org ...`): private route denial, origin enforcement, signed outsider denial, nonce replay.
- `node --env-file=.env.local scripts/check-controller-fork.mjs`: isolated Anvil mainnet fork; executes the real root Safe SignMessageLib flow locally, checks exact-message EIP-1271 and finalized receipt proof, rejects tampering. No live transaction. Requires the local Foundry Anvil path used by this workspace.
- Gov/Research signed-registry tests and Roles/Capital suites validate source authorization and replay controls. Production smoke checks cannot replace the user's first real wallet signature and policy approval.

Safe implementation references: [transaction workflow](https://docs.safe.global/sdk/api-kit/guides/propose-and-confirm-transactions), [API Kit](https://docs.safe.global/sdk/api-kit), [delegate removal](https://docs.safe.global/reference-sdk-api-kit/removesafedelegate).

## Unsigned proposal preparation

TLD reads the active controller policy on each preparation request. During the RMA-20/RMA-21 transition, if **no role in any scope** lists the exact action `tld.proposal.prepare`, the signed-in workspace API accepts existing server-verified write or manage access. A request body cannot enable this fallback. A missing, unreadable or expired policy or a TLD suspension blocks preparation. MCP continues to require exact grants.

**Policy migration.** In one policy revision, use scope `tld` in mode `roles-authoritative`, add a dedicated role with `authentication: "wallet"` and `actions: ["tld.proposal.prepare"]`, and issue unexpired grants linking each approved wallet to that role and its exact resources below. Include `shared-policy` for the controller wallet if it must prepare future migrations. Preserve existing workspace access separately. No grants are added automatically.

As soon as any role lists the action, every caller needs matching grants, including the controller. An unassigned role or a role in the wrong scope also disables the fallback. Keep the action on a role in subsequent revisions, even when revoking all grants. Removing its last occurrence would restore the transition path while this code is deployed.

| Operation | Required resource |
| --- | --- |
| Combined project package, Safe creation, registration, assignment update or project details | `project:<id>` for each affected project, such as `project:crm` |
| Shared policy proposal | `shared-policy`, also required when a project package includes a policy |
| TLD workspace governance proposal | `workspace` |
| Direct Safe transaction, including rejection or signer changes | `project:<id>` from the registered network and Safe address, or `root-safe` for the Ethereum controller |

A grant for `project:crm` cannot prepare a Wallet proposal or an arbitrary root Safe call. Project identifiers are exact, with no wildcard or alias expansion. A batch needs every target. The form shows authorized projects, and the server checks the current policy again on submission. A draft cannot authorize itself. Missing grants, expiry and TLD suspension block preparation.

Review of saved proposals remains separate. Submission still requires a current Safe signer or proposer signature. Only current owners can confirm, and the Safe threshold, execution and finalized controller verification still apply.

## MCP preparation interface

The authenticated preparation MCP is available at `/api/mcp`. Use **MCP connections** after a fresh wallet sign-in to create a short-lived, revocable client credential. It can inspect and validate shared controller policies and prepare unsigned proposals; Safe signatures, execution and finalized activation remain mandatory. See [MCP setup and security](docs/mcp.md) for client configuration, supported tools and limitations.

## Database recovery after consolidation

The former shared Neon project was retired on 15 October 2026. Retain its encrypted backups and recovery keys. Restore TLD-owned tables and Roles separately, then recreate the scoped foreign-table mapping before enabling writes. Preview and staging remain on separate branches. Rebuild rollback deployments with current environment values; old deployment snapshots reference retired databases.

## Contributor contract deployment

The root Safe's pending-transactions view includes **Prepare contributor deployment**. This prepares the reviewed Ethereum mainnet CREATE2 deployment through Safe CreateCall v1.4.1, preserving the contract address already configured in Gov, Research and Roles. The package in `shared/contributor-deployment.json` contains public bytecode and addresses only; the Roles signing private key remains in Roles' production secrets.

Preparation verifies the root Safe, chain, helper runtime, init-code hash and derived address, and refuses an occupied address. The helper delegate call is specific to this reviewed deployment; ordinary transactions still use CALL. The existing queue-aware nonce selection, owner/proposer checks, Safe typed signatures, execution simulation and receipt checks remain in place. Preparation does not sign or publish anything. An owner must sign the proposal and separately approve the gas-paying execution.

Deployment creates no contributor credential and grants no new Partner membership. Roles retains BGOV and majority-approval requirements; bittrees.eth remains root. After execution, verify finalized contract runtime and receipt before memorandum acknowledgment and first issuance. Do not replace this package without coordinating the exact address/hash and signer configuration in all three applications.

Validation: `npm test`, `npm run build`, and `node scripts/contributor-deployment-browser.mjs`. Browser tests use synthetic wallets and APIs and never broadcast transactions.

## Shared wallet sign-in

TLD uses the canonical Bittrees wallet-only login card, with its branch favicon beside the product title. `shared/sso` comes from Roles; `lib/shared-sign-in.mjs` adapts shared identity to the existing native session. Register `tld` at the exact `APP_ORIGIN` in the Roles broker before enabling the three `BITTREES_SSO_*` server variables.

A handoff requires current TLD access and reuses no plaintext credential or wallet signature. Every protected API still checks current membership and Roles authority. Root-controller sign-in remains a separate native Safe proof and cannot be established or published by shared sign-in. Contract-wallet options remain below the common card. Native session lifetime is capped at eight hours and the original shared proof expiry; the original authentication timestamp is retained, so an old shared login cannot satisfy the five-minute freshness requirement for issuing an MCP credential. Local sign-out deletes the native session and suppresses automatic resumption. Controller transactions, Safe thresholds and wallet execution approvals are unchanged.


### Project Safe management

The Safes dashboard offers general project account management. Existing Safes are inspected on their selected network and registered through a `safe.register` controller action; the registration takes effect only after the exact root Safe approval executes and finalizes. Registrations are stored in the existing workspace document, included in its governance digest, and loaded per request. They do not grant TLD membership or change Safe ownership. Root/Gov/Capital/Research membership remains the login boundary.

New Safe preparation requires an explicit project identifier, name, owners, and threshold. On Ethereum, the SDK prepares a standard Safe 1.4.1 factory deployment as a zero-value CALL from the root Safe. On the other networks, it prepares a reviewed factory transaction for the connected wallet to submit and pay gas; it cannot use the Ethereum root Safe to execute on another chain. Registration still requires a separate root-controller approval on Ethereum. Preparation never signs, deploys, assigns ENS, or registers the address automatically. After deployment executes, verify and register the resulting address separately. The browser keeps recent predicted addresses for the current session.

Pending transactions expose a Reject action. It builds a Safe rejection transaction at the exact original nonce, requires normal threshold signatures and execution, and competes with all other proposals at that nonce. It cannot undo an executed transaction. Contributor-specific deployment packages remain historical reference/test artifacts only; the app no longer exposes or accepts that special preparation action.

### Networks

TLD supports Ethereum (1), Base (8453), Robinhood (4663), Ethereum Sepolia (11155111), Base Sepolia (84532), and Robinhood Testnet (46630). Network IDs/RPCs were checked against official chain documentation and services against `https://safe-config.safe.global/api/v1/chains/{id}/` on 2026-10-17. The installed Safe deployment catalog includes all six networks; unsigned deployment preparation was verified against their RPCs without sending a transaction.

Each project/subDAO has separate registration status per chain. Legacy registrations without a chain ID mean Ethereum; they are not rewritten or copied to other networks. Registration uniqueness, transaction caches, signatures, receipts, service queries, and activity labels are network-specific. All ENS address checks and TLD authentication/controller approvals remain Ethereum-based. Additional-network signers do not gain TLD access merely by being registered.

Optional server RPC overrides: `ETH_RPC_URL`, `BASE_RPC_URL`, `ROBINHOOD_RPC_URL`, `SEPOLIA_RPC_URL`, `BASE_SEPOLIA_RPC_URL`, and `ROBINHOOD_TESTNET_RPC_URL`. Public defaults are in `lib/networks.mjs`; server override URLs never enter browser bundles. Wallet network addition uses public URLs. `SAFE_TRANSACTION_API_KEY` is used server-side for all six Safe service endpoints. Testnets are explicitly labelled in the network selector.

### Project identity and ENS observations

The directory separates project identity (label, website, ENS name), approved per-chain Safe assignments, and on-chain observations. TLD's project ENS is `tld.bittrees.eth`; its root approval authority remains `bittrees.eth`. Website and ENS edits change the directory, not ENS records. Root, Gov, Capital and Research pinned accounts cannot be replaced through the generic assignment editor.

Visible directory checks run in batches of three, inspect Ethereum ENS address records and the resolved contract on the selected network, and cache results for five minutes. Discovery does not enroll a Safe or grant membership. Missing address records, unavailable checks, mismatched assignments and detected-but-unregistered Safes have distinct labels. Proposer service calls are omitted for discovery and registration inspection.

`project.update` changes shared display metadata through controller approval; `safe.update` verifies the deployed Safe and optional ENS binding during preparation and activation, and binds the prior registered address to prevent stale replacements. Both participate in the governance digest. Search and view filters are display-only.

### Personal workflow policy compatibility

TLD accepts the optional strict `personalWorkflows` configuration from Roles (schema source commit `99ce6cfdf63329023196b2f239770ad42161c523`). Review shows additions, changes and removal separately from grants. Legacy documents retain their exact signed representation. The configuration permits owner-bound create/manage/execute with human and roles-health adapters only; it requires explicit roles-authoritative Workflow and project scopes and grants no source authority, schedules, native AI or Safe rights. Current roles and source safeguards remain necessary at execution.

Compatibility deployment does not activate a policy. A future approval must use the finalized current head, fresh roster and delegation continuity, a roster-preserving registry migration with bound activation requirements, and simulation of the full exact batch: registry `setPolicy` advances its epoch. Unbound previews and pending proposals are not ready-to-sign transactions.

The optional `personalWorkflows.nativeRoleProjects` list explicitly enrolls native role providers for `crm` and/or `autonote` only. It must be unique and a subset of the reviewed personal-workflow projects. Absence stays absent in signed documents and does not enable native providers. Provider availability alone is not policy approval; the native adapter batch must be verified before the coordinated release, and later activation retains all approval prerequisites above.
