# TLD Bittrees

Administration workspace for **https://tld.bittrees.org**. New standalone GitHub repository and Vercel project; existing Gov, Research, Capital, and Roles deployments are unchanged.

## Access

- The root controller is `bittrees.eth`, pinned to Ethereum Safe `0x1B6c450FaDB7c77191f152473FC2f79dC515FA77`. Root sign-in and requests verify its ENS destination. An individual Safe owner is not the controller.
- Current signers and Safe Transaction Service proposers for the pinned ENS destinations of `gov.bittrees.eth`, `capital.bittrees.eth`, and `research.bittrees.eth` receive TLD read/write access. Research intentionally uses its destination Safe, not its ENS owner.
- Root and assigned superadmins can create roles, create permission definitions, assign administrators/superadmins, pause/resume or permanently revoke definitions and assignments, and restrict individual wallets.
- Admins and inherited members can read the workspace and publish shared updates/requests. They cannot elevate privileges.
- Permission catalog entries `site.read` and `site.write` are enforced. Custom permission entries are recorded labels until a future operation explicitly integrates them; the UI states this. `roles.manage` is reserved to the protected superadmin role.
- The root controller is permanent. Superadmin and inherited-member role definitions are protected; their assignments or individual wallets can be restricted. Pausing is reversible. Revocation is permanent. Independent grants are preserved unless the wallet itself is restricted.
- These are **TLD-local permissions**. This service does not mutate ENS, Safe signers/proposers, or access rules on other websites. It does not activate the existing Roles root-policy migration.

## First superadmin

Open the site, choose **Use a Safe or contract wallet**, and prepare a sign-in message for the root Safe. Have the Safe approve the exact message with its required threshold and paste the EIP-1271-compatible signature before the five-minute challenge expires (or use an injected contract-wallet provider capable of `personal_sign`). Then use **People → Assign role → Superadmin** with the intended wallet address. No personal wallet is silently bootstrapped as superadmin. Contract message signatures and wallet signing must be completed by the actual wallet holders; deployment does not supply them.

Subsequent superadmins can connect their own wallet and manage roles. Signers/proposers can sign in immediately, subject to live source availability. Wallets need not transact or pay gas for ordinary EOA sign-in.

## Security and persistence

Server-side SIWE message verification (including EIP-1271), one-use five-minute challenges, exact origin checks, host-only Secure HttpOnly SameSite=Strict eight-hour sessions, durable rate limits, no-store APIs, request size limits, schema validation, server-enforced authorization. Credentials stay server-side. ENS destinations must match the pinned Safe bindings; address drift fails closed rather than silently accepting new authorities. Current Safe owners are read from Ethereum and delegates must belong to current owners. Incomplete proposer responses do not grant proposer access; independent verified signers remain valid. Membership observations may be cached up to 30 seconds, so upstream membership removals can take that long to affect authorization. The UI refreshes each minute. Local role revocations are read on every private request.

All mutations use an expected revision and a database compare-and-swap with atomic audit insertion. Concurrent requests cannot overwrite newer revocations. No private directory data is embedded in public client assets.

Uses existing Neon connectivity with isolated `tld_` tables. Migrations are additive and do not modify other application tables. GitHub repository is private. Public sign-in page reveals only the domain/controller policy; directory, memberships, updates, and audit require sign-in.

## Development

Node 22+. `npm ci`, configure `.env.local` from `.env.example`, then `npm run db:migrate`. `node --env-file=.env.local scripts/dev.mjs` serves at localhost port 4473. Production cookies require HTTPS; do not weaken them for preview. Local preview shows the sign-in surface; full wallet login is supported on the configured HTTPS origin.

- `npm test` tests permission boundaries, escalation, suspension, revocation, controller recovery, and proposer expiry.
- `npm run build` builds the frontend.
- `node scripts/check-api.mjs` tests denial of unauthenticated reads/writes, CSRF origins, a correctly signed but unauthorized wallet, and replay. Set `TEST_ORIGIN=https://tld.bittrees.org` for deployment checks. This creates only expiring challenge/rate-limit records, no accounts or permission grants.
- API: GET `/api/health`, GET `/api/workspace`, POST `/api/auth/challenge`, POST `/api/auth/verify`, POST `/api/auth/logout`, POST `/api/action`.

Production verification does not impersonate a signer or exercise real authority grants. Authorized wallet sign-in and the first superadmin assignment require the user's real signatures.
