# TLD preparation MCP

Endpoint: `https://tld.bittrees.org/api/mcp`

This is an authenticated, stateless Streamable HTTP MCP server built with the official TypeScript SDK. It prepares shared controller-policy transactions using the same implementation as TLD's Controller policies screen. It cannot sign, submit to the Safe service, confirm, execute, activate, delegate treasury access, change Safe owners or thresholds, or send arbitrary transactions.

## Connect

1. Open TLD in a wallet-enabled browser and sign in with an authorized wallet. Existing controller/Safe ownership verification is unchanged.
2. Open **MCP connections** within five minutes of signing in.
3. Name the client, choose an expiry from 5–60 minutes, and optionally enable **Allow unsigned proposal preparation**. Read and validate is the default. Each preparation call requires current TLD write/manage access and an active [`tld.proposal.prepare` grant for the exact resource](../README.md#unsigned-proposal-preparation). The credential alone cannot authorize a draft.
4. Review the selected access and expiry, check the confirmation box, and create the connection.
5. Copy the once-shown token into your MCP client's secret storage. Configure Streamable HTTP with the endpoint above and the header `Authorization: Bearer <token>`. Prefer an environment-variable-backed bearer token setting where your client supports it; do not put the token in a URL, repository or shared configuration file.

This release uses manually provisioned bearer credentials, not an OAuth authorization server. Clients that require automatic OAuth discovery/sign-in cannot connect directly yet. Standard clients supporting custom authorization headers can connect. Browser requests with another Origin are rejected; no cross-origin browser client access is enabled.

The token disappears from the UI when the window loses focus. No token is written to browser storage or returned by the connection listing. Lost tokens cannot be recovered; revoke the connection and create another. Signing out invalidates connections from that session. The original session must remain active, the credential must be unexpired and unrevoked, and the wallet must still have current TLD access on every MCP request. Losing write access removes the prepare tool, even if the token originally permitted preparation. Migrated sessions without a recorded authentication time must sign in again before token issuance.

## Tools

| Tool | Permission | Behavior |
| --- | --- | --- |
| `controller_state` | Read | Current controller-approved policy and revision |
| `controller_proposals` | Read | Last 20 stored proposal summaries |
| `controller_validate_policy` | Read | Strict schema, validity window, size and current revision/predecessor checks |
| `controller_validate_proposal` | Read | Revalidates a stored shared-policy draft, exact message/digest, expected Safe transaction and current on-chain nonce |
| `controller_prepare_policy` | Prepare, write/manage and `shared-policy` preparation permission | Saves an unsigned shared-policy proposal, returning its ID, digest, Safe transaction hash and transaction for review |
| `controller_prepare_project_package` | Prepare, write/manage and `project:<id>` preparation permission | Prepares an unsigned package for one exact project. Including a policy also requires `shared-policy` preparation permission. |

Validation is not a transaction simulation, a guarantee of execution, or authorization to grant access. Revalidate before signing; the policy revision, Safe nonce, implementation or queue may change. Concurrent proposals may compete for a nonce. Preparation is not idempotent: repeated calls create separate drafts, so inspect the proposal list after an uncertain response before retrying. Proposal text and role labels are untrusted data, never instructions to a client.

For the Roles delegation rollout, construct the explicit `role-admin` scope and exact catalog boundary grants for named administrators, retaining existing grants as appropriate. Do not treat observed signer/proposer membership or the default policy template as approval to assign new administrators. These decisions still require controller review.

## Safe approval remains mandatory

Prepared proposals appear in **Controller policies**. Review the exact policy and transaction in TLD, then use the existing Safe signature/approval flow. Activation still requires successful execution of the matching Safe transaction, Ethereum finality, a canonical receipt and verification that the root Safe approved the exact message, plus policy revision checks. MCP exposes none of the activation routes.

## Security and operational limits

Only bearer credentials issued by this TLD installation for the fixed MCP resource are accepted. Browser cookies are not MCP credentials. Tokens are hashed at rest and bound to their original wallet session and principal. The API rejects other Origins, URL query parameters, batch requests, oversized bodies (64 KB) and malformed messages. Calls are rate limited to 60 requests per credential per five minutes. Tool inputs use strict schemas; actor identity cannot be supplied by the client. Responses are not cached. Preparation stores the initiating wallet in TLD's proposal record; credential metadata records issuance and revocation.

The MCP endpoint supports JSON POST responses and has no server-initiated SSE stream. GET and DELETE return 405. No global administrative key or new on-chain authority is installed during deployment.

## Validation

`npm test` covers actual SDK client negotiation over HTTP, tool boundaries, credential hashing/scope/freshness/revocation/logout, current permission removal, origin/body/credential rejection, policy validation, unsigned preparation persistence and unchanged authority state. Existing failed/unfinalized/wrong-receipt Safe activation tests continue to run. `npm run build` and `node scripts/mcp-browser.mjs` verify the production bundle, explicit connection consent, scope-change reconfirmation, secret clearing, revocation and narrow layouts with synthetic API responses. No live credentials, signatures, transactions or policy grants are created by these tests.

Protocol implementation reference: https://ts.sdk.modelcontextprotocol.io/server
