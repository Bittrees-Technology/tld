# Dormant read-assurance administration

The production feature remains off. The verified database topology requires the [direct two-handle design](read-assurance-topology-review.md); the previous single-handle implementation cannot activate. Source implementation does not install schema, select an owner, create credentials or enable publication.

## Explicit boundaries

The HTTP dispatcher requires actual native Root authentication and a current server-side provenance record in TLD. Shared sign-in and legacy sessions without that record cannot acquire publication authority. Existing sessions keep their ordinary scope. Original authentication time is retained; native entry must be no older than five minutes.

The existing TLD native-app handle owns only this flow's local preparation, session provenance, immutable freeze/outbox and receipt reconciliation. It never queries foreign authority/audit relations for publication. The separately configured restricted Roles approver handle owns only Roles-local controller observation, independent sidecars, feature intent and publication receipt/audit. There is no main-database or owner fallback.

Configuration (operator-reviewed; not installed by source changes):

- `TLD_READ_ASSURANCE_ADMIN_ENABLED=1`
- `TLD_ROLES_APPROVER_DATABASE_URL`: approved existing restricted connection to the actual Roles database
- `TLD_ROLES_CONTROLLER_LOCK_OWNER`: explicitly approved existing nonlogin SQL helper owner, unreachable by runtime
- `TLD_READ_ASSURANCE_RPC_URL`: explicit existing bounded source
- `TLD_READ_ASSURANCE_VENDOR_DIGEST`: reviewed clean canonical Roles closure

Roles SQL bodies/trigger bindings are pinned to clean canonical source. Required tables must be ordinary local relations. Both database sessions must use their actual current user, without a substituted role. Protected controller writes, trigger/column grants, reachable broad roles, schema CREATE, publicly executable finalizer and unreviewed security definers are rejected. No new privilege is granted to acquire controller locks.

The helper-owner pin is a name, not an OID pin. An operator must independently verify and retain the current approved name/OID baseline before enablement. This code does not establish identity continuity after a role is dropped and recreated.

## Workflow

Review never chooses a Safe nonce. Record saves only matching original transaction data in TLD, without a cross-database head lock. A changed head causes conflict and fresh review, not automatic rewriting of the signed transaction.

Before the first freeze or Roles import, activation verifies the actual typed finalized native Safe execution. A wrong or pending Ethereum hash leaves the saved review editable and creates neither outbox nor Roles intent. A private WeakMap brand binds the genuine proof to the exact proposal fields, hash, request scope and original observation; JSON proof copies cannot freeze a review. After successful verification it freezes the exact local proposal, operation ID, fence, command and execution hash, and consumes that same genuine proof within the bounded operation instead of verifying it twice. The canonical Roles intent is feature-only and is not a clone of TLD's proposal queue. Actual typed recorded Safe proof and current canonical dependencies run in the trusted TLD server. The Roles-local CAS commits the independent head/source changes, publication audit and immutable receipt together. TLD completes its local proposal only after validating that receipt. Its pinned local INVOKER finalizer locks the original proposal and outbox, updates both, and raises to roll back the entire local transaction if either transition changes no row. An already-applied receipt is accepted only if the original proposal is activated with the same proof and immutable identity. A lost reply retains the original operation and stays frozen until reconciliation; there is no cancel, replacement write or implicit revocation.

Normal prepared history stops at 1,022. Two additional records are reserved for successful Root revocations of the two independent heads. At capacity, negative publication verifies the frozen command without pre-importing a Roles row; only a successful audited CAS inserts its activated intent/proof/receipt. Failed proofs consume no reserved record. Negative recovery remains independent of broken positive eligibility.

The current native session is rechecked immediately before Roles CAS. A server-only witness expires within five seconds and is enforced at the Roles database clock; this does not promise atomic cross-database session logout. Historical receipt reconciliation still requires current native authentication and does not rerun RPC or grant new access. Native entry is checked again before TLD finalization.

The whole HTTP operation has a 14-second usable deadline, with a one-second response reserve; both handles share that original deadline. Roles statement timeout stays at most three seconds and lock timeout at most 500 milliseconds. Every new-feature TLD query uses one actual Neon transaction containing transaction-local three-second statement timeout, 500 ms lock timeout and fixed search path followed by the query, with the original AbortSignal forwarded. Readiness verifies those settings in the actual query context. Existing app-wide role settings and authentication queries are not altered. Cancellation is not evidence that a write did not commit; an uncertain reply still requires original-ID receipt reconciliation. RPC limits and original five-second dependency observations remain unchanged. Synthetic fixture counts do not establish live latency, cost, sponsorship or activation.

No route stages, signs, executes or sponsors a Safe transaction. Generic controller synchronization excludes these four proposal kinds. Initial bootstrap is inactive-only preparation, never admission. Actual approved credentials, local DDL/owner topology, current policy/appointment continuity, consumer checks, cost and Safe approvals remain separate activation gates. The unchanged five-call batch remains unstaged.
