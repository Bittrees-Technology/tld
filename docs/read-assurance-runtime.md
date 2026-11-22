# Dormant read-assurance administration

The HTTP dispatcher and controller panel are disabled by default. They require native Root authentication, a separately configured existing Roles approver connection, an explicit RPC source, and the exact vendored Roles source digest. There is no fallback to the main authentication database or an owner credential.

Configuration (operator-reviewed, not set by this change):

- `TLD_READ_ASSURANCE_ADMIN_ENABLED=1`
- `TLD_ROLES_APPROVER_DATABASE_URL`: existing dedicated approver credential
- `TLD_ROLES_CONTROLLER_LOCK_OWNER`: explicitly reviewed existing nonlogin helper owner, unreachable by runtime; no role is created
- `TLD_READ_ASSURANCE_RPC_URL`: explicit existing bounded source
- `TLD_READ_ASSURANCE_VENDOR_DIGEST`: reviewed clean source-tree digest

Review does not choose a Safe nonce. Record only imports already matching transaction data into an immutable proposal with a caller-stable request ID. Activation verifies the actual recorded native Safe execution before the independent publication CAS. No route stages, signs, executes, or sponsors a Safe transaction. The generic controller synchronizer excludes these four proposal kinds.

## Restricted database boundary

The publisher can update its independent V2 and supplemental sidecar state, source binding and watch baseline. It cannot update the common controller head or policy, appointments, grants, profiles, membership or evidence samples. Permission inspection requires `session_user=current_user` and rejects protected TRIGGER rights. It includes protected column grants and every reachable database role, including noninherited membership.

Both stores obtain a single materialized controller snapshot using the parameterless `public.roles_read_lock_controller()` helper from Roles `sql/read-admission-controller-lock.sql`. The helper holds SHARE locks on current controller inputs and returns only their JSON records. It does not write authority. TLD does not install the helper or change grants. The configured helper-owner pin is a role name, not an OID pin. Before enablement, the operator must separately verify and retain the current approved role-name/OID baseline; this code does not establish continuity after a role is dropped and recreated. Its fixture copy exists only for local tests.

The inspector pins the helper body hash, explicit approved nonlogin owner unreachable by runtime, named JSONB table return, SQL language, volatility and fixed `pg_catalog,pg_temp` helper search path. Helper owners with LOGIN, SUPERUSER, CREATEROLE, CREATEDB, REPLICATION or BYPASSRLS are rejected. PUBLIC execution and any other reachable public security-definer function are rejected. Direct controller UPDATE remains forbidden. Independent mutable sidecars retain ordinary row locks; no extra rights are granted to acquire controller locks.

The whole HTTP operation has a 14-second usable deadline, with one second reserved for a response. The database requires statement timeout at most three seconds and lock timeout at most 500 milliseconds. Uncertain publication outcomes are reconciled by immutable proposal identity and durable receipts; they are not replayed as new writes.

## Validation boundary

Restricted-role local tests exercise actual V2 and supplemental publication, typed native fixture verification and receipt reconciliation. They also reject direct controller writes, column-only writes, reachable noninherited writers, altered helper bodies, changed helper search paths, PUBLIC execution and additional definers. These are local source checks, not proof of production configuration, installed SQL, live permissions or sponsorship.

Initial bootstrap additionally requires the matching reviewed Roles initializer and sealed observation collector from the same clean vendored source. A previous vendor build cannot establish that the newly reviewed initializer is deployed. No production activation is authorized by this source document.
