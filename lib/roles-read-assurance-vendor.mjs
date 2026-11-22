// lib/read-publication-intents.mjs
import { z as z2 } from "zod";

// shared/signed-action.mjs
function canonical(value) {
  if (value === null || typeof value === "string" || typeof value === "boolean")
    return JSON.stringify(value);
  if (typeof value === "number" && Number.isFinite(value))
    return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object")
    return "{" + Object.keys(value).sort().map((k) => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  throw Error("Invalid signed payload");
}

// lib/read-admission-model.mjs
import { z } from "zod";
import { createHash } from "node:crypto";

// shared/policy-expiry.mjs
var NO_POLICY_EXPIRY = "9999-12-31T23:59:59.999Z";
var NO_CHAIN_EXPIRY = (1n << 64n) - 1n;
var isNonExpiringPolicy = (value) => value === NO_POLICY_EXPIRY;
function policyDeadline(value) {
  if (isNonExpiringPolicy(value)) return Infinity;
  const n = Date.parse(value);
  if (!Number.isFinite(n)) throw Error("Invalid policy expiry");
  return n;
}
var policyExpirySeconds = (value) => isNonExpiringPolicy(value) ? NO_CHAIN_EXPIRY : BigInt(Math.floor(policyDeadline(value) / 1e3));

// shared/ecosystem-authority.mjs
var ECOSYSTEM_ENDPOINT = "https://roles.bittrees.org/api/authority/ecosystem-decision";
var ecosystemSources = {
  workflow: { host: "workflow.bittrees.org", roles: ["roles-reviewer"] },
  gov: { host: "gov.bittrees.org", roles: ["admin", "moderator", "operations"] },
  research: { host: "research.bittrees.org", roles: ["executive", "assistant", "researcher", "steward"] },
  capital: { host: "capital.bittrees.org", roles: [] },
  news: { host: "news.bittrees.org", roles: ["moderator", "editor", "admin", "super_admin"] },
  crm: { host: "crm.bittrees.org", roles: [] },
  autonote: { host: "autonote.bittrees.org", roles: [] },
  insights: { host: "insights.bittrees.org", roles: ["administrator"] },
  mercado: { host: "mercado.bittrees.org", roles: ["owner", "admin", "dealer_manager", "support", "catalog_manager", "offer_manager", "vendor_manager"] },
  kioski: { host: "kioski.bittrees.org", roles: ["catalog_manager"] },
  mail: { host: "mail.bittrees.org", roles: ["super_admin", "mail_admin", "auditor"] },
  tld: { host: "bittrees-tld.vercel.app", roles: [] },
  mcp: { host: "mcp.bittrees.org", roles: ["operations-viewer"] },
  ai: { host: "ai.bittrees.org", roles: ["operations-viewer"] },
  wallet: { host: "wallet.bittrees.org", roles: ["operations-viewer"] },
  chat: { host: "chat.bittrees.org", roles: ["operations-viewer"] },
  roles: { host: "roles.bittrees.org", roles: ["directory-viewer"] },
  agent: { host: "agent.bittrees.org", roles: ["operations-viewer"] },
  verse: { host: "verse.bittrees.org", roles: ["operations-viewer"] },
  bounties: { host: "bounties.bittrees.org", roles: ["moderator"] },
  "bittrees-org": { host: "bittrees.org", roles: [] },
  "crypto-directory": { host: "cd.bittrees.org", roles: ["editor", "reviewer"] },
  "id-agent-control-center": { host: "idacc.bittrees.org", roles: [] },
  nftfactory: { host: "nftfactory.org", roles: [] },
  tcp: { host: "tcp.bittrees.org", roles: [] },
  index: { host: "index.bittrees.org", roles: [] },
  calendar: { host: "calendar.bittrees.org", roles: [] },
  spacetrader: { host: "captain.bittrees.org", roles: [] },
  "bbrf-pt": { host: "bbrf-pt.bittrees.org", roles: [] },
  ecrypt: { host: "ecrypt.bittrees.org", roles: [] },
  cryptoalegre: { host: "ca.bittrees.org", roles: [] },
  "builders-advocacy-group": { host: "buildersadvocacy.org", roles: [] },
  treeswap: { host: "treeswap.bittrees.org", roles: [] }
};
var administrationDomain = (project) => ({ "bittrees-org": "bittrees.eth", "crypto-directory": "cryptodirectory.eth", "id-agent-control-center": "idacc.bittrees.eth", nftfactory: "nftfactory.eth", spacetrader: "spacetrader.bittrees.eth", cryptoalegre: "cryptoalegre.bittrees.eth" })[project] || project + ".bittrees.eth";
var scopeFor = (project) => "ecosystem." + project;
var resourceFor = (project) => "project:" + project;

// shared/read-admission.mjs
var READ_ADMISSION_CAPABILITIES = Object.freeze(["insights.dashboard.read", "insights.analytics.read"]);
var READ_ADMISSION_RESOURCE = "insights:current-nonarchived-products:analytics";
var READ_RECONCILE_MS = 9e5;
var READ_EVENT_HEALTH_MS = 9e4;
var readAdmissionCapsuleMessage = (d) => "Bittrees root Safe read admission capsule v1\n" + canonical(d);

// lib/read-admission-model.mjs
var digest = z.string().regex(/^[a-f0-9]{64}$/);
var address = z.string().regex(/^0x[a-f0-9]{40}$/);
var uint = z.string().regex(/^\d{1,20}$/);
var readAdmissionCapsuleSchema = z.object({
  version: z.literal(1),
  kind: z.literal("bittrees.read-admission.capsule"),
  revision: z.int().positive(),
  previousDigest: digest.nullable(),
  issuedAt: z.iso.datetime(),
  expiresAt: z.iso.datetime().default(NO_POLICY_EXPIRY),
  nonce: digest,
  controller: z.object({ revision: z.int().positive(), digest, expiresAt: z.iso.datetime() }).strict(),
  chain: z.object({
    chainId: z.literal(1),
    registry: address,
    deploymentDigest: digest,
    registryPolicyDigest: digest,
    registryPolicyEpoch: uint,
    root: address,
    rootConfigurationDigest: digest
  }).strict(),
  watch: z.object({ version: z.literal(1), digest, mode: z.literal("address-wide-invalidation"), fullReconcileMs: z.literal(READ_RECONCILE_MS), maxEventLagMs: z.literal(READ_EVENT_HEALTH_MS) }).strict(),
  consumer: z.object({
    project: z.literal("insights"),
    audience: z.literal("insights.bittrees.org"),
    sourceKeyDigest: digest,
    emailCodeEligibility: z.enum(["disabled", "verified-profile-candidate-only-v1"]),
    purposes: z.tuple([z.literal("admission"), z.literal("read")]),
    capabilities: z.tuple([z.literal(READ_ADMISSION_CAPABILITIES[0]), z.literal(READ_ADMISSION_CAPABILITIES[1])]),
    resource: z.literal(READ_ADMISSION_RESOURCE),
    eligibility: z.literal("registry-project-admin-or-superadmin-v1")
  }).strict(),
  aliasAdmission: z.enum(["disabled", "verified-profile-read-only"]),
  mutationAuthority: z.literal("fresh-existing-proof-only"),
  grantsWalletAuthority: z.literal(false),
  grantsSigningAuthority: z.literal(false),
  rollback: z.literal("monotonic-root-approved-revisions-only")
}).strict();
var readAdmissionDigest = (value) => createHash("sha256").update(canonical(value)).digest("hex");
var ensure = (ok, message = "Read admission evidence unavailable") => {
  if (!ok) throw Object.assign(Error(message), { status: 503 });
};
function parseReadAdmissionCapsule(input, now = Date.now()) {
  const c = readAdmissionCapsuleSchema.parse(input);
  ensure(c.chain.registryPolicyDigest === c.controller.digest);
  ensure(/^[1-9][0-9]*$/.test(c.chain.registryPolicyEpoch) && BigInt(c.chain.registryPolicyEpoch) <= 18446744073709551615n);
  ensure(Date.parse(c.issuedAt) <= now + 3e4 && policyDeadline(c.expiresAt) > now && policyDeadline(c.expiresAt) <= policyDeadline(c.controller.expiresAt));
  return c;
}

// lib/read-publication-intents.mjs
var READ_PUBLICATION_FINALIZER_BODY_DIGEST = "f469259a3e30cb7a8a3a7d480a7107e3ca212bc94fcf19762638b8fac1c18405";
var READ_PUBLICATION_INTENT_GUARD_BODY_DIGEST = "3b54f7a46a5f25467d7ebe6440250a376966dd02e7ff7057f00aa9462d627ce2";
var READ_PUBLICATION_CONTROLLER_LOCK_BODY_DIGEST = "b15077dd89691891b54b8382a56f94529605c0d65db590ce01b4ddc26df1bebc";
var READ_PUBLICATION_CAPACITY = Object.freeze({ normal: 1022, total: 1024, reservedCommittedRevocations: 2 });
var ROOT = "0x1b6c450fadb7c77191f152473fc2f79dc515fa77";
var digest2 = z2.string().regex(/^[a-f0-9]{64}$/);
var hash = z2.string().regex(/^0x[a-f0-9]{64}$/);
var uint2 = z2.string().regex(/^(0|[1-9][0-9]{0,77})$/);
var positive = z2.int().positive().max(Number.MAX_SAFE_INTEGER);
var nonnegative = z2.int().nonnegative().max(Number.MAX_SAFE_INTEGER);
var domains = {
  "read-admission-capsule": ["bittrees.read-admission.capsule", "Bittrees root Safe read admission capsule v1\n"],
  "read-admission-capsule-revocation": ["bittrees.read-admission.revocation", "Bittrees root Safe read admission revocation v1\n"],
  "legacy-email-delivery-policy": ["bittrees.legacy-email-delivery.policy", "Bittrees legacy email delivery approval v1\n"],
  "legacy-email-delivery-revocation": ["bittrees.legacy-email-delivery.revocation", "Bittrees legacy email delivery revocation v1\n"]
};
var head = z2.object({ revision: nonnegative, digest: digest2.nullable(), generation: nonnegative, status: z2.enum(["empty", "active", "revoked"]) }).strict();
var safe = z2.object({
  to: z2.string().regex(/^0x[a-fA-F0-9]{40}$/),
  value: uint2,
  data: z2.string().regex(/^0x(?:[a-fA-F0-9]{2})*$/),
  operation: z2.literal(1),
  safeTxGas: z2.union([uint2, nonnegative]),
  baseGas: z2.union([uint2, nonnegative]),
  gasPrice: uint2,
  gasToken: z2.string().regex(/^0x[a-fA-F0-9]{40}$/),
  refundReceiver: z2.string().regex(/^0x[a-fA-F0-9]{40}$/),
  nonce: z2.union([uint2, nonnegative])
}).strict();
var commandSchema = z2.object({
  version: z2.literal(1),
  kind: z2.literal("roles-read-publication-command"),
  source: z2.literal("bittrees-tld.vercel.app"),
  target: z2.literal("roles-read-publication-intents-v1"),
  operationId: z2.uuid(),
  fence: positive,
  frozenAt: z2.iso.datetime(),
  authentication: z2.object({ principal: z2.literal(ROOT), authenticatedAt: z2.iso.datetime() }).strict(),
  controller: z2.object({ revision: positive, digest: digest2 }).strict(),
  transactionHash: hash,
  proposal: z2.object({
    id: z2.uuid(),
    payload: z2.object({ kind: z2.enum(Object.keys(domains)), document: z2.record(z2.string(), z2.unknown()), expectedHead: head }).strict(),
    message: z2.string().max(65e3),
    digest: digest2,
    safe_tx_hash: hash,
    transaction_data: safe
  }).strict()
}).strict();
var ensure2 = (ok) => {
  if (!ok) throw Object.assign(Error("Publication intent does not match its immutable command"), { status: 409 });
};
function freeze(value) {
  if (value && typeof value === "object") {
    for (const v of Object.values(value)) freeze(v);
    Object.freeze(value);
  }
  return value;
}
function parseReadPublicationCommand(input) {
  ensure2(Buffer.byteLength(canonical(input)) <= 1e5);
  const c = commandSchema.parse(input), p = c.proposal, d = p.payload.document, h = p.payload.expectedHead, [kind, prefix] = domains[p.payload.kind];
  ensure2(d.kind === kind && p.digest === readAdmissionDigest(d) && p.message === prefix + canonical(d));
  ensure2(d.revision === h.revision + 1 && d.previousDigest === h.digest);
  ensure2(h.revision === 0 === (h.status === "empty") && h.digest === null === (h.status === "empty") && h.generation === 0 === (h.status === "empty"));
  ensure2((d.controller?.digest ?? d.controllerDigest) === c.controller.digest);
  if (d.controller) ensure2(d.controller.revision === c.controller.revision);
  if (p.payload.kind.endsWith("revocation")) ensure2(h.status === "active" && d.targetRevision === h.revision && d.targetDigest === h.digest);
  const auth = Date.parse(c.authentication.authenticatedAt), frozen = Date.parse(c.frozenAt);
  ensure2(auth <= frozen && frozen - auth <= 6e5);
  return freeze(c);
}
var readPublicationCommandDigest = (c) => readAdmissionDigest(parseReadPublicationCommand(c));
function readPublicationProposal(input) {
  const c = parseReadPublicationCommand(input);
  return { ...structuredClone(c.proposal), status: "prepared" };
}
var normalize = (result) => Array.isArray(result) ? { rows: result } : result;
async function registerReadPublicationIntent(db, input) {
  const c = parseReadPublicationCommand(input), p = c.proposal, d = readAdmissionDigest(c);
  const prior = await readPublicationIntent(db, c);
  if (prior) return { created: false, operationId: c.operationId, commandDigest: d, status: prior.status, receipt: prior.receipt ?? null };
  const result = normalize(await db.query(`INSERT INTO public.roles_read_publication_intents
 (operation_id,id,command_digest,command,payload,message,digest,safe_tx_hash,transaction_data)
 VALUES($1::uuid,$2::uuid,$3,$4::jsonb,$5::jsonb,$6,$7,$8,$9::jsonb)
 ON CONFLICT DO NOTHING RETURNING operation_id`, [c.operationId, p.id, d, JSON.stringify(c), JSON.stringify(p.payload), p.message, p.digest, p.safe_tx_hash, JSON.stringify(p.transaction_data)]));
  const row = normalize(await db.query("SELECT * FROM public.roles_read_publication_intents WHERE operation_id=$1::uuid", [c.operationId])).rows?.[0];
  ensure2(row && row.id === p.id && row.command_digest === d && canonical(row.command) === canonical(c));
  return { created: result.rows.length === 1, operationId: c.operationId, commandDigest: d, status: row.status, receipt: row.receipt ?? null };
}
async function readPublicationIntent(db, input) {
  const c = parseReadPublicationCommand(input), row = normalize(await db.query("SELECT * FROM public.roles_read_publication_intents WHERE operation_id=$1::uuid", [c.operationId])).rows?.[0];
  if (!row) return null;
  ensure2(row.id === c.proposal.id && row.command_digest === readAdmissionDigest(c) && canonical(row.command) === canonical(c));
  return row;
}
function parseReadPublicationReceipt(input, command) {
  const c = parseReadPublicationCommand(command), r = z2.object({
    version: z2.literal(1),
    kind: z2.literal("roles-read-publication-receipt"),
    operationId: z2.uuid(),
    commandDigest: digest2,
    proposalId: z2.uuid(),
    action: z2.enum(Object.keys(domains)),
    transactionHash: hash,
    applied: z2.object({ revision: positive, digest: digest2, generation: positive, status: z2.enum(["active", "revoked"]) }).strict(),
    proof: z2.record(z2.string(), z2.unknown()),
    auditId: z2.uuid(),
    committedAt: z2.iso.datetime()
  }).strict().parse(input);
  ensure2(r.operationId === c.operationId && r.commandDigest === readAdmissionDigest(c) && r.proposalId === c.proposal.id && r.action === c.proposal.payload.kind && r.transactionHash === c.transactionHash && r.applied.digest === c.proposal.digest && r.applied.revision === c.proposal.payload.document.revision && r.applied.generation === c.proposal.payload.expectedHead.generation + 1 && r.applied.status === (r.action.endsWith("revocation") ? "revoked" : "active") && r.proof.transactionHash === c.transactionHash && r.proof.safeTxHash === c.proposal.safe_tx_hash && r.proof.mode === "safe-1.4.1-recorded-message-v1");
  return freeze(r);
}

// lib/read-admission-dependencies.mjs
import { parseAbi as parseAbi10 } from "viem";

// shared/kioski-email-admin.mjs
import { encodeAbiParameters, keccak256, parseAbiParameters, toBytes } from "viem";
var kioskiProjectId = keccak256(toBytes("bittrees.project.kioski.v1"));
var emailAdminRoleId = keccak256(toBytes("bittrees.project.kioski.role.email_admin.v1"));
var emailAdminCapabilities = keccak256(toBytes(JSON.stringify(["role.email-admin"])));

// lib/site-authority/registry-read-batch.mjs
var registryReadBatch = { multicall: { wait: 0, batchSize: 8192 } };

// lib/site-authority/block-read-cache.mjs
import { createHash as createHash2 } from "node:crypto";
function createBlockReadCache({ now = Date.now, maxEntries = 512, maxBytes = 2 * 1024 * 1024, ttlMs = 15 * 6e4, maxPending = 128 } = {}) {
  const entries = /* @__PURE__ */ new Map();
  let bytes = 0, pending = 0;
  const remove = (key) => {
    const old = entries.get(key);
    if (old) {
      bytes -= old.bytes;
      entries.delete(key);
    }
  };
  const prune = () => {
    for (const [key, value] of entries) if (!value.pending && value.expires <= now()) remove(key);
  };
  return {
    async read(key, load) {
      prune();
      const hit = entries.get(key);
      if (hit) {
        entries.delete(key);
        entries.set(key, hit);
        return structuredClone(await hit.promise);
      }
      const evictCompleted = () => {
        for (const [key2, value] of entries) if (!value.pending) {
          remove(key2);
          return true;
        }
        return false;
      };
      if (pending >= maxPending) throw Object.assign(Error("Authority RPC concurrency capacity reached"), { code: "AUTHORITY_RPC_CAPACITY" });
      while (entries.size >= maxEntries) if (!evictCompleted()) throw Object.assign(Error("Authority RPC cache capacity reached"), { code: "AUTHORITY_RPC_CAPACITY" });
      const entry2 = { bytes: 0, expires: now() + ttlMs, pending: true, promise: null };
      pending++;
      entry2.promise = Promise.resolve().then(load).then((value) => {
        const saved = structuredClone(value);
        entry2.pending = false;
        entry2.expires = now() + ttlMs;
        const size = Buffer.byteLength(JSON.stringify(saved, (_k, v) => typeof v === "bigint" ? { bigint: String(v) } : v) ?? "null");
        if (entries.get(key) === entry2) {
          if (size > maxBytes) remove(key);
          else {
            entry2.bytes = size;
            bytes += size;
            while (bytes > maxBytes && entries.size) if (!evictCompleted()) break;
          }
        }
        return saved;
      }).catch((error) => {
        if (entries.get(key) === entry2) remove(key);
        throw error;
      }).finally(() => {
        entry2.pending = false;
        pending--;
      });
      entries.set(key, entry2);
      return structuredClone(await entry2.promise);
    }
  };
}
var authorityBlockReadCache = createBlockReadCache();
function blockReadClient(client, { scope, blocks, cache = authorityBlockReadCache } = {}) {
  if (!scope) return client;
  const hashes = new Map(blocks.filter((b) => typeof b.number === "bigint" && /^0x[a-f0-9]{64}$/i.test(b.hash)).map((b) => [String(b.number), b.hash.toLowerCase()]));
  const methods2 = /* @__PURE__ */ new Set(["getCode", "getStorageAt", "readContract"]);
  return new Proxy(client, { get(target, method) {
    const fn = Reflect.get(target, method);
    if (typeof fn !== "function") return fn;
    if (!methods2.has(method)) return fn.bind(target);
    return (args) => {
      const hash3 = typeof args?.blockNumber === "bigint" && hashes.get(String(args.blockNumber));
      if (!hash3 || args.blockTag || args.stateOverride || args.blockOverrides) return fn.call(target, args);
      const key = createHash2("sha256").update(JSON.stringify([scope, 1, hash3, method, args], (_k, v) => typeof v === "bigint" ? { bigint: String(v) } : v)).digest("hex");
      return cache.read(key, () => fn.call(target, args));
    };
  } });
}

// lib/site-authority/deployment-receipt.mjs
import { createHash as createHash3 } from "node:crypto";
import { TransactionReceiptNotFoundError, formatTransactionReceipt, decodeEventLog, parseAbi } from "viem";

// lib/site-authority/manifest.mjs
import { keccak256 as keccak2562, toBytes as toBytes2, encodeAbiParameters as encodeAbiParameters2, parseAbiParameters as parseAbiParameters2 } from "viem";
var ROOT2 = "0x1B6c450FaDB7c77191f152473FC2f79dC515FA77";
var projectKey = (project) => keccak2562(toBytes2("bittrees.project." + project + ".v1"));
var roleKey = (project, role) => keccak2562(toBytes2("bittrees.project." + project + ".role." + role + ".v1"));
function chainSubject(project, subject2) {
  if (/^0x[a-f0-9]{40}$/i.test(subject2)) return keccak2562(encodeAbiParameters2(parseAbiParameters2("string,address"), ["bittrees.wallet.v1", subject2]));
  if (!/^subject:[a-f0-9]{64}$/.test(subject2)) throw Error("Verified opaque subject required");
  return keccak2562(encodeAbiParameters2(parseAbiParameters2("string,bytes32,string"), ["bittrees.subject.v1", projectKey(project), subject2]));
}
var privileged = /* @__PURE__ */ new Set(["admin", "super_admin", "administrator", "owner", "executive", "mail_admin"]);
var registryAdminProjects = Object.keys(ecosystemSources);
function siteManifest(project, { directoryStaff = process.env.CRYPTO_DIRECTORY_STAFF_ROLES_ENABLED === "1" } = {}) {
  const source = ecosystemSources[project];
  if (!source) throw Error("Unknown project");
  const reviewed = registryAdminProjects.includes(project);
  return {
    version: 3,
    administratorActions: project === "mail" ? ["project.admin", "role.mail-admin"] : ["project.admin"],
    superadminActions: ["mail", "news"].includes(project) ? ["role.super-admin"] : [],
    project,
    projectId: projectKey(project),
    host: source.host,
    reviewed,
    defaults: [{ id: "superadmin", authority: "appoint-admin-and-operational-roles", requires: "partner-current-contributor-and-verified-wallet", inherits: "admin" }, { id: "admin", authority: "assign-allowlisted-operational-roles", requires: "verified-wallet" }],
    roles: source.roles.filter((role) => !privileged.has(role) && (project !== "crypto-directory" || directoryStaff)).map((role) => ({ id: role, roleId: roleKey(project, role), actions: ["role." + role.replaceAll("_", "-")], adminAssignable: project === "gov" && ["moderator", "operations"].includes(role) || project === "workflow" && role === "roles-reviewer" || project === "crypto-directory" && ["editor", "reviewer"].includes(role) })),
    migration: "retain-existing-grants-no-automatic-promotion",
    automaticAgentDelegation: false
  };
}
var manifestDigest = (manifest) => keccak2562(toBytes2(canonical(manifest)));
var capabilityDigest = (role) => keccak2562(toBytes2(canonical(role.actions)));

// lib/site-authority/deployment-receipt.pinned.mjs
var deployment_receipt_pinned_default = '{"jsonrpc":"2.0","result": {"blockHash":"0x1b27d6227aefa7428963418b35328cedc1977bc0c26b19fc8ed338e11c63f724","blockNumber":"0x18fedd4","contractAddress":null,"cumulativeGasUsed":"0x6f4816","effectiveGasPrice":"0xc743dc4","from":"0xe5350d96fc3161bf5c385843ec5ee24e8b465b2f","gasUsed":"0x42bc67","logs":[{"address":"0x7ffd8c3ea9957ef4f5e584488bf759cf278ad69b","blockHash":"0x1b27d6227aefa7428963418b35328cedc1977bc0c26b19fc8ed338e11c63f724","blockNumber":"0x18fedd4","data":"0x000000000000000000000000000000000000000000000000ffffffffffffffff","logIndex":"0x5e","removed":false,"topics":["0xc7f505b2f371ae2175ee4913f4499e1f2633a7b5936321eed1cdaeb6115181d2"],"transactionHash":"0x4c40349eefd1ddcceb49c42384e9e46683e4e6192ba4b332d78dd703349d67aa","transactionIndex":"0x11"},{"address":"0x08bfbbb5ea8e8a2ce10011df30f4fc880cd931fc","blockHash":"0x1b27d6227aefa7428963418b35328cedc1977bc0c26b19fc8ed338e11c63f724","blockNumber":"0x18fedd4","data":"0x","logIndex":"0x5f","removed":false,"topics":["0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b","0x0000000000000000000000007ffd8c3ea9957ef4f5e584488bf759cf278ad69b"],"transactionHash":"0x4c40349eefd1ddcceb49c42384e9e46683e4e6192ba4b332d78dd703349d67aa","transactionIndex":"0x11"},{"address":"0x08bfbbb5ea8e8a2ce10011df30f4fc880cd931fc","blockHash":"0x1b27d6227aefa7428963418b35328cedc1977bc0c26b19fc8ed338e11c63f724","blockNumber":"0x18fedd4","data":"0x8d2adb68129fd2f4f395fdb29ccdf7077d95c341ca1c7f8e340caf90fc63d53700000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000001","logIndex":"0x60","removed":false,"topics":["0x83fbf3490c412a7938bc5b1ebb8e32dee8ef8348ba60640389d9ffd7b2e1b14f","0x47703570de5bf9290bbd4784d252fbb95f700222db5886cddf9fb81195d5beab"],"transactionHash":"0x4c40349eefd1ddcceb49c42384e9e46683e4e6192ba4b332d78dd703349d67aa","transactionIndex":"0x11"},{"address":"0x08bfbbb5ea8e8a2ce10011df30f4fc880cd931fc","blockHash":"0x1b27d6227aefa7428963418b35328cedc1977bc0c26b19fc8ed338e11c63f724","blockNumber":"0x18fedd4","data":"0x89530b039b7545e4b6bcfe8f7bc7ecb5ce1c2764b40010f9525cf2152baa394e000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000001","logIndex":"0x61","removed":false,"topics":["0x638c780fc68b36caf78f7207e3316cd3324cddebdda3932f80eaeb5ce0866721","0x47703570de5bf9290bbd4784d252fbb95f700222db5886cddf9fb81195d5beab","0xaa989ca813653a477ffea09933ba0a25fd5570e95a2cdc0ad2756845ae2a49d7"],"transactionHash":"0x4c40349eefd1ddcceb49c42384e9e46683e4e6192ba4b332d78dd703349d67aa","transactionIndex":"0x11"},{"address":"0x08bfbbb5ea8e8a2ce10011df30f4fc880cd931fc","blockHash":"0x1b27d6227aefa7428963418b35328cedc1977bc0c26b19fc8ed338e11c63f724","blockNumber":"0x18fedd4","data":"0x496839927b9224c4157988310f6e44cab01df7440f11022de4beda4bfec4b507000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000001","logIndex":"0x62","removed":false,"topics":["0x638c780fc68b36caf78f7207e3316cd3324cddebdda3932f80eaeb5ce0866721","0x47703570de5bf9290bbd4784d252fbb95f700222db5886cddf9fb81195d5beab","0x3cb114ab9494191412fdb71f1af4bc87c63be267901d8850313f27d8427fa110"],"transactionHash":"0x4c40349eefd1ddcceb49c42384e9e46683e4e6192ba4b332d78dd703349d67aa","transactionIndex":"0x11"},{"address":"0x08bfbbb5ea8e8a2ce10011df30f4fc880cd931fc","blockHash":"0x1b27d6227aefa7428963418b35328cedc1977bc0c26b19fc8ed338e11c63f724","blockNumber":"0x18fedd4","data":"0x0000000000000000000000000000000000000000000000000000000000000001","logIndex":"0x63","removed":false,"topics":["0xc7f505b2f371ae2175ee4913f4499e1f2633a7b5936321eed1cdaeb6115181d2"],"transactionHash":"0x4c40349eefd1ddcceb49c42384e9e46683e4e6192ba4b332d78dd703349d67aa","transactionIndex":"0x11"},{"address":"0x6c063ace5f01450a22a484dfe1d4257c9dac5f7a","blockHash":"0x1b27d6227aefa7428963418b35328cedc1977bc0c26b19fc8ed338e11c63f724","blockNumber":"0x18fedd4","data":"0x","logIndex":"0x64","removed":false,"topics":["0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0","0x0000000000000000000000000000000000000000000000000000000000000000","0x0000000000000000000000001b6c450fadb7c77191f152473fc2f79dc515fa77"],"transactionHash":"0x4c40349eefd1ddcceb49c42384e9e46683e4e6192ba4b332d78dd703349d67aa","transactionIndex":"0x11"},{"address":"0x08bfbbb5ea8e8a2ce10011df30f4fc880cd931fc","blockHash":"0x1b27d6227aefa7428963418b35328cedc1977bc0c26b19fc8ed338e11c63f724","blockNumber":"0x18fedd4","data":"0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000006c063ace5f01450a22a484dfe1d4257c9dac5f7a","logIndex":"0x65","removed":false,"topics":["0x7e644d79422f17c01e4894b5f4f588d331ebfa28653d42ae832dc59e38c9798f"],"transactionHash":"0x4c40349eefd1ddcceb49c42384e9e46683e4e6192ba4b332d78dd703349d67aa","transactionIndex":"0x11"},{"address":"0x1b6c450fadb7c77191f152473fc2f79dc515fa77","blockHash":"0x1b27d6227aefa7428963418b35328cedc1977bc0c26b19fc8ed338e11c63f724","blockNumber":"0x18fedd4","data":"0x0000000000000000000000000000000000000000000000000000000000000000","logIndex":"0x66","removed":false,"topics":["0x442e715f626346e8c54381002da614f62bee8d27386535b2521ec8540898556e","0x1de37f3d2d3c2aa42151789cfce357fc1f6f29b7f5cf648282ddba0da5347ef1"],"transactionHash":"0x4c40349eefd1ddcceb49c42384e9e46683e4e6192ba4b332d78dd703349d67aa","transactionIndex":"0x11"}],"logsBloom":"0x00001000400000000000000000000000400000000000000000802000040000000044000000004000000800000000000000000004002000004000000000000000000040000020000000000080000003100001000200000000000000000000000000000000020000000000000400100800000000800000000000100040000000420000000000000000000800000200000000000000400082000000000000800000000000000000000000000000000004000000000000000000000000000000000000000020000000000000200004000000020000000404020400004000000020000000000000000220000000000800000000000000000000000000000008000008","status":"0x1","to":"0x1b6c450fadb7c77191f152473fc2f79dc515fa77","transactionHash":"0x4c40349eefd1ddcceb49c42384e9e46683e4e6192ba4b332d78dd703349d67aa","transactionIndex":"0x11","type":"0x2"},"id": 1}\n';

// lib/site-authority/deployment-receipt.mjs
var pin = Object.freeze({
  chainId: 1,
  address: "0x08BFBbB5eA8e8a2CE10011dF30f4FC880Cd931FC",
  block: 26209748n,
  transactionHash: "0x4c40349eefd1ddcceb49c42384e9e46683e4e6192ba4b332d78dd703349d67aa",
  blockHash: "0x1b27d6227aefa7428963418b35328cedc1977bc0c26b19fc8ed338e11c63f724"
});
var same = (a, b) => typeof a === "string" && a.toLowerCase() === b.toLowerCase();
var ensure3 = (v) => {
  if (!v) throw Error("Historical deployment receipt unavailable");
};
var reviewedSHA256 = "1dd4c2e2ab860499e8053fc5021f2f342eece5c35fa984ecf759c5e1c23d3bdb";
function assertPinnedRelease(release) {
  ensure3(release.chainId === pin.chainId && same(release.address, pin.address) && same(release.transactionHash, pin.transactionHash) && BigInt(release.deploymentBlock) === pin.block);
}
function executionSuccess(log) {
  try {
    const indexed = log.topics.length === 2;
    if (![1, 2].includes(log.topics.length) || !new RegExp("^0x[0-9a-fA-F]{" + (indexed ? 64 : 128) + "}$").test(log.data)) return false;
    const abi7 = parseAbi([indexed ? "event ExecutionSuccess(bytes32 indexed txHash,uint256 payment)" : "event ExecutionSuccess(bytes32 txHash,uint256 payment)"]);
    const decoded = decodeEventLog({ abi: abi7, data: log.data, topics: log.topics, strict: true });
    return decoded.eventName === "ExecutionSuccess" && /^0x[0-9a-fA-F]{64}$/.test(decoded.args.txHash) && typeof decoded.args.payment === "bigint";
  } catch {
    return false;
  }
}
function validateHistoricalReceiptBody(input, release) {
  assertPinnedRelease(release);
  ensure3(input instanceof Uint8Array && input.byteLength > 0 && input.byteLength <= 65536);
  const bytes = Buffer.from(input);
  const body = JSON.parse(bytes.toString("utf8")), receipt = body.result;
  ensure3(body.jsonrpc === "2.0" && body.id === 1 && !body.error && receipt && same(receipt.transactionHash, pin.transactionHash) && same(receipt.blockHash, pin.blockHash) && BigInt(receipt.blockNumber) === pin.block && receipt.status === "0x1" && same(receipt.to, ROOT2) && Array.isArray(receipt.logs) && receipt.logs.length <= 256 && receipt.logs.some((log) => same(log.address, ROOT2) && Array.isArray(log.topics) && log.topics[0] === "0x442e715f626346e8c54381002da614f62bee8d27386535b2521ec8540898556e" && executionSuccess(log) && log.removed !== true && same(log.transactionHash, pin.transactionHash) && same(log.blockHash, pin.blockHash) && BigInt(log.blockNumber) === pin.block));
  return formatTransactionReceipt(receipt);
}
function validatePinnedReceiptArtifact(input, release) {
  ensure3(input instanceof Uint8Array && input.byteLength > 0 && input.byteLength <= 65536);
  const bytes = Buffer.from(input);
  ensure3(createHash3("sha256").update(bytes).digest("hex") === reviewedSHA256);
  return validateHistoricalReceiptBody(bytes, release);
}
async function deploymentReceipt(client, release, { signal } = {}) {
  signal?.throwIfAborted();
  try {
    const receipt = await client.getTransactionReceipt({ hash: release.transactionHash });
    signal?.throwIfAborted();
    return receipt;
  } catch (error) {
    if (!(error instanceof TransactionReceiptNotFoundError)) throw error;
    assertPinnedRelease(release);
  }
  try {
    signal?.throwIfAborted();
    const receipt = validatePinnedReceiptArtifact(Buffer.from(deployment_receipt_pinned_default, "utf8"), release);
    signal?.throwIfAborted();
    return receipt;
  } catch (error) {
    throw Object.assign(new Error("Pinned historical deployment receipt unavailable", { cause: error }), { code: "PINNED_RECEIPT_FAILURE" });
  }
}

// lib/site-authority/reader.mjs
import { createPublicClient as createPublicClient3, http as http3, keccak256 as keccak2563, parseAbi as parseAbi3 } from "viem";
import { mainnet as mainnet3 } from "viem/chains";

// lib/site-authority/deployment.json
var deployment_default = {
  version: 1,
  projectScopedMappings: ["kioski"],
  status: "active",
  chainId: 1,
  address: "0x08BFBbB5eA8e8a2CE10011dF30f4FC880Cd931FC",
  runtimeCodeHash: "0xbe0e62570c5f9e16864e688ca27714a81913ca90af89dd19781855dd3e855c08",
  implementation: "0x41A9edc4aBb67dEA4644194f95b4e71f5e875569",
  implementationCodeHash: "0x8bdb5a5d975b4857de2874c7c035ecd7d1b6f6dcd34c050da466f081228d7734",
  proxyAdmin: "0x6C063ACe5F01450a22A484DfE1D4257c9daC5F7A",
  proxyAdminCodeHash: "0x9b930941693d093072d45b132e81e1e5e6fd1abc2915543d233a48a5bc2df463",
  deploymentBlock: 26209748,
  transactionHash: "0x4c40349eefd1ddcceb49c42384e9e46683e4e6192ba4b332d78dd703349d67aa",
  enabledProjects: [
    "workflow",
    "gov",
    "research",
    "capital",
    "news",
    "crm",
    "autonote",
    "insights",
    "mercado",
    "mail",
    "tld",
    "mcp",
    "ai",
    "wallet",
    "chat",
    "roles",
    "agent",
    "verse",
    "bounties",
    "bittrees-org",
    "crypto-directory",
    "id-agent-control-center",
    "nftfactory",
    "tcp",
    "index",
    "calendar",
    "spacetrader",
    "bbrf-pt",
    "ecrypt",
    "cryptoalegre",
    "builders-advocacy-group",
    "treeswap",
    "kioski"
  ],
  upgradeTransactionHash: "0x2aab81b2afd83de9b4aedf7bda175da2ad9490d76133d5cc82b8131acb9a8e54",
  upgradeBlock: "26215504"
};

// lib/bgov.mjs
import { toHex, parseAbi as parseAbi2 } from "viem";

// lib/bgov-rpc.mjs
import { createPublicClient, http } from "viem";
import { mainnet } from "viem/chains";
var PUBLIC_BGOV_RPC = "https://ethereum-rpc.publicnode.com";
var failure = (message, code) => Object.assign(Error(message), { status: 503, code });
function bgovRPCSettings(env = process.env) {
  const mode = env.BGOV_RPC_MODE || "configured";
  if (mode === "public-mainnet") return { mode, url: PUBLIC_BGOV_RPC, timeout: 5e3 };
  if (mode !== "configured") throw failure("BGOV source mode requires operator review.", "BGOV_RPC_MODE_INVALID");
  if (!env.BGOV_RPC_URL) throw failure("BGOV verification is unavailable. Partner permissions stay paused.", "BGOV_RPC_NOT_CONFIGURED");
  return { mode, url: env.BGOV_RPC_URL, timeout: 12e3 };
}
var kinds = /* @__PURE__ */ new Set(["Error", "TypeError", "HttpRequestError", "RpcRequestError", "ContractFunctionExecutionError", "ContractFunctionRevertedError", "CallExecutionError", "TimeoutError", "AbortError", "LimitExceededRpcError", "UnknownRpcError"]);
var internal = /* @__PURE__ */ new Set(["BGOV_RPC_MODE_INVALID", "BGOV_RPC_NOT_CONFIGURED", "BGOV_PUBLIC_REQUEST_LIMIT", "BGOV_WRONG_CHAIN", "BGOV_STALE_BLOCK", "BGOV_IMPLEMENTATION_CHANGED", "BGOV_SUPPLY_UNAVAILABLE", "BGOV_SUPPLY_LIMIT", "BGOV_INVALID_BALANCE", "BGOV_REORG"]);
var network = /* @__PURE__ */ new Set(["ECONNRESET", "ECONNREFUSED", "ETIMEDOUT", "ENOTFOUND", "EAI_AGAIN", "ABORT_ERR"]);
function provider(env) {
  if (env.BGOV_RPC_MODE === "public-mainnet") return "publicnode";
  try {
    const h = new URL(env.BGOV_RPC_URL).hostname.toLowerCase();
    for (const [suffix, name2] of [["alchemy.com", "alchemy"], ["g.alchemy.com", "alchemy"], ["publicnode.com", "publicnode"], ["infura.io", "infura"], ["ankr.com", "ankr"]]) if (h === suffix || h.endsWith("." + suffix)) return name2;
    return "configured-other";
  } catch {
    return "unavailable";
  }
}
function bgovFailureDiagnostic(error, env = process.env) {
  const seen = /* @__PURE__ */ new Set(), errorKinds = /* @__PURE__ */ new Set(), httpStatuses = /* @__PURE__ */ new Set(), rpcCodes = /* @__PURE__ */ new Set(), networkCodes = /* @__PURE__ */ new Set();
  let reason = "verification-failed";
  for (let e = error, depth = 0; e && typeof e === "object" && depth < 6 && !seen.has(e); e = e.cause, depth++) {
    seen.add(e);
    if (kinds.has(e.name)) errorKinds.add(e.name);
    if (internal.has(e.code)) reason = e.code;
    if (network.has(e.code)) networkCodes.add(e.code);
    if (Number.isInteger(e.code) && e.code >= -32768 && e.code <= -32e3) rpcCodes.add(e.code);
    for (const status of [e.status, e.statusCode]) if (Number.isInteger(status) && status >= 400 && status <= 599) httpStatuses.add(status);
  }
  if (reason === "verification-failed") reason = httpStatuses.has(402) ? "provider-payment-required" : httpStatuses.has(429) ? "provider-rate-limit" : httpStatuses.has(401) || httpStatuses.has(403) ? "provider-access-denied" : errorKinds.has("TimeoutError") ? "provider-timeout" : networkCodes.size ? "provider-network" : "verification-failed";
  return { event: "roles_bgov_verification_failed", version: 1, provider: provider(env), reason, errorKinds: [...errorKinds], httpStatuses: [...httpStatuses], rpcCodes: [...rpcCodes], networkCodes: [...networkCodes] };
}

// lib/bgov.mjs
var BGOV = "0x6573248d7a8e18807cbbc6d574c9c21c044c84d1";
var IMPLEMENTATION = "0xb715b1824fd05044f773a9f72e44d3ca0c123461";
var counterSlot = toHex(201n, { size: 32 });
var abi = parseAbi2(["function balanceOfBatch(address[] accounts,uint256[] ids) view returns (uint256[])"]);

// shared/mcp-lease.mjs
import { z as z4 } from "zod";

// shared/mcp-authority.mjs
import { z as z3 } from "zod";
var MCP_AUDIENCE = "https://mcp.bittrees.org";
var DECISION_ENDPOINT = "https://roles.bittrees.org/api/authority/mcp-decision";
var principalId = z3.string().regex(/^(person|service|agent):[a-f0-9-]{36}$/).refine((v) => z3.uuid().safeParse(v.slice(v.indexOf(":") + 1)).success);
var exact = z3.string().min(1).max(128).regex(/^[a-zA-Z0-9][a-zA-Z0-9._:/@-]*$/).refine((v) => !v.includes("*"));
var tupleSchema = z3.object({ tenant: exact, workspace: exact, project: exact, resource: z3.string().min(1).max(512).refine((v) => !v.includes("*") && !/[\x00-\x1f]/.test(v)) }).strict();
var permissionSchema = tupleSchema.extend({ action: z3.string().regex(/^[a-z0-9][a-z0-9._:-]{0,127}$/).refine((v) => !v.startsWith("delegate:") && !v.startsWith("delegate-until-revoked:")) });
var requestSchema = permissionSchema.extend({ version: z3.literal(1), source: z3.literal("mcp.bittrees.org"), audience: z3.literal(DECISION_ENDPOINT), requestId: z3.uuid(), operationId: z3.uuid(), parametersDigest: z3.string().regex(/^[a-f0-9]{64}$/), issuedAt: z3.int(), principal: principalId, credentialId: z3.string().regex(/^[a-f0-9]{64}$/), delegationId: z3.uuid().nullable(), stage: z3.enum(["interactive", "enqueue", "execute"]), leaseId: z3.uuid().optional(), runtimeBindingDigest: z3.string().regex(/^[a-f0-9]{64}$/).optional() }).strict().refine((r) => r.leaseId === void 0 && r.runtimeBindingDigest === void 0 || r.leaseId !== void 0 && r.runtimeBindingDigest !== void 0 && r.delegationId === null, "Lease fields must be paired without delegation");

// shared/mcp-lease.mjs
var digestSchema = z4.string().regex(/^[a-f0-9]{64}$/);
var agentSchema = z4.string().regex(/^agent:[a-f0-9-]{36}$/).refine((v) => z4.uuid().safeParse(v.slice(6)).success);
var runtimeEnrollmentSchema = z4.object({ version: z4.literal(1), audience: z4.literal(MCP_AUDIENCE), profileId: z4.uuid(), principal: agentSchema, publicKey: z4.string().max(300), authorityId: z4.uuid(), deviceId: z4.uuid(), sourceWorkspace: z4.uuid(), issuedAt: z4.int(), nonce: z4.uuid() }).strict();
var runtimeAttestationSchema = z4.object({ version: z4.literal(1), issuer: z4.literal("https://ai.bittrees.org"), audience: z4.literal("https://roles.bittrees.org"), purpose: z4.enum(["enroll", "activate", "decision"]), requestDigest: digestSchema, authorityId: z4.uuid(), deviceId: z4.uuid(), ownerWallet: z4.string().regex(/^0x[a-f0-9]{40}$/), principal: agentSchema, credentialId: digestSchema, sourceWorkspace: z4.uuid(), issuedAt: z4.int(), expiresAt: z4.int(), nonce: z4.uuid() }).strict();
var leaseSchema = z4.object({ id: z4.uuid(), principal: agentSchema, credentialId: digestSchema, ownerProfileId: z4.uuid(), runtimeBindingDigest: digestSchema, durationSeconds: z4.int().min(1).max(3600), activateBefore: z4.iso.datetime(), permissions: z4.array(permissionSchema).min(1).max(64) }).strict().superRefine((v, c) => {
  if (new Set(v.permissions.map(canonical)).size !== v.permissions.length) c.addIssue({ code: "custom", message: "Duplicate lease permissions" });
});
var leaseActivationSchema = z4.object({ version: z4.literal(1), audience: z4.literal("https://roles.bittrees.org"), leaseId: z4.uuid(), policyDigest: digestSchema, principal: agentSchema, credentialId: digestSchema, runtimeBindingDigest: digestSchema, issuedAt: z4.int(), nonce: z4.uuid() }).strict();
var activationReceiptSchema = z4.object({ version: z4.literal(1), issuer: z4.literal("https://roles.bittrees.org"), audience: z4.literal(MCP_AUDIENCE), leaseId: z4.uuid(), policyDigest: digestSchema, principal: agentSchema, credentialId: digestSchema, runtimeBindingDigest: digestSchema, tenant: z4.string().min(1).max(128), workspace: z4.string().min(1).max(128), sourceWorkspace: z4.uuid(), activatedAt: z4.iso.datetime(), expiresAt: z4.iso.datetime(), renewable: z4.literal(false) }).strict().refine((r) => Date.parse(r.expiresAt) > Date.parse(r.activatedAt) && Date.parse(r.expiresAt) - Date.parse(r.activatedAt) <= 36e5, "Invalid activation interval");
var handoffBase = runtimeEnrollmentSchema.omit({ profileId: true }).extend({ ownerWallet: z4.string().regex(/^0x[a-f0-9]{40}$/) });
var runtimeHandoffSchema = z4.discriminatedUnion("kind", [handoffBase.extend({ kind: z4.literal("enroll"), deferredFrom: z4.uuid().optional(), ownerRecoveryFrom: z4.uuid().optional() }), handoffBase.extend({ kind: z4.literal("activate"), leaseId: z4.uuid(), policyDigest: digestSchema, runtimeBindingDigest: digestSchema })]);
var runtimeReconciliationRequestSchema = z4.strictObject({
  version: z4.literal(1),
  id: z4.uuid(),
  operationId: z4.uuid(),
  candidateDigest: digestSchema,
  pollSecretHash: digestSchema,
  issuedAt: z4.int().positive(),
  operation: z4.literal("start").optional()
});
var deferredStartReadbackSchema = z4.strictObject({
  version: z4.literal(1),
  audience: z4.literal("https://roles.bittrees.org"),
  operationId: z4.uuid(),
  candidateDigest: digestSchema,
  issuedAt: z4.int().positive(),
  expiresAt: z4.int().positive()
});

// lib/partnership-schema.mjs
import { z as z5 } from "zod";
var partnershipSchema = z5.object({ version: z5.literal(1), id: z5.uuid(), rule: z5.literal("strict-majority"), initialPartners: z5.array(z5.string().regex(/^0x[a-f0-9]{40}$/)).min(1).max(100), projects: z5.array(z5.string().regex(/^[a-z][a-z0-9-]{0,40}$/)).max(50) }).strict();

// lib/authority.mjs
import { z as z7 } from "zod";
import { createHash as createHash4 } from "node:crypto";
import { createPublicClient as createPublicClient2, http as http2 } from "viem";
import { mainnet as mainnet2 } from "viem/chains";

// lib/policy.mjs
import { z as z6 } from "zod";
var permissions = [
  {
    id: "mail.access",
    service: "Mail",
    label: "Use assigned mailbox",
    privileged: false
  },
  {
    id: "mail.manage_users",
    service: "Mail",
    label: "Manage mailbox assignments",
    privileged: true
  },
  {
    id: "mail.audit",
    service: "Mail",
    label: "Read operational audit",
    privileged: true
  },
  {
    id: "node.operate",
    service: "Nodes",
    label: "Operate an enrolled node",
    privileged: true
  },
  {
    id: "site.publish",
    service: "Publishing",
    label: "Publish a specific product",
    privileged: true
  }
];
var text = z6.string().trim().min(1).max(240);
var stamp = z6.iso.datetime();
var identifier = z6.object({
  type: z6.enum(["wallet", "email", "ens"]),
  value: text,
  status: z6.enum(["unverified", "verified", "revoked"]),
  verifiedAt: stamp.nullable(),
  source: text
}).strict();
var member = z6.object({
  id: z6.uuid(),
  name: text,
  status: z6.enum(["pending", "active", "suspended"]),
  role: text,
  identifiers: z6.array(identifier).max(20),
  evidence: z6.array(
    z6.object({
      id: text,
      lane: text,
      decision: z6.enum(["pending", "approved", "rejected"]),
      reviewer: text,
      reference: text
    }).strict()
  ).max(50)
}).strict();
var assignment = z6.object({
  memberId: z6.uuid(),
  permission: z6.enum(permissions.map((p) => p.id)),
  scope: text,
  revision: z6.int().nonnegative(),
  expiresAt: stamp,
  source: text
}).strict();
var snapshotSchema = z6.object({
  schemaVersion: z6.literal(1),
  revision: z6.int().nonnegative(),
  generatedAt: stamp,
  source: z6.object({
    name: text,
    health: z6.enum(["healthy", "unavailable"]),
    provenance: text
  }).strict(),
  members: z6.array(member).max(1e3),
  assignments: z6.array(assignment).max(5e3)
}).strict().superRefine((s, ctx) => {
  const ids = /* @__PURE__ */ new Set();
  for (const m of s.members) {
    if (ids.has(m.id))
      ctx.addIssue({ code: "custom", message: "Duplicate member ID" });
    ids.add(m.id);
  }
  for (const a of s.assignments) {
    if (!ids.has(a.memberId))
      ctx.addIssue({
        code: "custom",
        message: "Assignment references an unknown member"
      });
  }
  const keys = /* @__PURE__ */ new Set();
  for (const a of s.assignments) {
    const key = [a.memberId, a.permission, a.scope].join("|");
    if (keys.has(key))
      ctx.addIssue({ code: "custom", message: "Duplicate assignment" });
    keys.add(key);
  }
});

// lib/authority.mjs
var id = z7.string().regex(/^[a-z0-9][a-z0-9._:-]{0,127}$/);
var stamp2 = z7.iso.datetime();
var doc = z7.object({
  version: z7.literal(1),
  audience: z7.literal("https://roles.bittrees.org"),
  chainId: z7.literal(1),
  revision: z7.int().positive(),
  previousDigest: z7.string().regex(/^[a-f0-9]{64}$/).nullable(),
  issuedAt: stamp2,
  expiresAt: stamp2.default(NO_POLICY_EXPIRY),
  nonce: z7.string().regex(/^[a-f0-9]{64}$/),
  scopes: z7.array(
    z7.object({
      id,
      domain: z7.string().regex(/^(?:[a-z0-9-]+\.)*bittrees\.eth$/),
      mode: z7.enum([
        "project-authoritative",
        "roles-authoritative",
        "observation-only"
      ])
    }).strict()
  ).max(100),
  roles: z7.array(
    z7.object({
      id,
      scope: id,
      actions: z7.array(id).min(1).max(100),
      authentication: z7.enum(["wallet", "verified-identity"])
    }).strict()
  ).max(300),
  grants: z7.array(
    z7.object({
      id,
      principal: z7.string().min(3).max(254),
      role: id,
      resources: z7.array(z7.string().min(1).max(240)).min(1).max(100),
      expiresAt: stamp2
    }).strict()
  ).max(1e3),
  mcpLeases: z7.array(leaseSchema).max(100).optional(),
  partnership: partnershipSchema.optional(),
  workflowMembershipMode: z7.literal("explicit-grants").optional(),
  personalWorkflows: z7.object({
    version: z7.literal(1),
    enabled: z7.literal(true),
    source: z7.literal("workflow.bittrees.org"),
    projects: z7.array(z7.string().regex(/^[a-z][a-z0-9-]{0,47}$/)).min(1).max(100),
    actions: z7.tuple([z7.literal("create"), z7.literal("manage"), z7.literal("execute")]),
    adapters: z7.tuple([z7.literal("human"), z7.literal("roles-health")]),
    ownerOnly: z7.literal(true),
    grantsSourceAuthority: z7.literal(false),
    schedulesAllowed: z7.literal(false),
    nativeRoleProjects: z7.array(z7.enum(["crm", "autonote"])).max(2).optional()
  }).strict().optional(),
  suspensions: z7.array(
    z7.object({ principal: z7.string().min(3).max(254), scope: id }).strict()
  ).max(1e3)
}).strict();
function policyMessage(p) {
  return "Bittrees Roles policy approval v1\n" + canonical(p);
}
function policyDigest(p) {
  return createHash4("sha256").update(policyMessage(p)).digest("hex");
}

// lib/site-authority/reader.mjs
var verifiedObservations = /* @__PURE__ */ new WeakMap();
function siteAuthorityObservation(result, client) {
  const value = verifiedObservations.get(result);
  return value?.client === client ? value.observation : null;
}
var abi2 = parseAbi3(["function ROOT() view returns(address)", "function policyDigest() view returns(bytes32)", "function policyExpiresAt() view returns(uint64)", "function paused() view returns(bool)", "function projects(bytes32) view returns(bytes32,uint64,bool)", "function definitions(bytes32,bytes32) view returns(bytes32,uint64,bool,bool)", "function hasRole(bytes32,bytes32,bytes32) view returns(bool)", "function isSuperadmin(bytes32,address) view returns(bool)", "function isAdmin(bytes32,address) view returns(bool)"]);
var adminAbi = parseAbi3(["function owner() view returns(address)"]);
var implementationSlot = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
var adminSlot = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
var ensure4 = (v) => {
  if (!v) throw Error("Site registry verification unavailable");
};
var diagnosticPhases = /* @__PURE__ */ new Set(["configuration", "heads", "head-freshness", "deployment", "deployment-receipt", "deployment-block", "proxy", "policy", "registry-code-root", "bgov-implementation", "policy-binding", "project-manifest", "definitions", "assignments", "finality", "canonical-block"]);
function siteAuthorityFailureDiagnostic(error, env, project, phase) {
  const historyError = ["TransactionReceiptNotFoundError", "BlockNotFoundError"].includes(error?.name) ? error.name : null;
  return { ...bgovFailureDiagnostic(error, env), ...error?.code === "AUTHORITY_RPC_CAPACITY" ? { reason: "authority-read-capacity" } : {}, ...historyError ? { historyError } : {}, ...error?.code === "HISTORICAL_RECEIPT_FAILURE" ? { historicalSource: "blockscout" } : {}, ...error?.code === "PINNED_RECEIPT_FAILURE" ? { historicalSource: "reviewed-artifact" } : {}, event: "roles_site_authority_verification_failed", project: deployment_default.enabledProjects.includes(project) ? project : "unrecognized", phase: diagnosticPhases.has(phase) ? phase : "unclassified" };
}
var diagnosticReset = 0;
var diagnosticCount = 0;
function reportFailure(error, env, project, phase) {
  const now = Date.now();
  if (now >= diagnosticReset) {
    diagnosticReset = now + 6e4;
    diagnosticCount = 0;
  }
  if (diagnosticCount >= 3) return;
  diagnosticCount++;
  try {
    console.error(JSON.stringify(siteAuthorityFailureDiagnostic(error, env, project, phase)));
  } catch {
  }
}
var cdOld = "0x70b7460b54a20736469a3d2089b414813e2d44875460e34ed9d054537c3d6e20";
var cdNext = "0x610705d5f7d54203df0276fb6bcee946eb4725cce5e9a37a529e47a34836d82e";
var cdTransition = (project, env) => project === "crypto-directory" && env.CRYPTO_DIRECTORY_PROJECT_TRANSITION_ENABLED === "1";
function cdProjectPhase([digest4, epoch, enabled]) {
  if (!enabled) return -1;
  if (digest4 === cdOld && epoch === 2n) return 0;
  if (digest4 === cdNext && epoch === 3n) return 1;
  return -1;
}
async function readSiteAuthority(project, subjects, { wallet = null, policy, client, env = process.env, now = Date.now(), release = deployment_default, blockCache, cacheScope, emailAdminCandidates = [], diagnostics = false } = {}) {
  const base = { project, wallet, status: "not-active", actions: [], superadmin: false, admin: false, checkedAt: now };
  if (release.status !== "active" || !release.enabledProjects.includes(project)) return base;
  let phase = "configuration";
  const deadline = AbortSignal.timeout(4e3);
  try {
    const transition = cdTransition(project, env);
    let manifest = siteManifest(project, { directoryStaff: !transition && env.CRYPTO_DIRECTORY_STAFF_ROLES_ENABLED === "1" });
    ensure4(manifest.reviewed && policy && policyDeadline(policy.expiresAt) > now);
    const rpc = client ? null : bgovRPCSettings(env);
    const scope = client ? cacheScope : rpc.url;
    if (!client) {
      client = createPublicClient3({ chain: mainnet3, batch: registryReadBatch, transport: http3(rpc.url, { timeout: 2e3, retryCount: 0, fetchOptions: { signal: deadline } }) });
    }
    const sourceClient = client;
    phase = "heads";
    ensure4(await client.getChainId() === 1);
    ensure4(release.chainId === 1 && release.address && release.implementation && release.proxyAdmin && release.deploymentBlock && release.transactionHash);
    const [finalized, block] = await Promise.all([client.getBlock({ blockTag: "finalized" }), client.getBlock({ blockTag: "latest" })]);
    phase = "head-freshness";
    ensure4(finalized.number >= BigInt(release.deploymentBlock) && finalized.number <= block.number && Math.abs(now - Number(block.timestamp) * 1e3) < 6e4);
    client = blockReadClient(client, { scope, blocks: [finalized, block], ...blockCache ? { cache: blockCache } : {} });
    phase = "deployment-receipt";
    const receipt = await deploymentReceipt(client, release, { signal: deadline });
    ensure4(receipt.status === "success" && receipt.blockNumber === BigInt(release.deploymentBlock) && receipt.to?.toLowerCase() === ROOT2.toLowerCase() && receipt.logs.some((l) => l.address.toLowerCase() === ROOT2.toLowerCase() && l.topics[0] === "0x442e715f626346e8c54381002da614f62bee8d27386535b2521ec8540898556e"));
    phase = "deployment-block";
    const deployBlock = await client.getBlock({ blockNumber: receipt.blockNumber });
    ensure4(deployBlock.hash === receipt.blockHash);
    phase = "proxy";
    for (const blockNumber of [.../* @__PURE__ */ new Set([finalized.number, block.number])]) {
      const [implementation, admin2, implementationCode, adminCode, owner] = await Promise.all([
        client.getStorageAt({ address: release.address, slot: implementationSlot, blockNumber }),
        client.getStorageAt({ address: release.address, slot: adminSlot, blockNumber }),
        client.getCode({ address: release.implementation, blockNumber }),
        client.getCode({ address: release.proxyAdmin, blockNumber }),
        client.readContract({ address: release.proxyAdmin, abi: adminAbi, functionName: "owner", blockNumber })
      ]);
      ensure4(implementation && ("0x" + implementation.slice(-40)).toLowerCase() === release.implementation.toLowerCase() && admin2 && ("0x" + admin2.slice(-40)).toLowerCase() === release.proxyAdmin.toLowerCase());
      ensure4(implementationCode && keccak2563(implementationCode) === release.implementationCodeHash && adminCode && keccak2563(adminCode) === release.proxyAdminCodeHash && owner.toLowerCase() === ROOT2.toLowerCase());
    }
    phase = "policy";
    const read = (functionName, args = []) => client.readContract({ address: release.address, abi: abi2, functionName, args, blockNumber: block.number });
    const [code, finalCode, root, digest4, expiry2, paused, projectState, bgovImplementation] = await Promise.all([
      client.getCode({ address: release.address, blockNumber: block.number }),
      client.getCode({ address: release.address, blockNumber: finalized.number }),
      read("ROOT"),
      read("policyDigest"),
      read("policyExpiresAt"),
      read("paused"),
      read("projects", [manifest.projectId]),
      client.getStorageAt({ address: BGOV, slot: "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc", blockNumber: block.number })
    ]);
    phase = "registry-code-root";
    ensure4(code && finalCode && keccak2563(code) === release.runtimeCodeHash && keccak2563(finalCode) === release.runtimeCodeHash && root.toLowerCase() === ROOT2.toLowerCase());
    phase = "bgov-implementation";
    ensure4(bgovImplementation && ("0x" + bgovImplementation.slice(-40)).toLowerCase() === IMPLEMENTATION);
    phase = "policy-binding";
    ensure4(digest4 === "0x" + policyDigest(policy) && Number(expiry2) * 1e3 > now && expiry2 === policyExpirySeconds(policy.expiresAt) && !paused && projectState[2]);
    let staffFinalized = false;
    phase = "project-manifest";
    if (transition) {
      const finalState = await client.readContract({ address: release.address, abi: abi2, functionName: "projects", args: [manifest.projectId], blockNumber: finalized.number });
      const finalPhase = cdProjectPhase(finalState), latestPhase = cdProjectPhase(projectState);
      ensure4(manifestDigest(manifest) === cdOld && finalPhase >= 0 && latestPhase >= finalPhase);
      if (finalPhase === 1) {
        manifest = siteManifest(project, { directoryStaff: true });
        ensure4(manifestDigest(manifest) === cdNext);
        staffFinalized = true;
      }
    } else ensure4(projectState[0] === manifestDigest(manifest));
    phase = "definitions";
    await Promise.all(manifest.roles.flatMap((role) => [.../* @__PURE__ */ new Set([finalized.number, block.number])].map(async (blockNumber) => {
      const definition = await client.readContract({ address: release.address, abi: abi2, functionName: "definitions", args: [manifest.projectId, role.roleId], blockNumber });
      ensure4(definition[0] === capabilityDigest(role) && (!transition || definition[1] === 1n) && definition[2] === role.adminAssignable && definition[3]);
    })));
    phase = "assignments";
    const assignments = await Promise.all(manifest.roles.flatMap((role) => subjects.map(async (subject2) => {
      const args = [manifest.projectId, chainSubject(project, subject2), role.roleId];
      if (await read("hasRole", args) && await client.readContract({ address: release.address, abi: abi2, functionName: "hasRole", args, blockNumber: finalized.number })) return { id: role.id, roleId: role.roleId, subject: subject2, actions: role.actions };
      return null;
    })));
    const roleAssignments = assignments.filter(Boolean), actions = roleAssignments.flatMap((role) => role.actions);
    let [superadmin, admin] = wallet ? await Promise.all([read("isSuperadmin", [manifest.projectId, wallet]), read("isAdmin", [manifest.projectId, wallet])]) : [false, false];
    phase = "finality";
    {
      const atFinal = (functionName, args = []) => client.readContract({ address: release.address, abi: abi2, functionName, args, blockNumber: finalized.number });
      const [fp, fd, fe, fpaused, fa, fs] = await Promise.all([atFinal("projects", [manifest.projectId]), atFinal("policyDigest"), atFinal("policyExpiresAt"), atFinal("paused"), wallet ? atFinal("isAdmin", [manifest.projectId, wallet]) : false, wallet ? atFinal("isSuperadmin", [manifest.projectId, wallet]) : false]);
      ensure4((transition ? cdProjectPhase(fp) === (staffFinalized ? 1 : 0) : fp[0] === manifestDigest(manifest)) && fp[2] && fd === digest4 && fe === expiry2 && !fpaused);
      admin = admin && fa;
      superadmin = superadmin && fs;
    }
    let emailAdminReady = false, emailAdmins = [];
    if (project === "kioski") {
      const atFinal = (functionName, args2) => client.readContract({ address: release.address, abi: abi2, functionName, args: args2, blockNumber: finalized.number });
      const args = [manifest.projectId, emailAdminRoleId];
      const definitions = await Promise.all([read("definitions", args), atFinal("definitions", args)]);
      emailAdminReady = definitions.every((d) => d[0] === emailAdminCapabilities && d[2] === false && d[3] === true) && definitions[0][1] === definitions[1][1];
      if (emailAdminReady) {
        ensure4(emailAdminCandidates.length <= 2e3 && emailAdminCandidates.every((value) => /^0x[a-f0-9]{64}$/.test(value)));
        for (let offset = 0; offset < emailAdminCandidates.length; offset += 16) {
          const verified = await Promise.all(emailAdminCandidates.slice(offset, offset + 16).map(async (subject2) => {
            const args2 = [manifest.projectId, subject2, emailAdminRoleId];
            const current = await Promise.all([read("hasRole", args2), atFinal("hasRole", args2)]);
            return current.every(Boolean) ? subject2 : null;
          }));
          emailAdmins.push(...verified.filter(Boolean));
        }
      }
    }
    phase = "canonical-block";
    ensure4((await client.getBlock({ blockNumber: block.number })).hash === block.hash);
    if ((transition || project === "kioski") && finalized.number !== block.number) {
      ensure4((await client.getBlock({ blockNumber: finalized.number })).hash === finalized.hash);
    }
    const result = { ...base, status: "current", ...project === "kioski" ? { emailAdminReady, emailAdmins } : {}, actions: [...new Set(actions)], roleAssignments, superadmin, admin, ...transition ? { cdStaffFinalized: staffFinalized } : {}, manifestDigest: projectState[0], policyDigest: policyDigest(policy), blockNumber: String(block.number), validUntil: Math.min(now + 5e3, Number(expiry2) * 1e3, policyDeadline(policy.expiresAt)) };
    const pin2 = (b) => Object.freeze({ number: b.number, hash: b.hash, timestamp: b.timestamp });
    verifiedObservations.set(result, { client: sourceClient, observation: Object.freeze({
      chainId: 1,
      checkedAt: now,
      finalized: pin2(finalized),
      latest: pin2(block)
    }) });
    return result;
  } catch (error) {
    reportFailure(error, env, project, phase);
    return { ...base, status: "unavailable", ...diagnostics === true ? { verificationFailure: siteAuthorityFailureDiagnostic(error, env, project, phase) } : {} };
  }
}

// lib/read-admission-root.mjs
import { parseAbi as parseAbi4, keccak256 as keccak2564, toBytes as toBytes3, encodeAbiParameters as encodeAbiParameters3, parseAbiParameters as parseAbiParameters3, concat, hashMessage } from "viem";
var SAFE_GUARD_SLOT = "0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8";
var SAFE_FALLBACK_SLOT = "0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5";
var ZERO_ADDRESS = "0x" + "0".repeat(40);
var sentinel = "0x" + "0".repeat(39) + "1";
var zeroSlot = "0x" + "0".repeat(64);
var abi3 = parseAbi4([
  "function VERSION() view returns(string)",
  "function getOwners() view returns(address[])",
  "function getThreshold() view returns(uint256)",
  "function getModulesPaginated(address,uint256) view returns(address[],address)",
  "function domainSeparator() view returns(bytes32)",
  "function signedMessages(bytes32) view returns(uint256)",
  "function isValidSignature(bytes32,bytes) view returns(bytes4)"
]);
var RECORDED_ROOT_MODE = "safe-1.4.1-recorded-message-v1";
var RECORDED_ROOT_PINS = Object.freeze({
  proxyCodeHash: "0xd7d408ebcd99b2b70be43e20253d6d92a8ea8fab29bd3be7f55b10032331fb4c",
  singleton: { address: "0x41675c099f32341bf84bfc5382af534df5c7461a", codeHash: "0x1fe2df852ba3299d6534ef416eefa406e56ced995bca886ab7a553e6d0c5e1c4" },
  handler: { address: "0xfd0732dc9e303f09fcef3a7388ad10a83459ec99", codeHash: "0x7c6007a5d711cea8dfd5d91f5940ec29c7f200fe511eb1fc1397b367af3c42f9" },
  library: { address: "0xd53cd0ab83d845ac265be939c57f53ad838012c9", codeHash: "0x525c754a46b79e05543a59bb61e8de3c9eee0d955a59352409cbe67ea1077528" }
});
for (const key of ["singleton", "handler", "library"]) Object.freeze(RECORDED_ROOT_PINS[key]);
var ensure5 = (v, message = "Unreviewed root dependency closure") => {
  if (!v) throw Error(message);
};
var address2 = (v) => typeof v === "string" && /^0x[a-f0-9]{40}$/.test(v);
var codeHash = (v) => typeof v === "string" && /^0x[a-f0-9]{64}$/.test(v);
var storageAddress = (v) => {
  ensure5(typeof v === "string" && /^0x0{24}[a-f0-9]{40}$/i.test(v));
  return ("0x" + v.slice(-40)).toLowerCase();
};
function validateRootReview(review) {
  if (review?.version === RECORDED_ROOT_MODE) {
    ensure5(readAdmissionDigest({ proxyCodeHash: review.proxyCodeHash, singleton: review.singleton, handler: review.handler, library: review.library }) === readAdmissionDigest(RECORDED_ROOT_PINS));
    return review;
  }
  ensure5(review?.version === "safe-1.4.1-eoa-owners-v1" && codeHash(review.proxyCodeHash) && address2(review.singleton?.address) && codeHash(review.singleton.codeHash));
  if (review.handler !== null) ensure5(address2(review.handler?.address) && codeHash(review.handler.codeHash) && review.handler.immutableStatelessReviewDigest && /^[a-f0-9]{64}$/.test(review.handler.immutableStatelessReviewDigest));
  return review;
}
async function readRootClosure(client, blockNumber, review) {
  validateRootReview(review);
  const root = ROOT2.toLowerCase(), read = (functionName, args = []) => client.readContract({ address: root, abi: abi3, functionName, args, blockNumber });
  const [code, version, owners, threshold, modules, singleton, guard, handler] = await Promise.all([
    client.getCode({ address: root, blockNumber }),
    read("VERSION"),
    read("getOwners"),
    read("getThreshold"),
    read("getModulesPaginated", [sentinel, 1n]),
    client.getStorageAt({ address: root, slot: zeroSlot, blockNumber }),
    client.getStorageAt({ address: root, slot: SAFE_GUARD_SLOT, blockNumber }),
    client.getStorageAt({ address: root, slot: SAFE_FALLBACK_SLOT, blockNumber })
  ]);
  ensure5(version === "1.4.1" && code && keccak2564(code) === review.proxyCodeHash);
  ensure5(Array.isArray(owners) && owners.length > 0 && owners.length <= 16 && owners.every((v) => address2(v.toLowerCase()) && v.toLowerCase() !== ZERO_ADDRESS));
  const normalized = owners.map((v) => v.toLowerCase()).sort();
  ensure5(new Set(normalized).size === normalized.length && threshold > 0n && threshold <= BigInt(normalized.length));
  ensure5(Array.isArray(modules) && Array.isArray(modules[0]) && modules[0].length === 0 && modules[1]?.toLowerCase() === sentinel);
  ensure5(storageAddress(guard) === ZERO_ADDRESS && storageAddress(singleton) === review.singleton.address && storageAddress(handler) === (review.handler?.address ?? ZERO_ADDRESS));
  const recorded = review.version === RECORDED_ROOT_MODE;
  const codes = await Promise.all([review.singleton.address, ...review.handler ? [review.handler.address] : [], ...normalized, ...recorded ? [review.library.address] : []].map((address3) => client.getCode({ address: address3, blockNumber })));
  ensure5(codes[0] && keccak2564(codes[0]) === review.singleton.codeHash);
  if (review.handler) ensure5(codes[1] && keccak2564(codes[1]) === review.handler.codeHash);
  const ownerCodes = codes.slice(review.handler ? 2 : 1, (review.handler ? 2 : 1) + normalized.length);
  if (recorded) ensure5(codes.at(-1) && keccak2564(codes.at(-1)) === review.library.codeHash);
  else ensure5(ownerCodes.every((code2) => code2 === void 0 || code2 === "0x"), "Contract owner dependency requires separate review");
  const configuration = {
    version: 1,
    root,
    reviewDigest: readAdmissionDigest(review),
    owners: normalized,
    threshold: String(threshold),
    proxyCodeHash: review.proxyCodeHash,
    singleton: review.singleton,
    guard: ZERO_ADDRESS,
    modules: [],
    handler: review.handler,
    ...recorded ? { approvalPath: RECORDED_ROOT_MODE, ownerCodeHashes: ownerCodes.map((code2) => code2 && code2 !== "0x" ? keccak2564(code2) : null), library: review.library } : {}
  };
  return { configuration, digest: readAdmissionDigest(configuration) };
}
function recordedSafeMessageHash(message) {
  const domain = keccak2564(encodeAbiParameters3(parseAbiParameters3("bytes32,uint256,address"), [
    keccak2564(toBytes3("EIP712Domain(uint256 chainId,address verifyingContract)")),
    1n,
    ROOT2
  ]));
  const data = encodeAbiParameters3(parseAbiParameters3("bytes32"), [hashMessage(message)]);
  const struct = keccak2564(encodeAbiParameters3(parseAbiParameters3("bytes32,bytes32"), [keccak2564(toBytes3("SafeMessage(bytes message)")), keccak2564(data)]));
  return { domain, hash: keccak2564(concat(["0x1901", domain, struct])), personalHash: hashMessage(message) };
}
async function verifyRecordedRootMessage(client, message, blockNumber, review) {
  ensure5(review?.version === RECORDED_ROOT_MODE, "Recorded root message mode required");
  validateRootReview(review);
  const expected = recordedSafeMessageHash(message), read = (functionName, args = []) => client.readContract({ address: ROOT2, abi: abi3, functionName, args, blockNumber });
  const [domain, approved, magic] = await Promise.all([read("domainSeparator"), read("signedMessages", [expected.hash]), read("isValidSignature", [expected.personalHash, "0x"])]);
  ensure5(domain === expected.domain && approved === 1n && magic === "0x1626ba7e", "Exact stored root message unavailable");
  return { mode: RECORDED_ROOT_MODE, messageHash: expected.hash, block: String(blockNumber) };
}

// lib/legacy-email-delivery.mjs
import { z as z13 } from "zod";

// lib/site-authority/public-observation.mjs
import { createPublicClient as createPublicClient4, http as http4, decodeEventLog as decodeEventLog2, toEventSelector } from "viem";
import { mainnet as mainnet4 } from "viem/chains";

// lib/site-authority/role-feed.mjs
import { parseAbi as parseAbi5, decodeEventLog as decodeEventLog3 } from "viem";
var native = /* @__PURE__ */ new Set(["gov", "research", "capital"]);
var registryFeedSources = Object.entries(ecosystemSources).filter(([p]) => p === "gov" || !native.has(p)).map(([project, s]) => ({ id: "registry:" + project, project, host: s.host, name: project === "gov" ? "Gov native administration (Ethereum registry)" : project + " Ethereum authority", domain: administrationDomain(project), assignmentOrigin: "registry", observationOnly: true, maxAgeMs: 12e4 }));
var events = parseAbi5(["event SuperadminChanged(bytes32 indexed project,address indexed wallet,uint64 expiresAt,uint64 generation)", "event AdminChanged(bytes32 indexed project,address indexed wallet,address parent,uint64 expiresAt,uint64 generation)"]);
var [emailAdminEvent] = parseAbi5(["event AssignmentChanged(bytes32 indexed project,bytes32 indexed subject,bytes32 indexed role,address issuer,uint64 expiresAt)"]);

// shared/contributor-chain.mjs
import { parseAbi as parseAbi6, encodeAbiParameters as encodeAbiParameters4, keccak256 as keccak2565, toFunctionSelector } from "viem";
var termsType = { type: "tuple", components: [{ name: "subject", type: "bytes32" }, { name: "memoHash", type: "bytes32" }, { name: "policyHash", type: "bytes32" }, { name: "level", type: "uint8" }, { name: "rank", type: "uint8" }, { name: "validFrom", type: "uint64" }, { name: "validUntil", type: "uint64" }] };
var credentialAbi = parseAbi6([
  "struct Terms { bytes32 subject; bytes32 memoHash; bytes32 policyHash; uint8 level; uint8 rank; uint64 validFrom; uint64 validUntil; }",
  "function nextId() view returns(uint256)",
  "function bootstrapContributor(address recipient,Terms t,uint256 deadline,bytes signature) returns(uint256)",
  "function rootAuthority() view returns(address)",
  "function rolesSigner() view returns(address)",
  "function authorityEpoch() view returns(uint256)",
  "function actionNonces(address) view returns(uint256)",
  "function nonces(address) view returns(uint256)",
  "function currentCredential(bytes32) view returns(uint256)",
  "function ownerOf(uint256) view returns(address)",
  "function records(uint256) view returns(Terms terms,uint8 standing,uint32 version)",
  "function issue(address recipient,Terms t,uint256 deadline,bytes signature) returns(uint256)",
  "function amend(uint256 id,Terms t,uint256 deadline,bytes signature)",
  "function setStanding(uint256 id,uint8 standing,bytes32 reasonHash)",
  "function replace(uint256 oldId,address recipient,Terms t,uint256 deadline,bytes signature) returns(uint256)",
  "function issueAuthorized(address recipient,Terms t,uint256 consentDeadline,bytes consent,uint256 deadline,bytes permit) returns(uint256)",
  "function amendAuthorized(uint256 id,Terms t,uint256 consentDeadline,bytes consent,uint256 deadline,bytes permit)",
  "function standingAuthorized(uint256 id,uint8 standing,bytes32 reasonHash,uint256 deadline,bytes permit)",
  "function replaceAuthorized(uint256 oldId,address recipient,Terms t,uint256 consentDeadline,bytes consent,uint256 deadline,bytes permit) returns(uint256)",
  "event MemorandumAccepted(uint256 indexed tokenId,uint32 version,bytes32 memoHash,bytes32 policyHash)",
  "event StandingChanged(uint256 indexed tokenId,uint8 standing,bytes32 reasonHash)",
  "event AuthorizedAction(address indexed actor,bytes32 actionHash,uint256 nonce)"
]);
var consentTypes = { Consent: [{ name: "recipient", type: "address" }, ...termsType.components, { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }] };

// lib/role-catalog.mjs
import { createHash as createHash5 } from "node:crypto";
import { z as z8 } from "zod";
var id2 = z8.string().regex(/^[a-z][a-z0-9.:-]{0,95}$/);
var schema = z8.object({
  version: z8.literal(1),
  scopes: z8.array(
    z8.object({
      id: id2,
      parent: id2.nullable(),
      name: z8.string().min(1).max(100),
      kind: z8.enum(["organization", "dao", "project"])
    }).strict()
  ).max(100),
  roles: z8.array(
    z8.object({
      id: id2,
      name: z8.string().min(1).max(100),
      scope: id2,
      description: z8.string().max(500),
      permissions: z8.array(
        z8.object({
          source: z8.enum(["gov", "research", ...Object.keys(ecosystemSources).map(scopeFor)]),
          action: id2,
          resource: z8.string().regex(/^(community-registry|project:[a-z][a-z0-9-]{0,47})$/)
        }).strict()
      ).max(20)
    }).strict()
  ).max(300)
}).strict();
function validateCatalog(input) {
  const c = schema.parse(input);
  for (const list of [c.scopes, c.roles])
    if (new Set(list.map((x) => x.id)).size !== list.length)
      throw Error("Duplicate catalog identifier");
  if (c.scopes.filter((s) => s.parent === null).length !== 1 || c.scopes.find((s) => s.parent === null)?.kind !== "organization")
    throw Error("One organization root required");
  for (const s of c.scopes) {
    const seen = /* @__PURE__ */ new Set([s.id]);
    let p = s.parent;
    while (p) {
      if (seen.has(p)) throw Error("Scope cycle");
      seen.add(p);
      const parent = c.scopes.find((x) => x.id === p);
      if (!parent) throw Error("Unknown scope parent");
      p = parent.parent;
    }
  }
  for (const r of c.roles)
    if (!c.scopes.some((s) => s.id === r.scope))
      throw Error("Unknown role scope");
  return c;
}
var roleCatalog = validateCatalog({
  version: 1,
  scopes: [
    { id: "bittrees", parent: null, name: "Bittrees", kind: "organization" },
    ...[
      ["gov", "Governance"],
      ["research", "Research"],
      ["capital", "Capital"],
      ["operations", "Operations"]
    ].map(([id4, name2]) => ({
      id: "dao:" + id4,
      parent: "bittrees",
      name: name2,
      kind: "dao"
    })),
    ...[
      ["technology", "Technology"],
      ["business", "Business"],
      ["community", "Community"]
    ].map(([id4, name2]) => ({
      id: "dao:" + id4,
      parent: "dao:gov",
      name: name2,
      kind: "dao"
    })),
    ...[
      ["gov", "Gov"],
      ["research", "Research"]
    ].map(([id4, name2]) => ({
      id: "project:" + id4,
      parent: "dao:" + id4,
      name: name2,
      kind: "project"
    })),
    ...Object.keys(ecosystemSources).filter((id4) => !["gov", "research"].includes(id4)).map((id4) => ({ id: "project:" + id4, parent: "dao:operations", name: ecosystemSources[id4].host, kind: "project" }))
  ],
  roles: [
    ...Object.entries(ecosystemSources).flatMap(([project, source]) => source.roles.map((role) => ({ id: `ecosystem.${project}.${role.replaceAll("_", "-")}`, name: project === "crypto-directory" ? role === "editor" ? "Editor" : "Reviewer" : project === "workflow" && role === "roles-reviewer" ? "Roles reviewer" : project + " " + role, scope: "project:" + project, description: project === "crypto-directory" ? role === "editor" ? "Propose metadata updates to existing CryptoDirectory listings only. Cannot create, approve or reject new listings, change verification state or publish releases." : "Review and accept or reject new CryptoDirectory submissions only. Cannot edit existing listings, alter submitted details, review own submissions or publish releases." : project === "workflow" && role === "roles-reviewer" ? "Review approved Workflows role definitions. Workflow contents, execution, run history, role assignments and transaction approvals require separate authority." : "Shared project role. Private ownership, workspace membership and transaction approvals remain required.", permissions: [{ source: scopeFor(project), action: "role." + role.replaceAll("_", "-"), resource: resourceFor(project) }] }))),
    {
      id: "bittrees.member",
      name: "Bittrees member",
      scope: "bittrees",
      description: "Organization membership. Does not grant product access or administrative power.",
      permissions: []
    },
    ...[
      "gov",
      "research",
      "capital",
      "operations",
      "technology",
      "business",
      "community"
    ].map((id4) => ({
      id: "dao." + id4 + ".contributor",
      name: "DAO contributor",
      scope: "dao:" + id4,
      description: "A scoped contributor designation. Administration requires a separate delegation.",
      permissions: []
    })),
    ...["gov", "research"].map((id4) => ({
      id: "project." + id4 + ".moderator",
      name: "Project moderator",
      scope: "project:" + id4,
      description: "May moderate the project community only when both the controller policy and project enforcement permit it.",
      permissions: [
        {
          source: id4,
          action: "community.moderation.manage",
          resource: "community-registry"
        }
      ]
    }))
  ]
});
var catalogDigest = createHash5("sha256").update(canonical(roleCatalog)).digest("hex");
var boundarySchema = z8.object({
  roleId: id2,
  scope: id2,
  resource: z8.string().min(1).max(240).refine((v) => !v.includes("*"))
}).strict();

// lib/role-definitions.mjs
import { z as z9 } from "zod";
var name = z9.string().trim().min(1).max(100);
var description = z9.string().trim().max(500);
var projectSchema = z9.object({ id: z9.string().regex(/^[a-z][a-z0-9-]{0,47}$/), name, host: z9.string().trim().toLowerCase().regex(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/), description }).strict();

// lib/role-administration.mjs
import { z as z10 } from "zod";
var principalSchema = z10.union([
  z10.string().regex(/^0x[a-f0-9]{40}$/),
  z10.string().regex(/^subject:[a-f0-9]{64}$/),
  z10.string().regex(/^person:/).refine((v) => z10.uuid().safeParse(v.slice(7)).success)
]);
var expiry = z10.iso.datetime();
var id3 = z10.uuid();

// lib/central-role-feeds.mjs
var centralFeedProjects = ["workflow", "capital", "roles", "wallet", "ai", "chat", "agent", "verse"];
var centralFeedSources = centralFeedProjects.map((project) => ({ id: "central:" + project, host: ecosystemSources[project].host, name: project, assignmentOrigin: "central" }));

// lib/nftfactory-roles.mjs
import { createPublicClient as createPublicClient5, http as http5, parseAbi as parseAbi7 } from "viem";
var nftfactoryRegistries = [
  { chainId: 8453, network: "Base", address: "0x681412a690dd18946f1e8e46c4a7a413563c6bd3", rpc: "https://mainnet.base.org" },
  { chainId: 4663, network: "Robinhood Chain", address: "0x0c5b5c23bc1a47c9c15d43cba1d51c0fad9dc477", rpc: "https://rpc.mainnet.chain.robinhood.com" },
  { chainId: 11155111, network: "Sepolia (testnet)", address: "0x95ec5bf5f35642ebd4d32ab1c9762798f8c71478", rpc: "https://ethereum-sepolia-rpc.publicnode.com" }
];
var nftfactorySources = nftfactoryRegistries.map((r) => ({ id: "nftfactory:" + r.chainId, host: "nftfactory.org", name: "NFT Factory \xB7 " + r.network, observationOnly: true, maxAgeMs: 3e5, url: "https://nftfactory.org" }));
var abi4 = parseAbi7(["function owner() view returns(address)", "function moderatorCount() view returns(uint256)", "function getModeratorAt(uint256) view returns((address account,string label,bool active))"]);
var zero = "0x" + "0".repeat(40);

// lib/subject-feed.mjs
import { z as z11 } from "zod";
var bounded = z11.string().min(1).max(512);
var entry = z11.object({ label: z11.string().min(1).max(100), scope: bounded, restrictions: z11.object({ recordIds: z11.array(z11.uuid()).max(1e3).nullable() }).strict().optional() }).strict();
var permission = z11.object({ id: z11.string().min(1).max(100), scope: bounded, effect: z11.enum(["allow", "deny"]), status: z11.enum(["active", "pending", "suspended"]), expiresAt: z11.iso.datetime().nullable(), policyVersion: z11.string().max(100).nullable() }).strict();
var subject = z11.object({ kind: z11.enum(["email", "account", "service"]), label: z11.string().min(1).max(100) }).strict();
var contentSchema = z11.object({ subjects: z11.record(z11.string().regex(/^subject:[a-f0-9]{64}$/), subject), roles: z11.record(z11.string(), z11.array(entry).max(100)), roledefs: z11.array(z11.object({ label: z11.string().min(1).max(100) }).strict()).max(500), tags: z11.null(), tagdefs: z11.null(), permissions: z11.record(z11.string(), z11.array(permission).max(1e3)), permissiondefs: z11.array(z11.object({ id: z11.string().min(1).max(100), label: z11.string().min(1).max(100) }).strict()).max(500), permissionCoverage: z11.enum(["complete", "partial"]), coverageNote: z11.string().min(1).max(2e3) }).strict();

// lib/assignments.mjs
var assignmentSources = [
  {
    id: "gov",
    host: "gov.bittrees.org",
    domain: "gov.bittrees.eth",
    key: "GOV_FEED_PUBLIC_KEY"
  },
  {
    id: "research",
    host: "research.bittrees.org",
    domain: "research.bittrees.eth",
    key: "RESEARCH_FEED_PUBLIC_KEY"
  },
  {
    id: "news",
    host: "news.bittrees.org",
    domain: null,
    key: "NEWS_FEED_PUBLIC_KEY",
    readToken: "NEWS_FEED_READ_TOKEN",
    path: "/api/roles-feed-v3"
  },
  ...[["insights", "insights.bittrees.org"], ["crm", "crm.bittrees.org"], ["autonote", "autonote.bittrees.org"], ["mercado", "mercado.bittrees.org"], ["tld", "bittrees-tld.vercel.app"], ["mcp", "mcp.bittrees.org"], ["mail", "mail.bittrees.org"], ["bounties", "bounties.bittrees.org"]].map(([id4, host]) => ({ id: id4, host, domain: null, key: id4.toUpperCase() + "_FEED_PUBLIC_KEY", readToken: id4.toUpperCase() + "_FEED_READ_TOKEN" }))
];

// lib/contributor-eligibility.mjs
import { createPublicClient as createPublicClient6, http as http6, parseAbi as parseAbi8, keccak256 as keccak2566 } from "viem";
import { mainnet as mainnet5 } from "viem/chains";
var CONTRIBUTOR_CONTRACT = "0x45d27aad24227b8d9b6089c1d2e0575e284f781b";
var CONTRIBUTOR_CODE_HASH = "0x21ce0d4f04d05040e81b047240a9ac3484cfa0e87ee31299aa287d76c38679a0";
var abi5 = parseAbi8(["function rootAuthority() view returns(address)", "function nextId() view returns(uint256)", "function ownerOf(uint256) view returns(address)", "function isCurrentAndActive(uint256) view returns(bool)"]);
var bindingAbi = parseAbi8(["function contributorToken(address) view returns(uint256)"]);

// lib/research-credentials.mjs
import { keccak256 as keccak2568, toBytes as toBytes5, parseAbi as parseAbi9 } from "viem";

// lib/research-rpc.mjs
import { createPublicClient as createPublicClient7, http as http7, keccak256 as keccak2567, toBytes as toBytes4 } from "viem";
import { mainnet as mainnet6 } from "viem/chains";

// lib/research-credentials.mjs
var EXECUTIVE_TYPE = keccak2568(toBytes5("research.role.executive.v1"));
var RESEARCHER_TYPE = keccak2568(toBytes5("research.role.researcher.v1"));
var CREDENTIAL_MAPPINGS = Object.freeze(Object.fromEntries([
  ["researcher", ["role.researcher"]],
  ["assistant", ["community.moderation.manage"]],
  ["steward", ["research.credentials.define", "community.moderation.manage"]],
  ["executive", ["research.credentials.assign", "community.moderation.manage"]]
].map(([role, actions]) => [keccak2568(toBytes5(`research.role.${role}.v1`)), { role, actions }])));
var CREDENTIAL_ACTIONS = Object.freeze(Object.fromEntries(Object.entries(CREDENTIAL_MAPPINGS).map(([type, m]) => [type, m.actions])));
var adminAbi2 = parseAbi9(["function owner() view returns(address)", "function rootAuthority() view returns(address)", "function researchAuthority() view returns(address)"]);

// lib/ecosystem-authority.mjs
import { z as z12 } from "zod";
var requestSchema2 = z12.object({ version: z12.literal(1), project: z12.enum(Object.keys(ecosystemSources)), source: z12.string(), audience: z12.literal(ECOSYSTEM_ENDPOINT), subjects: z12.array(z12.string().regex(/^(0x[a-f0-9]{40}|subject:[a-f0-9]{64})$/)).min(1).max(20), authenticatedWallet: z12.string().regex(/^0x[a-f0-9]{40}$/).nullable(), verifiedEmails: z12.array(z12.object({ subject: z12.string().regex(/^subject:[a-f0-9]{64}$/), email: z12.email().max(254).refine((v) => v === v.toLowerCase()) }).strict()).max(20), includeRoleMetadata: z12.literal(true).optional(), reviewerCandidates: z12.array(z12.string().regex(/^0x[a-f0-9]{40}$/)).max(200).optional(), purpose: z12.literal("role-feed-enrollment").optional(), issuedAt: z12.int(), requestId: z12.uuid() }).strict();

// lib/legacy-email-delivery.mjs
var digest3 = z13.string().regex(/^[a-f0-9]{64}$/);
var stamp3 = z13.iso.datetime();
var LEGACY_EMAIL_DELIVERY_KIND = "bittrees.legacy-email-delivery.policy";
var LEGACY_EMAIL_READ_LANE = "fresh-existing-central-email-v1";
var legacyEmailDeliveryPolicySchema = z13.object({
  version: z13.literal(1),
  kind: z13.literal(LEGACY_EMAIL_DELIVERY_KIND),
  revision: z13.int().positive(),
  previousDigest: digest3.nullable(),
  issuedAt: stamp3,
  expiresAt: stamp3.default(NO_POLICY_EXPIRY),
  nonce: digest3,
  controller: z13.object({ revision: z13.int().positive(), digest: digest3, expiresAt: stamp3 }).strict(),
  root: z13.object({ chainId: z13.literal(1), address: z13.literal("0x1b6c450fadb7c77191f152473fc2f79dc515fa77"), configurationDigest: digest3 }).strict(),
  dependency: z13.object({ readCapsuleDigest: digest3, watchDigest: digest3, maxWatchAgeMs: z13.literal(9e4) }).strict(),
  source: z13.object({ project: z13.literal("insights"), host: z13.literal("insights.bittrees.org"), keyDigest: digest3 }).strict(),
  predicate: z13.literal("current-nonmapped-central-email-code-only-v1"),
  scope: z13.literal("ecosystem.insights"),
  resource: z13.literal("project:insights"),
  existingActions: z13.tuple([z13.literal("project.admin"), z13.literal("role.administrator")]),
  candidateProtocol: z13.literal("bittrees-email-code-candidate-v1"),
  observationMaxAgeMs: z13.literal(5e3),
  requiresEmailProof: z13.literal(true),
  postProofEmailLane: z13.literal(LEGACY_EMAIL_READ_LANE),
  grantsAuthority: z13.literal(false),
  grantsWalletAuthority: z13.literal(false),
  grantsSigningAuthority: z13.literal(false),
  mutations: z13.literal("fresh-existing-proof-only"),
  rollback: z13.literal("monotonic-root-approved-revisions-only")
}).strict();
var ensure6 = (ok) => {
  if (!ok) throw Object.assign(Error("Legacy email delivery evidence unavailable"), { status: 503 });
};
function parseLegacyEmailDeliveryPolicy(input, now = Date.now()) {
  const p = legacyEmailDeliveryPolicySchema.parse(input);
  ensure6(Date.parse(p.issuedAt) <= now + 1e3 && policyDeadline(p.expiresAt) > now && policyDeadline(p.expiresAt) <= policyDeadline(p.controller.expiresAt));
  return p;
}

// lib/read-admission-watch.mjs
var lower = (v) => v.toLowerCase();
var freeze2 = (v) => {
  if (v && typeof v === "object") {
    for (const child of Object.values(v)) freeze2(child);
    Object.freeze(v);
  }
  return v;
};
var readWatchDescriptor = freeze2({
  version: 1,
  chainId: 1,
  mode: "any-log-invalidates-all-read-evidence",
  dependencies: [
    { kind: "membership-and-project-authority", address: lower(deployment_default.address) },
    { kind: "registry-proxy-administration", address: lower(deployment_default.proxyAdmin) },
    { kind: "contributor-credential", address: lower(CONTRIBUTOR_CONTRACT), codeHash: CONTRIBUTOR_CODE_HASH },
    { kind: "bgov-holdings", address: lower(BGOV), implementation: lower(IMPLEMENTATION) },
    { kind: "root-approval-configuration", address: lower(ROOT2) }
  ],
  deploymentDigest: readAdmissionDigest({
    chainId: deployment_default.chainId,
    address: deployment_default.address,
    implementation: deployment_default.implementation,
    implementationCodeHash: deployment_default.implementationCodeHash,
    proxyAdmin: deployment_default.proxyAdmin,
    proxyAdminCodeHash: deployment_default.proxyAdminCodeHash,
    runtimeCodeHash: deployment_default.runtimeCodeHash,
    deploymentBlock: deployment_default.deploymentBlock,
    transactionHash: deployment_default.transactionHash
  }),
  expirySemantics: { registry: "uint64-max-is-no-expiry; zero-is-unassigned", contributor: "validUntil-zero-is-no-expiry", policy: "explicit-policy-iso-deadline" },
  unknownDependencies: "deny",
  rootDependencies: "additional mutable guard/module/fallback dependencies must be reviewed or deny",
  recovery: "bounded-rewind-only-to-still-canonical-previous-finalized-anchor; invalidate-all-old-canonical-samples; deep-gaps-deny",
  limits: {
    contexts: 256,
    nonceRows: 4096,
    cleanupRows: 256,
    watchCyclesPerHour: 60,
    reconcileJobsPerHour: 8,
    readRequestsPerHour: 1200,
    emailCandidateRequestsPerHour: 120,
    callsPerJob: 128,
    responseBytesPerJob: 2097152,
    jobDeadlineMs: 12e3,
    exhaustion: "deny-no-paid-fallback"
  }
});
var READ_WATCH_DIGEST = readAdmissionDigest(readWatchDescriptor);

// lib/read-admission-dependencies.mjs
var abi6 = parseAbi10(["function policyEpoch() view returns(uint64)", "function policyDigest() view returns(bytes32)"]);
var requireProof = (ok) => {
  if (!ok) throw Error("Fresh read-capsule dependency verification unavailable");
};
async function collectReadAdmissionRootDependencies({ transport, rootReview, now = Date.now() }) {
  transport.assertHealthy();
  const client = transport.client;
  requireProof(Number.isSafeInteger(now) && await client.getChainId() === 1);
  const [finalized, latest] = await Promise.all(["finalized", "latest"].map((blockTag) => client.getBlock({ blockTag })));
  requireProof(finalized.number >= 0n && finalized.number <= latest.number && Math.abs(now - Number(latest.timestamp) * 1e3) < 6e4);
  const roots = await Promise.all([finalized, latest].map((block) => readRootClosure(client, block.number, rootReview)));
  requireProof(roots[0].digest === roots[1].digest);
  const anchors = await Promise.all([finalized, latest].map((block) => client.getBlock({ blockNumber: block.number })));
  requireProof(anchors[0].hash === finalized.hash && anchors[1].hash === latest.hash);
  transport.assertHealthy();
  const expiresAt = now + 5e3;
  requireProof(expiresAt > Date.now());
  return {
    verified: true,
    checkedAt: now,
    expiresAt,
    chain: { chainId: 1, root: ROOT2.toLowerCase(), rootConfigurationDigest: roots[1].digest },
    finalizedBlock: String(finalized.number),
    finalizedBlockHash: finalized.hash,
    latestBlock: String(latest.number),
    latestBlockHash: latest.hash,
    requiresRootApproval: true,
    eventContinuityVerified: false
  };
}
async function collectReadAdmissionDependencies({ transport, capsule, policy, rootReview, now = Date.now(), readRegistry = readSiteAuthority }) {
  transport.assertHealthy();
  const c = parseReadAdmissionCapsule(capsule, now), client = transport.client;
  requireProof(policyDigest(policy) === c.controller.digest && policy.revision === c.controller.revision && policy.expiresAt === c.controller.expiresAt);
  const registry = await readRegistry("insights", [], { wallet: null, policy, client, now });
  const observation = siteAuthorityObservation(registry, client);
  let finalized, latest;
  if (observation) {
    requireProof(observation.chainId === 1 && observation.checkedAt === now);
    ({ finalized, latest } = observation);
  } else {
    requireProof(await client.getChainId() === 1);
    [finalized, latest] = await Promise.all(["finalized", "latest"].map((blockTag) => client.getBlock({ blockTag })));
  }
  requireProof(finalized.number >= BigInt(deployment_default.deploymentBlock) && finalized.number <= latest.number && Math.abs(now - Number(latest.timestamp) * 1e3) < 6e4);
  requireProof(registry.status === "current" && registry.blockNumber === String(latest.number) && registry.policyDigest === c.controller.digest && registry.manifestDigest === manifestDigest(siteManifest("insights")));
  let chain;
  for (const block of [finalized, latest]) {
    const [root, digest4, epoch] = await Promise.all([
      readRootClosure(client, block.number, rootReview),
      ...["policyDigest", "policyEpoch"].map((functionName) => client.readContract({ address: deployment_default.address, abi: abi6, functionName, blockNumber: block.number }))
    ]);
    const actual = {
      chainId: 1,
      registry: deployment_default.address.toLowerCase(),
      deploymentDigest: readWatchDescriptor.deploymentDigest,
      registryPolicyDigest: digest4.slice(2),
      registryPolicyEpoch: String(epoch),
      root: ROOT2.toLowerCase(),
      rootConfigurationDigest: root.digest
    };
    requireProof(JSON.stringify(actual) === JSON.stringify(c.chain));
    chain = actual;
  }
  const rechecked = await Promise.all([finalized, latest].map((block) => client.getBlock({ blockNumber: block.number })));
  requireProof(rechecked[0].hash === finalized.hash && rechecked[1].hash === latest.hash);
  transport.assertHealthy();
  const expiresAt = Math.min(now + 5e3, registry.validUntil ?? now + 5e3);
  requireProof(expiresAt > Date.now());
  return {
    verified: true,
    checkedAt: now,
    expiresAt,
    chain,
    finalizedBlock: String(finalized.number),
    finalizedBlockHash: finalized.hash,
    latestBlock: String(latest.number),
    latestBlockHash: latest.hash,
    requiresRootApproval: true,
    eventContinuityVerified: false
  };
}
async function collectLegacyEmailDeliveryDependencies(options) {
  const now = options.now ?? Date.now(), p = parseLegacyEmailDeliveryPolicy(options.deliveryPolicy, now), c = parseReadAdmissionCapsule(options.capsule, now);
  requireProof(p.dependency.readCapsuleDigest === readAdmissionDigest(c) && p.dependency.watchDigest === c.watch.digest && p.controller.digest === c.controller.digest && p.controller.revision === c.controller.revision && p.controller.expiresAt === c.controller.expiresAt && p.root.configurationDigest === c.chain.rootConfigurationDigest && p.source.keyDigest === c.consumer.sourceKeyDigest);
  const dependency = await collectReadAdmissionDependencies({ ...options, now }), message = readAdmissionCapsuleMessage(c), client = options.transport.client;
  const [finalized, latest] = await Promise.all([dependency.finalizedBlock, dependency.latestBlock].map((n) => verifyRecordedRootMessage(client, message, BigInt(n), options.rootReview)));
  const anchors = await Promise.all([dependency.finalizedBlock, dependency.latestBlock].map((n) => client.getBlock({ blockNumber: BigInt(n) })));
  requireProof(anchors[0].hash === dependency.finalizedBlockHash && anchors[1].hash === dependency.latestBlockHash && dependency.expiresAt > Date.now());
  options.transport.assertHealthy();
  return { ...dependency, readCapsuleApproval: { digest: p.dependency.readCapsuleDigest, finalized, latest } };
}

// lib/read-admission-bootstrap.mjs
import { keccak256 as keccak2569, parseAbi as parseAbi11 } from "viem";
import { z as z14 } from "zod";

// lib/read-admission-database.mjs
function readDatabaseAdapter(db) {
  if (typeof db?.query !== "function") throw Error("Existing read database handle required");
  return {
    query: async (text2, params) => {
      const value = typeof db === "function" ? await db.query(text2, params, { fullResults: true, fetchOptions: { signal: AbortSignal.timeout(4e3) } }) : await db.query(text2, params);
      return Array.isArray(value) ? { rows: value } : value;
    },
    snapshotQuery: (text2, params, options) => repeatableReadQuery(db, text2, params, options)
  };
}
async function repeatableReadQuery(db, text2, params, { signal } = {}) {
  if (typeof db.snapshotQuery === "function") return db.snapshotQuery(text2, params, { signal });
  if (typeof db.transaction !== "function") throw Error("Repeatable-read database handle required");
  if (typeof db === "function") {
    const results = await db.transaction(
      [db.query("SELECT set_config('search_path','pg_catalog,public,pg_temp',true)", [], { fullResults: true }), db.query(text2, params, { fullResults: true })],
      { isolationLevel: "RepeatableRead", fullResults: true, fetchOptions: { signal } }
    );
    const result = results.at(-1);
    return Array.isArray(result) ? { rows: result } : result;
  }
  return db.transaction(async (tx) => {
    await tx.query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ");
    await tx.query("SET LOCAL search_path=pg_catalog,public,pg_temp");
    return tx.query(text2, params);
  });
}

// lib/read-admission-bootstrap.mjs
var sealed = /* @__PURE__ */ new WeakSet();
var ensure7 = (ok) => {
  if (!ok) throw Error("Read bootstrap verification unavailable");
};
var freeze3 = (v) => {
  if (v && typeof v === "object") {
    for (const x of Object.values(v)) freeze3(x);
    Object.freeze(v);
  }
  return v;
};
var isReadAdmissionBootstrap = (value) => sealed.has(value);
async function collectReadAdmissionBootstrap({
  transport,
  capsule,
  policy,
  rootReview,
  proposal,
  transactionHash,
  verifyExecution,
  now = Date.now,
  readRegistry
} = {}) {
  const c = parseReadAdmissionCapsule(capsule, now()), digest4 = readAdmissionDigest(c), message = readAdmissionCapsuleMessage(c);
  ensure7(typeof verifyExecution === "function" && z14.uuid().safeParse(proposal?.id).success && proposal.status === "prepared" && proposal.payload?.kind === "read-admission-capsule" && canonical(proposal.payload.document) === canonical(c) && c.revision === 1 && c.previousDigest === null && canonical(proposal.payload.expectedHead) === canonical({ revision: 0, digest: null, generation: 0, status: "empty" }) && proposal.digest === digest4 && proposal.message === message && /^0x[a-f0-9]{64}$/.test(transactionHash ?? ""));
  const proof = await verifyExecution(proposal, transactionHash);
  ensure7(proof?.mode === RECORDED_ROOT_MODE && proof.transactionHash === transactionHash && proof.safeTxHash === proposal.safe_tx_hash && proof.rootConfigurationDigest === c.chain.rootConfigurationDigest && proof.safeMessageHash === recordedSafeMessageHash(message).hash && /^0x[a-f0-9]{64}$/.test(proof.safeTxHash ?? "") && /^0x[a-f0-9]{64}$/.test(proof.blockHash ?? "") && /^[1-9][0-9]*$/.test(proof.blockNumber ?? "") && /^[1-9][0-9]*$/.test(proof.finalizedBlockNumber ?? "") && BigInt(proof.blockNumber) <= BigInt(proof.finalizedBlockNumber));
  const dependency = await collectReadAdmissionDependencies({ transport, capsule: c, policy, rootReview, now: now(), ...readRegistry ? { readRegistry } : {} });
  const client = transport.client, from = BigInt(dependency.finalizedBlock) + 1n, to = BigInt(dependency.latestBlock);
  ensure7(to - from < 5000n && c.watch.digest === READ_WATCH_DIGEST && BigInt(proof.blockNumber) <= BigInt(dependency.finalizedBlock));
  const addresses = readWatchDescriptor.dependencies.map((d) => d.address), abi7 = parseAbi11(["function rootAuthority() view returns(address)"]);
  const stored = await Promise.all([dependency.finalizedBlock, dependency.latestBlock].map(async (n) => {
    const blockNumber = BigInt(n), [recorded, code, root] = await Promise.all([
      verifyRecordedRootMessage(client, message, blockNumber, rootReview),
      client.getCode({ address: CONTRIBUTOR_CONTRACT, blockNumber }),
      client.readContract({ address: CONTRIBUTOR_CONTRACT, abi: abi7, functionName: "rootAuthority", blockNumber })
    ]);
    ensure7(code && keccak2569(code) === CONTRIBUTOR_CODE_HASH && root.toLowerCase() === c.chain.root);
    return recorded;
  }));
  const logs = to >= from ? await client.getLogs({ address: addresses, fromBlock: from, toBlock: to }) : [];
  ensure7(Array.isArray(logs) && logs.length < 1e3 && logs.every((l) => addresses.includes(l.address?.toLowerCase()) && l.removed !== true && typeof l.blockNumber === "bigint" && l.blockNumber >= from && l.blockNumber <= to && /^0x[a-f0-9]{64}$/.test(l.blockHash ?? "")));
  const anchors = await Promise.all([dependency.finalizedBlock, dependency.latestBlock].map((n) => client.getBlock({ blockNumber: BigInt(n) })));
  ensure7(anchors[0].hash === dependency.finalizedBlockHash && anchors[1].hash === dependency.latestBlockHash && dependency.expiresAt > now());
  transport.assertHealthy();
  const observation = freeze3({
    version: 1,
    kind: "verified-read-bootstrap",
    capsule: c,
    capsuleDigest: digest4,
    policy: structuredClone(policy),
    proposal: structuredClone(Object.fromEntries(["id", "status", "payload", "message", "digest", "safe_tx_hash", "transaction_data"].map((k) => [k, proposal[k]]))),
    transactionHash,
    proof: structuredClone(proof),
    dependency,
    recorded: stored,
    fromBlock: String(from),
    toBlock: String(to),
    logCount: logs.length,
    observedAt: dependency.checkedAt,
    expiresAt: dependency.expiresAt
  });
  sealed.add(observation);
  return observation;
}
async function initializeReadAdmissionBootstrap(db, observation) {
  ensure7(isReadAdmissionBootstrap(observation) && typeof db?.query === "function");
  db = readDatabaseAdapter(db);
  const o = observation, c = o.capsule;
  const audit = JSON.stringify({ proposalId: o.proposal.id, capsuleDigest: o.capsuleDigest, transactionHash: o.transactionHash, observedAt: o.observedAt });
  const prior = await db.query("SELECT id FROM public.roles_audit WHERE actor=$1 AND action='tld_read_bootstrap:'||$2 ORDER BY created_at LIMIT 1", [c.chain.root, audit]);
  if (prior.rows?.[0]) return { audit_id: prior.rows[0].id, reconciled: true };
  const result = await db.query(`WITH a AS MATERIALIZED (
 SELECT authority->>'digest' AS digest,(authority->>'revision')::bigint AS revision,policy->'document' AS document
 FROM public.roles_read_lock_controller()),h AS MATERIALIZED (
 SELECT * FROM public.roles_read_capsule_head WHERE singleton=true FOR UPDATE),q AS MATERIALIZED (
 SELECT * FROM public.roles_read_publication_intents WHERE id=$1::uuid FOR UPDATE),s AS MATERIALIZED (
 SELECT * FROM public.roles_read_sync_state WHERE watch_digest=$2 FOR UPDATE),b AS MATERIALIZED (
 SELECT * FROM public.roles_read_source_bindings WHERE project='insights' FOR UPDATE),eligible AS MATERIALIZED (
 SELECT 1 FROM a,h,q WHERE a.digest=$3 AND a.revision=$4::bigint AND a.document=$5::jsonb
 AND h.revision=0 AND h.digest IS NULL AND h.generation=0 AND h.status='empty'
 AND q.status='prepared' AND q.payload=$6::jsonb AND q.message=$7 AND q.digest=$8
 AND q.safe_tx_hash=$9 AND q.transaction_data=$10::jsonb
 AND q.command->>'transactionHash'=$22 AND q.command->'controller'=pg_catalog.jsonb_build_object('revision',$4::bigint,'digest',$3::text)
 AND NOT EXISTS(SELECT 1 FROM public.roles_read_evidence)
 AND NOT EXISTS(SELECT 1 FROM s WHERE lease_until>clock_timestamp())
 AND NOT EXISTS(SELECT 1 FROM b WHERE key_digest<>$11 OR enabled OR revoked_at IS NOT NULL OR expires_at<=clock_timestamp())
 AND to_timestamp($12::double precision/1000)<=clock_timestamp() AND to_timestamp($13::double precision/1000)>clock_timestamp()
 ),source AS (
 INSERT INTO public.roles_read_source_bindings(project,key_digest,generation,expires_at,enabled)
 SELECT 'insights',$11,1,$14::timestamptz,false FROM eligible ON CONFLICT DO NOTHING RETURNING project
 ),written AS (
 INSERT INTO public.roles_read_sync_state(watch_digest,policy_digest,chain_id,root_configuration_digest,health,contiguous,dependencies_reviewed,
 latest_block,latest_block_hash,finalized_block,finalized_block_hash,last_event_poll_at)
 SELECT $2,$3,1,$15,'healthy',true,true,$16::bigint,$17,$18::bigint,$19,to_timestamp($12::double precision/1000) FROM eligible
 ON CONFLICT(watch_digest) DO UPDATE SET policy_digest=excluded.policy_digest,root_configuration_digest=excluded.root_configuration_digest,
 health='healthy',contiguous=true,dependencies_reviewed=true,latest_block=excluded.latest_block,latest_block_hash=excluded.latest_block_hash,
 finalized_block=excluded.finalized_block,finalized_block_hash=excluded.finalized_block_hash,last_event_poll_at=excluded.last_event_poll_at
 WHERE public.roles_read_sync_state.lease_until IS NULL OR public.roles_read_sync_state.lease_until<=clock_timestamp()
 RETURNING watch_digest,latest_block,latest_block_hash,finalized_block,finalized_block_hash,last_event_poll_at
 ),audited AS (
 INSERT INTO public.roles_audit(id,actor,action) SELECT gen_random_uuid(),$20,'tld_read_bootstrap:'||$21 FROM written RETURNING id
 ) SELECT written.*,audited.id AS audit_id FROM written,audited`, [
    o.proposal.id,
    c.watch.digest,
    c.controller.digest,
    c.controller.revision,
    JSON.stringify(o.policy),
    JSON.stringify(o.proposal.payload),
    o.proposal.message,
    o.proposal.digest,
    o.proposal.safe_tx_hash,
    JSON.stringify(o.proposal.transaction_data),
    c.consumer.sourceKeyDigest,
    o.observedAt,
    o.expiresAt,
    c.expiresAt,
    c.chain.rootConfigurationDigest,
    o.dependency.latestBlock,
    o.dependency.latestBlockHash,
    o.dependency.finalizedBlock,
    o.dependency.finalizedBlockHash,
    c.chain.root,
    audit,
    o.transactionHash
  ]);
  return result.rows?.[0] ?? null;
}

// lib/read-admission-transport.mjs
import { createPublicClient as createPublicClient8, http as http8 } from "viem";
import { mainnet as mainnet7 } from "viem/chains";
var methods = /* @__PURE__ */ new Set(["eth_chainId", "eth_getBlockByNumber", "eth_getCode", "eth_getStorageAt", "eth_call", "eth_getLogs", "eth_getTransactionReceipt", "eth_getTransactionByHash"]);
function createReadAdmissionTransport({ env = process.env, fetcher = fetch, signal, deadlineMs = 12e3, maxCalls = 128, maxBytes = 2097152, now = Date.now } = {}) {
  if (!Number.isInteger(deadlineMs) || deadlineMs < 1 || deadlineMs > 12e3 || !Number.isInteger(maxCalls) || maxCalls < 1 || maxCalls > 128 || !Number.isInteger(maxBytes) || maxBytes < 1 || maxBytes > 2097152) throw Error("Invalid authority transport budget");
  const config = bgovRPCSettings(env), controller = new AbortController(), deadline = now() + deadlineMs;
  const stop = () => controller.abort();
  if (signal?.aborted) stop();
  else signal?.addEventListener("abort", stop, { once: true });
  const timer = setTimeout(stop, deadlineMs);
  let calls = 0, bytes = 0, closed = false;
  const check = () => {
    if (closed || controller.signal.aborted || now() >= deadline) throw Error("Authority collection deadline exceeded");
  };
  const bounded2 = async (promise) => {
    check();
    let rejectAbort;
    const aborted = new Promise((_, reject) => {
      rejectAbort = () => reject(Error("Authority collection deadline exceeded"));
      controller.signal.addEventListener("abort", rejectAbort, { once: true });
    });
    try {
      return await Promise.race([promise, aborted]);
    } finally {
      controller.signal.removeEventListener("abort", rejectAbort);
    }
  };
  const boundedFetch = async (url, init) => {
    check();
    if (new URL(url).href !== new URL(config.url).href) throw Error("Authority source changed");
    const body = JSON.parse(init.body);
    if (Array.isArray(body) || !methods.has(body.method) || ++calls > maxCalls) throw Error("Authority request budget exceeded");
    const response = await bounded2(fetcher(url, { ...init, redirect: "error", cache: "no-store", signal: controller.signal }));
    check();
    if (!response.ok) {
      void response.body?.cancel().catch(() => {
      });
      throw Error("Authority source unavailable");
    }
    const declared = response.headers.get("content-length");
    if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > maxBytes - bytes)) {
      void response.body?.cancel().catch(() => {
      });
      throw Error("Authority response budget exceeded");
    }
    const reader = response.body?.getReader();
    if (!reader) throw Error("Authority response missing");
    const chunks = [];
    let size = 0, count = 0;
    try {
      while (true) {
        check();
        const { value, done } = await bounded2(reader.read());
        check();
        if (done) break;
        size += value.byteLength;
        bytes += value.byteLength;
        if (++count > 4096 || bytes > maxBytes) throw Error("Authority response budget exceeded");
        chunks.push(value);
      }
    } catch (error) {
      void reader.cancel().catch(() => {
      });
      throw error;
    } finally {
      try {
        reader.releaseLock();
      } catch {
      }
    }
    const data = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      data.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new Response(data, { status: 200, headers: { "content-type": "application/json" } });
  };
  const client = createPublicClient8({ chain: mainnet7, cacheTime: 0, batch: { multicall: false }, transport: http8(
    config.url,
    { fetchFn: boundedFetch, batch: false, timeout: deadlineMs, retryCount: 0, maxResponseBodySize: maxBytes, fetchOptions: { signal: controller.signal, redirect: "error" } }
  ) });
  return { client, signal: controller.signal, deadline, assertHealthy: check, usage: () => ({ calls, bytes }), close() {
    closed = true;
    stop();
    clearTimeout(timer);
    signal?.removeEventListener("abort", stop);
  } };
}
export {
  READ_PUBLICATION_CONTROLLER_LOCK_BODY_DIGEST,
  READ_PUBLICATION_FINALIZER_BODY_DIGEST,
  READ_PUBLICATION_INTENT_GUARD_BODY_DIGEST,
  READ_WATCH_DIGEST,
  RECORDED_ROOT_MODE,
  RECORDED_ROOT_PINS,
  collectLegacyEmailDeliveryDependencies,
  collectReadAdmissionBootstrap,
  collectReadAdmissionDependencies,
  collectReadAdmissionRootDependencies,
  createReadAdmissionTransport,
  initializeReadAdmissionBootstrap,
  parseReadPublicationCommand,
  parseReadPublicationReceipt,
  readPublicationCommandDigest,
  readPublicationIntent,
  readPublicationProposal,
  readRootClosure,
  readWatchDescriptor,
  registerReadPublicationIntent
};
