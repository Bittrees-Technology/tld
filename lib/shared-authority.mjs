import {leaseSchema} from '../shared/mcp-lease.mjs';
import {NO_POLICY_EXPIRY,policyDeadline} from '../shared/policy-expiry.mjs';
import {partnershipSchema,validatePartnership} from './partnership-schema.mjs';
import { z } from "zod";
import { createHash } from "node:crypto";
import { createPublicClient, http } from "viem";
import { mainnet } from "viem/chains";
import { ROOT as ROOT_SAFE } from "./policy.mjs";
import { canonical } from "../shared/signed-action.mjs";
const id = z.string().regex(/^[a-z0-9][a-z0-9._:-]{0,127}$/),
  stamp = z.iso.datetime();
const doc = z
  .object({
    version: z.literal(1),
    audience: z.literal("https://roles.bittrees.org"),
    chainId: z.literal(1),
    revision: z.int().positive(),
    previousDigest: z
      .string()
      .regex(/^[a-f0-9]{64}$/)
      .nullable(),
    issuedAt: stamp,
    expiresAt: stamp.default(NO_POLICY_EXPIRY),
    nonce: z.string().regex(/^[a-f0-9]{64}$/),
    scopes: z
      .array(
        z
          .object({
            id: id,
            domain: z.string().regex(/^(?:[a-z0-9-]+\.)*bittrees\.eth$/),
            mode: z.enum([
              "project-authoritative",
              "roles-authoritative",
              "observation-only",
            ]),
          })
          .strict(),
      )
      .max(100),
    roles: z
      .array(
        z
          .object({
            id,
            scope: id,
            actions: z.array(id).min(1).max(100),
            authentication: z.enum(["wallet", "verified-identity"]),
          })
          .strict(),
      )
      .max(300),
    grants: z
      .array(
        z
          .object({
            id,
            principal: z.string().min(3).max(254),
            role: id,
            resources: z.array(z.string().min(1).max(240)).min(1).max(100),
            expiresAt: stamp,
          })
          .strict(),
      )
      .max(1000),
    mcpLeases: z.array(leaseSchema).max(100).optional(),
    partnership: partnershipSchema.optional(),
    workflowMembershipMode: z.literal('explicit-grants').optional(),
    personalWorkflows: z.object({
      version:z.literal(1),
      enabled:z.literal(true),
      source:z.literal('workflow.bittrees.org'),
      projects:z.array(z.string().regex(/^[a-z][a-z0-9-]{0,47}$/)).min(1).max(100),
      actions:z.tuple([z.literal('create'),z.literal('manage'),z.literal('execute')]),
      adapters:z.tuple([z.literal('human'),z.literal('roles-health')]),
      ownerOnly:z.literal(true),
      grantsSourceAuthority:z.literal(false),
      schedulesAllowed:z.literal(false),
      nativeRoleProjects:z.array(z.enum(['crm','autonote'])).max(2).optional(),
    }).strict().optional(),
    suspensions: z
      .array(
        z.object({ principal: z.string().min(3).max(254), scope: id }).strict(),
      )
      .max(1000),
  })
  .strict();
const fail = (message, status = 400) =>
  Object.assign(Error(message), { status });
export function parsePolicy(input, now = Date.now()) {
  const p = doc.parse(input);
  if (
    Date.parse(p.issuedAt) > now + 30000 ||
    policyDeadline(p.expiresAt) <= now ||
    policyDeadline(p.expiresAt) <= Date.parse(p.issuedAt)
  )
    throw fail("Invalid policy validity");
  for (const list of [p.scopes, p.roles, p.grants])
    if (new Set(list.map((x) => x.id)).size !== list.length)
      throw fail("Duplicate policy IDs");
  if (new Set((p.mcpLeases||[]).map(x=>x.id)).size !== (p.mcpLeases||[]).length) throw fail("Duplicate lease IDs");
  for(const lease of p.mcpLeases||[]) {
    if(!p.scopes.some(s=>s.id==='mcp'&&s.mode==='roles-authoritative')||Date.parse(lease.activateBefore)>policyDeadline(p.expiresAt)) throw fail("Lease exceeds policy bounds");
  }
  for (const r of p.roles)
    if (!p.scopes.some((s) => s.id === r.scope))
      throw fail("Unknown role scope");
  if(p.personalWorkflows&&(new Set(p.personalWorkflows.projects).size!==p.personalWorkflows.projects.length||
    !p.scopes.some(s=>s.id==='workflow'&&s.mode==='roles-authoritative')||
    p.personalWorkflows.projects.some(project=>!p.scopes.some(s=>s.id==='ecosystem.'+project&&s.mode==='roles-authoritative'))||
    new Set(p.personalWorkflows.nativeRoleProjects||[]).size!==(p.personalWorkflows.nativeRoleProjects||[]).length||
    (p.personalWorkflows.nativeRoleProjects||[]).some(project=>!p.personalWorkflows.projects.includes(project))))
    throw fail('Personal workflows require exact controller-enrolled project scopes');
  for (const g of p.grants) {
    if (
      !p.roles.some((r) => r.id === g.role) ||
      Date.parse(g.expiresAt) > policyDeadline(p.expiresAt)
    )
      throw fail("Unknown role or excessive grant expiry");
    if (g.principal !== g.principal.toLowerCase())
      throw fail("Principal must be canonical");
  }
  for (const s of p.suspensions)
    if (!p.scopes.some((x) => x.id === s.scope))
      throw fail("Unknown suspension scope");
  validatePartnership(p);
  return p;
}
export function policyMessage(p) {
  return "Bittrees Roles policy approval v1\n" + canonical(p);
}
export function policyDigest(p) {
  return createHash("sha256").update(policyMessage(p)).digest("hex");
}
export function decide(
  p,
  { principal, scope, action, resource },
  now = Date.now(),
) {
  const base = { allowed: false, policyVersion: p?.revision ?? null };
  if (!p || policyDeadline(p.expiresAt) <= now)
    return { ...base, reason: "No current approved policy" };
  const binding = p.scopes.find((s) => s.id === scope);
  if (!binding || binding.mode !== "roles-authoritative")
    return {
      ...base,
      reason:
        "Decision belongs to the project authority or is observation-only",
    };
  if (p.suspensions.some((s) => s.principal === principal && s.scope === scope))
    return { ...base, reason: "Suspended in this scope" };
  const grant = p.grants.find((g) => {
    const r = p.roles.find((r) => r.id === g.role);
    return (
      g.principal === principal &&
      r.scope === scope &&
      r.actions.includes(action) &&
      g.resources.includes(resource) &&
      Date.parse(g.expiresAt) > now &&
      (r.authentication === "verified-identity" ||
        /^0x[a-f0-9]{40}$/.test(principal))
    );
  });
  return grant
    ? {
        ...base,
        allowed: true,
        grantId: grant.id,
        reason: "Approved exact-scope grant",
        expiresAt: new Date(
          Math.min(
            now + 60000,
            Date.parse(grant.expiresAt),
            policyDeadline(p.expiresAt),
          ),
        ).toISOString(),
      }
    : { ...base, reason: "No matching grant" };
}
export async function currentPolicy(sql) {
  const [row] =
    await sql`SELECT p.document,p.digest FROM roles_authority_head h JOIN roles_authority_policies p ON p.digest=h.digest WHERE h.singleton=true`;
  return row?.document || null;
}
export async function activatePolicy(sql, input, signature, { verify } = {}) {
  const p = parsePolicy(input),
    digest = policyDigest(p);
  const verifier =
    verify ||
    ((args) =>
      createPublicClient({
        chain: mainnet,
        transport: http(
          process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
          { timeout: 10000 },
        ),
      }).verifyMessage(args));
  if (
    !(await verifier({
      address: ROOT_SAFE,
      message: policyMessage(p),
      signature,
    }))
  )
    throw fail("Root Safe signature rejected", 403);
  // CAS prevents stale approvals, parallel activation, and restore of an older policy.
  const rows =
    await sql`WITH advanced AS (UPDATE roles_authority_head SET revision=${p.revision},digest=${digest} WHERE singleton=true AND revision=${p.revision - 1} AND digest IS NOT DISTINCT FROM ${p.previousDigest} RETURNING revision), saved AS (INSERT INTO roles_authority_policies(digest,revision,document,signature) SELECT ${digest},revision,${JSON.stringify(p)}::jsonb,${signature} FROM advanced RETURNING digest,revision), logged AS (INSERT INTO roles_audit(id,actor,action) SELECT gen_random_uuid(),${ROOT_SAFE},'policy_activated:'||digest FROM saved) SELECT * FROM saved`;
  if (!rows.length)
    throw fail("Policy changed or approval already consumed", 409);
  return { status: "activated", digest, revision: p.revision };
}
