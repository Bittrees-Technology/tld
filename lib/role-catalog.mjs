import catalogV7 from '../shared/role-catalog-policy-v7.json' with {type:'json'};
import approvedCatalogV6 from '../shared/role-catalog-policy-v6.json' with {type:'json'};
import approvedCatalogV4 from '../shared/role-catalog-policy-v4.json' with {type:'json'};
import approvedCatalogV5 from '../shared/role-catalog-policy-v5.json' with {type:'json'};
import approvedCatalogV3 from '../shared/role-catalog-policy-v3.json' with {type:'json'};
import { createHash } from "node:crypto";
import { z } from "zod";
import { canonical } from "../shared/signed-action.mjs";
import {ecosystemSources,scopeFor,resourceFor} from '../shared/ecosystem-authority.mjs';
const id = z.string().regex(/^[a-z][a-z0-9.:-]{0,95}$/);
const schema = z
  .object({
    version: z.literal(1),
    scopes: z
      .array(
        z
          .object({
            id,
            parent: id.nullable(),
            name: z.string().min(1).max(100),
            kind: z.enum(["organization", "dao", "project"]),
          })
          .strict(),
      )
      .max(100),
    roles: z
      .array(
        z
          .object({
            id,
            name: z.string().min(1).max(100),
            scope: id,
            description: z.string().max(500),
            permissions: z
              .array(
                z
                  .object({
                    source: z.enum(["gov", "research",...Object.keys(ecosystemSources).map(scopeFor)]),
                    action: id,
                    resource: z.string().regex(/^(community-registry|project:[a-z][a-z0-9-]{0,47})$/),
                  })
                  .strict(),
              )
              .max(20),
          })
          .strict(),
      )
      .max(300),
  })
  .strict();
export function validateCatalog(input) {
  const c = schema.parse(input);
  for (const list of [c.scopes, c.roles])
    if (new Set(list.map((x) => x.id)).size !== list.length)
      throw Error("Duplicate catalog identifier");
  if (
    c.scopes.filter((s) => s.parent === null).length !== 1 ||
    c.scopes.find((s) => s.parent === null)?.kind !== "organization"
  )
    throw Error("One organization root required");
  for (const s of c.scopes) {
    const seen = new Set([s.id]);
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
export const roleCatalog = validateCatalog({
  version: 1,
  scopes: [
    { id: "bittrees", parent: null, name: "Bittrees", kind: "organization" },
    ...[
      ["gov", "Governance"],
      ["research", "Research"],
      ["capital", "Capital"],
      ["operations", "Operations"],
    ].map(([id, name]) => ({
      id: "dao:" + id,
      parent: "bittrees",
      name,
      kind: "dao",
    })),
    ...[
      ["technology", "Technology"],
      ["business", "Business"],
      ["community", "Community"],
    ].map(([id, name]) => ({
      id: "dao:" + id,
      parent: "dao:gov",
      name,
      kind: "dao",
    })),
    ...[
      ["gov", "Gov"],
      ["research", "Research"],
    ].map(([id, name]) => ({
      id: "project:" + id,
      parent: "dao:" + id,
      name,
      kind: "project",
    })),
    ...Object.keys(ecosystemSources).filter(id=>!['gov','research'].includes(id)).map(id=>({id:'project:'+id,parent:'dao:operations',name:ecosystemSources[id].host,kind:'project'})),
  ],
  roles: [
    ...Object.entries(ecosystemSources).flatMap(([project,source])=>source.roles.map(role=>({id:`ecosystem.${project}.${role.replaceAll('_','-')}`,name:project==='crypto-directory'?(role==='editor'?'Editor':'Reviewer'):project==='workflow'&&role==='roles-reviewer'?'Roles reviewer':project+' '+role,scope:'project:'+project,description:project==='crypto-directory'?(role==='editor'?'Propose metadata updates to existing CryptoDirectory listings only. Cannot create, approve or reject new listings, change verification state or publish releases.':'Review and accept or reject new CryptoDirectory submissions only. Cannot edit existing listings, alter submitted details, review own submissions or publish releases.'):project==='workflow'&&role==='roles-reviewer'?'Review approved Workflows role definitions. Workflow contents, execution, run history, role assignments and transaction approvals require separate authority.':'Shared project role. Private ownership, workspace membership and transaction approvals remain required.',permissions:[{source:scopeFor(project),action:'role.'+role.replaceAll('_','-'),resource:resourceFor(project)}]}))),
    {
      id: "bittrees.member",
      name: "Bittrees member",
      scope: "bittrees",
      description:
        "Organization membership. Does not grant product access or administrative power.",
      permissions: [],
    },
    ...[
      "gov",
      "research",
      "capital",
      "operations",
      "technology",
      "business",
      "community",
    ].map((id) => ({
      id: "dao." + id + ".contributor",
      name: "DAO contributor",
      scope: "dao:" + id,
      description:
        "A scoped contributor designation. Administration requires a separate delegation.",
      permissions: [],
    })),
    ...["gov", "research"].map((id) => ({
      id: "project." + id + ".moderator",
      name: "Project moderator",
      scope: "project:" + id,
      description:
        "May moderate the project community only when both the controller policy and project enforcement permit it.",
      permissions: [
        {
          source: id,
          action: "community.moderation.manage",
          resource: "community-registry",
        },
      ],
    })),
  ],
});
export const catalogDigest = createHash("sha256")
  .update(canonical(roleCatalog))
  .digest("hex");
export function catalogRole(roleId) {
  const r = roleCatalog.roles.find((r) => r.id === roleId);
  if (!r) throw Error("Unknown catalog role");
  return r;
}
export const boundarySchema = z
  .object({
    roleId: id,
    scope: id,
    resource: z
      .string()
      .min(1)
      .max(240)
      .refine((v) => !v.includes("*")),
  })
  .strict();
export function boundary(input) {
  const b = boundarySchema.parse(input);
  const r = catalogRole(b.roleId);
  if (r.scope !== b.scope) throw Error("Role belongs to a different scope");
  if (
    b.resource !== (r.permissions.length ? r.permissions[0].resource : "membership")
  )
    throw Error("Resource not supported by this role");
  return b;
}
// Adding a project must not invalidate already approved, unchanged boundaries.
// Preserve a historical digest only when the complete role and its scope chain
// are byte-equivalent; changing an existing permission still changes its key.
const historicalCatalogs=[approvedCatalogV3,approvedCatalogV4,approvedCatalogV5,approvedCatalogV6,catalogV7];
const digestOf=c=>createHash('sha256').update(canonical(c)).digest('hex');
const scopeChain=(c,id)=>{const out=[];while(id){const s=c.scopes.find(s=>s.id===id);if(!s)return null;out.push(s);id=s.parent;}return out;};
export function boundaryCatalogDigest(roleId,catalog=roleCatalog){
 const r=catalog.roles.find(r=>r.id===roleId);
 if(!r)throw Error('Unknown catalog role');
 for(const prior of historicalCatalogs){
  const old=prior.roles.find(r=>r.id===roleId);
  if(old&&canonical(old)===canonical(r)&&canonical(scopeChain(catalog,r.scope))===canonical(scopeChain(prior,old.scope)))return digestOf(prior);
 }
 return digestOf(catalog);
}
export function catalogSupportsBoundary(digest,roleId){
 if(digest===catalogDigest)return true;
 const current=roleCatalog.roles.find(r=>r.id===roleId);if(!current)return false;
 return historicalCatalogs.some(prior=>{
  const old=prior.roles.find(r=>r.id===roleId);
  return digest===digestOf(prior)&&old&&canonical(old)===canonical(current)&&canonical(scopeChain(prior,old.scope))===canonical(scopeChain(roleCatalog,current.scope));
 });
}
export const boundaryKey = (b) =>
  "role-admin:v1:" +
  createHash("sha256")
    .update(canonical({ catalog: boundaryCatalogDigest(b.roleId), ...boundary(b) }))
    .digest("hex");
