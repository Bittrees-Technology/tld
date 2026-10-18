import {createHash} from 'node:crypto';
import {z} from 'zod';
import {canonical} from './signed-action.mjs';
import {permissionSchema,MCP_AUDIENCE} from './mcp-authority.mjs';
export const digestSchema=z.string().regex(/^[a-f0-9]{64}$/);
export const agentSchema=z.string().regex(/^agent:[a-f0-9-]{36}$/).refine(v=>z.uuid().safeParse(v.slice(6)).success);
export const canonicalDigest=v=>createHash('sha256').update(canonical(v)).digest('hex');
export const runtimeEnrollmentSchema=z.object({version:z.literal(1),audience:z.literal(MCP_AUDIENCE),profileId:z.uuid(),principal:agentSchema,publicKey:z.string().max(300),authorityId:z.uuid(),deviceId:z.uuid(),sourceWorkspace:z.uuid(),issuedAt:z.int(),nonce:z.uuid()}).strict();
export const runtimeEnrollmentMessage=r=>'Bittrees local AI enrollment v1\n'+canonical(r);
// AI signs only after looking up its owner-approved device and verifying this key's proof.
export const runtimeAttestationSchema=z.object({version:z.literal(1),issuer:z.literal('https://ai.bittrees.org'),audience:z.literal('https://roles.bittrees.org'),purpose:z.enum(['enroll','activate','decision']),requestDigest:digestSchema,authorityId:z.uuid(),deviceId:z.uuid(),ownerWallet:z.string().regex(/^0x[a-f0-9]{40}$/),principal:agentSchema,credentialId:digestSchema,sourceWorkspace:z.uuid(),issuedAt:z.int(),expiresAt:z.int(),nonce:z.uuid()}).strict();
export const runtimeAttestationMessage=r=>'Bittrees AI registered device attestation v1\n'+canonical(r);
export const leaseSchema=z.object({id:z.uuid(),principal:agentSchema,credentialId:digestSchema,ownerProfileId:z.uuid(),runtimeBindingDigest:digestSchema,durationSeconds:z.int().min(1).max(3600),activateBefore:z.iso.datetime(),permissions:z.array(permissionSchema).min(1).max(64)}).strict().superRefine((v,c)=>{if(new Set(v.permissions.map(canonical)).size!==v.permissions.length)c.addIssue({code:'custom',message:'Duplicate lease permissions'});});
export const leaseActivationSchema=z.object({version:z.literal(1),audience:z.literal('https://roles.bittrees.org'),leaseId:z.uuid(),policyDigest:digestSchema,principal:agentSchema,credentialId:digestSchema,runtimeBindingDigest:digestSchema,issuedAt:z.int(),nonce:z.uuid()}).strict();
export const leaseActivationMessage=r=>'Bittrees MCP lease activation v1\n'+canonical(r);
export function runtimeBinding(r,ownerWallet,credentialId){return {version:1,ownerProfileId:r.profileId,ownerWallet,authorityId:r.authorityId,deviceId:r.deviceId,principal:r.principal,credentialId,sourceWorkspace:r.sourceWorkspace,tenant:'roles:'+r.profileId,workspace:'crm:'+r.sourceWorkspace};}
