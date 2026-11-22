// Dormant capsule schema synchronized with the Roles working contract; no runtime imports.
import {z} from 'zod';
import {createHash} from 'node:crypto';
import {canonical} from '../shared/signed-action.mjs';
import {NO_POLICY_EXPIRY,policyDeadline} from '../shared/policy-expiry.mjs';
import {READ_ADMISSION_CAPABILITIES,READ_ADMISSION_RESOURCE,READ_RECONCILE_MS,READ_EVENT_HEALTH_MS,READ_ENVELOPE_MS,readAdmissionSubjectDigest,readAdmissionContextDigest,parseReadAdmissionRequest} from '../shared/read-admission.mjs';
const digest=z.string().regex(/^[a-f0-9]{64}$/),address=z.string().regex(/^0x[a-f0-9]{40}$/),uint=z.string().regex(/^\d{1,20}$/);
export const readAdmissionCapsuleSchema=z.object({
 version:z.literal(1),kind:z.literal('bittrees.read-admission.capsule'),revision:z.int().positive(),previousDigest:digest.nullable(),
 issuedAt:z.iso.datetime(),expiresAt:z.iso.datetime().default(NO_POLICY_EXPIRY),nonce:digest,
 controller:z.object({revision:z.int().positive(),digest,expiresAt:z.iso.datetime()}).strict(),
 chain:z.object({chainId:z.literal(1),registry:address,deploymentDigest:digest,registryPolicyDigest:digest,registryPolicyEpoch:uint,
  root:address,rootConfigurationDigest:digest}).strict(),
 watch:z.object({version:z.literal(1),digest,mode:z.literal('address-wide-invalidation'),fullReconcileMs:z.literal(READ_RECONCILE_MS),maxEventLagMs:z.literal(READ_EVENT_HEALTH_MS)}).strict(),
 consumer:z.object({project:z.literal('insights'),audience:z.literal('insights.bittrees.org'),sourceKeyDigest:digest,
  emailCodeEligibility:z.enum(['disabled','verified-profile-candidate-only-v1']),purposes:z.tuple([z.literal('admission'),z.literal('read')]),
  capabilities:z.tuple([z.literal(READ_ADMISSION_CAPABILITIES[0]),z.literal(READ_ADMISSION_CAPABILITIES[1])]),resource:z.literal(READ_ADMISSION_RESOURCE),
  eligibility:z.literal('registry-project-admin-or-superadmin-v1')}).strict(),
 aliasAdmission:z.enum(['disabled','verified-profile-read-only']),mutationAuthority:z.literal('fresh-existing-proof-only'),
 grantsWalletAuthority:z.literal(false),grantsSigningAuthority:z.literal(false),rollback:z.literal('monotonic-root-approved-revisions-only'),
}).strict();
export const readAdmissionDigest=value=>createHash('sha256').update(canonical(value)).digest('hex');
const ensure=(ok,message='Read admission evidence unavailable')=>{if(!ok)throw Object.assign(Error(message),{status:503});};
export function parseReadAdmissionCapsule(input,now=Date.now()){
 const c=readAdmissionCapsuleSchema.parse(input);
 ensure(c.chain.registryPolicyDigest===c.controller.digest);
 ensure(/^[1-9][0-9]*$/.test(c.chain.registryPolicyEpoch)&&BigInt(c.chain.registryPolicyEpoch)<=18446744073709551615n);
 ensure(Date.parse(c.issuedAt)<=now+30000&&policyDeadline(c.expiresAt)>now&&policyDeadline(c.expiresAt)<=policyDeadline(c.controller.expiresAt));
 return c;
}
