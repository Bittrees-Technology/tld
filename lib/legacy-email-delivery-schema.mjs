// Exact pure Roles policy schema/message parser; no runtime/evaluator.
import {z} from 'zod';
import {canonical} from '../shared/signed-action.mjs';
import {NO_POLICY_EXPIRY,policyDeadline} from '../shared/policy-expiry.mjs';
const digest=z.string().regex(/^[a-f0-9]{64}$/),stamp=z.iso.datetime();
export const LEGACY_EMAIL_DELIVERY_KIND='bittrees.legacy-email-delivery.policy';
export const LEGACY_EMAIL_READ_LANE='fresh-existing-central-email-v1';
export const legacyEmailDeliveryPolicySchema=z.object({
 version:z.literal(1),kind:z.literal(LEGACY_EMAIL_DELIVERY_KIND),revision:z.int().positive(),previousDigest:digest.nullable(),
 issuedAt:stamp,expiresAt:stamp.default(NO_POLICY_EXPIRY),nonce:digest,
 controller:z.object({revision:z.int().positive(),digest,expiresAt:stamp}).strict(),
 root:z.object({chainId:z.literal(1),address:z.literal('0x1b6c450fadb7c77191f152473fc2f79dc515fa77'),configurationDigest:digest}).strict(),
 dependency:z.object({readCapsuleDigest:digest,watchDigest:digest,maxWatchAgeMs:z.literal(90000)}).strict(),
 source:z.object({project:z.literal('insights'),host:z.literal('insights.bittrees.org'),keyDigest:digest}).strict(),
 predicate:z.literal('current-nonmapped-central-email-code-only-v1'),
 scope:z.literal('ecosystem.insights'),resource:z.literal('project:insights'),
 existingActions:z.tuple([z.literal('project.admin'),z.literal('role.administrator')]),
 candidateProtocol:z.literal('bittrees-email-code-candidate-v1'),
 observationMaxAgeMs:z.literal(5000),requiresEmailProof:z.literal(true),
 postProofEmailLane:z.literal(LEGACY_EMAIL_READ_LANE),
 grantsAuthority:z.literal(false),grantsWalletAuthority:z.literal(false),grantsSigningAuthority:z.literal(false),
 mutations:z.literal('fresh-existing-proof-only'),rollback:z.literal('monotonic-root-approved-revisions-only'),
}).strict();
const ensure=ok=>{if(!ok)throw Object.assign(Error('Legacy email delivery evidence unavailable'),{status:503});};
export const legacyEmailDeliveryMessage=doc=>'Bittrees legacy email delivery approval v1\n'+canonical(doc);
export function parseLegacyEmailDeliveryPolicy(input,now=Date.now()){
 const p=legacyEmailDeliveryPolicySchema.parse(input);
 ensure(Date.parse(p.issuedAt)<=now+1000&&policyDeadline(p.expiresAt)>now&&
  policyDeadline(p.expiresAt)<=policyDeadline(p.controller.expiresAt));return p;
}
