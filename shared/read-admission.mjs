// Separate, default-off read assurance. Never a legacy ecosystem/Admin token.
import {canonical} from './signed-action.mjs';
import {createHash} from 'node:crypto';
import {verifyEcosystemSignature} from './ecosystem-authority.mjs';
export const READ_ADMISSION_ENDPOINT='https://roles.bittrees.org/api/authority/read-admission';
export const READ_ADMISSION_CAPABILITIES=Object.freeze(['insights.dashboard.read','insights.analytics.read']);
export const READ_ADMISSION_RESOURCE='insights:current-nonarchived-products:analytics';
export const READ_RECONCILE_MS=900000;
export const READ_EVENT_HEALTH_MS=90000;
export const READ_ENVELOPE_MS=5000;
const ownKeys=(value,names)=>value&&typeof value==='object'&&!Array.isArray(value)&&
 Object.keys(value).length===names.length&&names.every(k=>Object.hasOwn(value,k));
const digest=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const wallet=v=>typeof v==='string'&&/^0x[a-f0-9]{40}$/.test(v);
const opaque=v=>typeof v==='string'&&/^subject:[a-f0-9]{64}$/.test(v);
const stamp=v=>Number.isSafeInteger(v)&&v>=0;
const block=v=>typeof v==='string'&&/^(0|[1-9][0-9]{0,19})$/.test(v);
const hash=v=>typeof v==='string'&&/^0x[a-f0-9]{64}$/.test(v);
const email=v=>typeof v==='string'&&v.length<=254&&v===v.trim().toLowerCase()&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
function validRequest(r){
 if(!ownKeys(r,['version','kind','purpose','project','source','audience','subjects','authenticatedWallet','verifiedEmails','issuedAt','requestId'])||
    r.version!==1||r.kind!=='read-admission'||!['admission','read'].includes(r.purpose)||r.project!=='insights'||r.source!=='insights.bittrees.org'||
    r.audience!==READ_ADMISSION_ENDPOINT||!Array.isArray(r.subjects)||r.subjects.length!==1||
    !(wallet(r.subjects[0])||opaque(r.subjects[0]))||!Array.isArray(r.verifiedEmails)||r.verifiedEmails.length>1||
    !stamp(r.issuedAt)||typeof r.requestId!=='string'||!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(r.requestId))return false;
 if(r.authenticatedWallet!==null)return wallet(r.authenticatedWallet)&&r.subjects[0]===r.authenticatedWallet&&r.verifiedEmails.length===0;
 const e=r.verifiedEmails[0];return r.verifiedEmails.length===1&&ownKeys(e,['subject','email'])&&opaque(e.subject)&&e.subject===r.subjects[0]&&email(e.email);
}
function validDecision(d){
 if(!ownKeys(d,['version','kind','issuer','audience','request','admitted','capabilities','resource','assurance','checkedAt','expiresAt','requiresFreshMutation'])||
    d.version!==1||d.kind!=='read-admission'||d.issuer!=='https://roles.bittrees.org'||d.audience!=='insights.bittrees.org'||
    !validRequest(d.request)||typeof d.admitted!=='boolean'||!Array.isArray(d.capabilities)||d.capabilities.length>2||
    !d.capabilities.every(c=>READ_ADMISSION_CAPABILITIES.includes(c))||d.resource!==READ_ADMISSION_RESOURCE||
    !stamp(d.checkedAt)||!stamp(d.expiresAt)||d.requiresFreshMutation!==true)return false;
 const a=d.assurance;
 return ownKeys(a,['authoritySource','capsuleDigest','controllerDigest','watchDigest','subjectDigest','identityBindingDigest','walletSampleDigest','requestContextDigest','generation',
  'verifiedAt','fullReconcileUntil','lastEventPollAt','watchHealthUntil','hardNotAfter','latestBlock','latestBlockHash','finalizedBlock','finalizedBlockHash'])&&
  a.authoritySource==='root-safe-read-capsule'&&['capsuleDigest','controllerDigest','watchDigest','subjectDigest','identityBindingDigest','walletSampleDigest','requestContextDigest'].every(k=>digest(a[k]))&&
  Number.isSafeInteger(a.generation)&&a.generation>0&&['verifiedAt','fullReconcileUntil','lastEventPollAt','watchHealthUntil','hardNotAfter'].every(k=>stamp(a[k]))&&
  block(a.latestBlock)&&block(a.finalizedBlock)&&hash(a.latestBlockHash)&&hash(a.finalizedBlockHash);
}
export const readAdmissionRequestMessage=r=>'Bittrees read admission request v1\n'+canonical(r);
export const readAdmissionDecisionMessage=d=>'Bittrees read admission decision v1\n'+canonical(d);
export const readAdmissionCapsuleMessage=d=>'Bittrees root Safe read admission capsule v1\n'+canonical(d);
export const readAdmissionSubjectDigest=r=>createHash('sha256').update(canonical({version:1,project:r.project,source:r.source,
 audience:r.audience,purpose:r.purpose,subjects:r.subjects,authenticatedWallet:r.authenticatedWallet,verifiedEmails:r.verifiedEmails})).digest('hex');
export const readAdmissionContextDigest=({subjectDigest,identityBindingDigest,capsuleDigest})=>createHash('sha256')
 .update(canonical({subjectDigest,identityBindingDigest,capsuleDigest})).digest('hex');
export function parseReadAdmissionRequest(input,now=Date.now()){
 if(!validRequest(input)||Math.abs(now-input.issuedAt)>15000)throw Error('Read admission request rejected');return input;
}
export function verifyReadAdmissionEnvelope(envelope,request,pem,now=Date.now()){
 const r=parseReadAdmissionRequest(request,now),d=envelope?.decision;
 if(!validDecision(d))throw Error('Read admission decision rejected');const a=d.assurance;
 if(canonical(d.request)!==canonical(r)||a.subjectDigest!==readAdmissionSubjectDigest(r)||a.requestContextDigest!==readAdmissionContextDigest(a)||!verifyEcosystemSignature(readAdmissionDecisionMessage(d),envelope.signature,pem)||
    d.checkedAt>now+1000||d.checkedAt<r.issuedAt-1000||d.expiresAt<=now||d.expiresAt<=d.checkedAt||d.expiresAt-d.checkedAt>READ_ENVELOPE_MS||
    a.verifiedAt>d.checkedAt||a.fullReconcileUntil<=a.verifiedAt||a.fullReconcileUntil>a.verifiedAt+READ_RECONCILE_MS||a.fullReconcileUntil<=now||
    a.lastEventPollAt>now+1000||a.watchHealthUntil<=a.lastEventPollAt||a.watchHealthUntil>a.lastEventPollAt+READ_EVENT_HEALTH_MS||a.watchHealthUntil<=now||
    a.hardNotAfter<=now||d.expiresAt>Math.min(a.fullReconcileUntil,a.watchHealthUntil,a.hardNotAfter)||
    BigInt(a.finalizedBlock)>BigInt(a.latestBlock)||new Set(d.capabilities).size!==d.capabilities.length||
    (!d.admitted&&d.capabilities.length)||d.admitted&&d.capabilities.length!==READ_ADMISSION_CAPABILITIES.length)
  throw Error('Read admission evidence rejected');
 return d;
}
