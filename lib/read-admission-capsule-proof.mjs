// V2 accepts exactly its original capsule and revocation kinds/domains.
import {readAdmissionCapsuleRecipe,readAdmissionRevocationRecipe} from './read-admission-capsule.mjs';
import {fail} from './policy.mjs';
import {verifyRecordedNativeMessageExecution} from './recorded-native-message-proof.mjs';
export {RECORDED_MESSAGE_MODE,RECORDED_MESSAGE_REVIEW,recordedSafeMessageHash} from './recorded-native-message-proof.mjs';
export async function verifyRecordedCapsuleExecution(proposal,txHash,deps={}) {
 return verifyRecordedNativeMessageExecution(proposal,txHash,{...deps,validateProposal:(proposal,rootDigest,now)=>{
  const p=proposal?.payload;
  if(!p||!['read-admission-capsule','read-admission-capsule-revocation'].includes(p.kind))throw fail('Distinct capsule proposal required',409);
  const recipe=p.kind==='read-admission-capsule'?readAdmissionCapsuleRecipe({capsule:p.document,expectedHead:p.expectedHead},{now}):
   readAdmissionRevocationRecipe({revocation:p.document,expectedHead:p.expectedHead},{now});
  if(proposal.message!==recipe.message||proposal.digest!==recipe.digest||
   (p.kind==='read-admission-capsule'&&p.document.chain.rootConfigurationDigest!==rootDigest))throw fail('Stored capsule message does not match',409);
 }});
}
