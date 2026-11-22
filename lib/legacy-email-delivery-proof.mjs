// Separate supplemental purpose wrapper; V2 cannot approve this kind.
import {legacyEmailDeliveryStoredRecipe,EMAIL_DELIVERY_KIND,EMAIL_DELIVERY_REVOCATION_KIND} from './legacy-email-delivery-lifecycle.mjs';
import {verifyRecordedNativeMessageExecution} from './recorded-native-message-proof.mjs';
import {fail} from './policy.mjs';
export function verifyLegacyEmailDeliveryExecution(proposal,txHash,deps={}) {
 return verifyRecordedNativeMessageExecution(proposal,txHash,{...deps,validateProposal:(p,rootDigest,now)=>{
  if(![EMAIL_DELIVERY_KIND,EMAIL_DELIVERY_REVOCATION_KIND].includes(p?.payload?.kind))throw fail('Distinct email-delivery proposal required',409);
  const recipe=legacyEmailDeliveryStoredRecipe(p,now);
  if(recipe.kind===EMAIL_DELIVERY_KIND&&recipe.document.root.configurationDigest!==rootDigest)throw fail('Supplement root changed',409);
 }});
}
