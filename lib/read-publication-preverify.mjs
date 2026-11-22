// Actual typed native proof only; no injected receipt/proof callback.
import {verifyRecordedCapsuleExecution} from './read-admission-capsule-proof.mjs';
import {verifyLegacyEmailDeliveryExecution} from './legacy-email-delivery-proof.mjs';
export async function preverifyReadPublication(proposal,transactionHash,deps) {
 const verify=proposal.payload.kind.startsWith('read-admission-')?verifyRecordedCapsuleExecution:verifyLegacyEmailDeliveryExecution;
 const proof=await verify(proposal,transactionHash,deps);
 return {proof,scope:deps.operationScope};
}
export async function verifyAndFreezeReadPublication({command,outbox,deps,authenticationProofDigest}) {
 let verifiedExecution;
 try{verifiedExecution=await preverifyReadPublication(command.proposal,command.transactionHash,deps);}catch(e){
  throw Object.assign(Error('Execution could not be verified before reservation'),{status:[400,403,409].includes(e.status)?e.status:503,code:'execution-unverified-unreserved'});
 }
 const frozen=await outbox.freeze(command,{authenticationProofDigest,verifiedExecution});
 return {frozen,verifiedExecution};
}
