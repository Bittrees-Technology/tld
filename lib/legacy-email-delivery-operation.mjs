import {consumeRecordedNativeProof} from './recorded-native-message-proof.mjs';
// Dormant positive publication orchestration. Trusted server adapters only.
// Reconcile before any RPC; otherwise use ONE bounded source for the operation.
import {createRecordedProofOperation} from './recorded-proof-operation.mjs';
import {createLegacyEmailDeliveryStore} from './legacy-email-delivery-store.mjs';
import {activateLegacyEmailDelivery,EMAIL_DELIVERY_KIND} from './legacy-email-delivery-lifecycle.mjs';
import {verifyLegacyEmailDeliveryExecution} from './legacy-email-delivery-proof.mjs';
import {readEns} from './live.mjs';
import {ROOT} from './policy.mjs';
export async function activateLegacyEmailDeliveryOperation({db,proposal,transactionHash,transport,collectDependencies,verifiedExecution,initialDependency,observedAt:originalObservation,publicationCommand,readNativeEntry,readRootConfiguration,now=Date.now}={}) {
 if(proposal?.payload?.kind!==EMAIL_DELIVERY_KIND||typeof collectDependencies!=='function'||typeof readRootConfiguration!=='function')throw Error('Distinct positive delivery operation required');
 const op=createRecordedProofOperation(transport),observedAt=originalObservation??now();let witness=initialDependency??null;
 const collect=async()=>{
  op.assertHealthy();
  // One conservative original observation time for the bounded proof operation.
  // Collectors obtain fresh heads on EACH phase and never re-date the witness.
  const value=await collectDependencies({transport:op,now:observedAt});op.assertHealthy();
  if(value.checkedAt!==observedAt)throw Error('Dependency observation time changed');
  return value;
 };
 const store=createLegacyEmailDeliveryStore({db,readNativeEntry,publicationCommand,readDependencies:async()=>witness??(witness=await collect()),now});
 try {
  return await activateLegacyEmailDelivery(proposal,transactionHash,{...store,verifyExecution:async(p,hash)=>{
   const proof=verifiedExecution?consumeRecordedNativeProof(verifiedExecution,p,hash,{chain:witness,now}):await verifyLegacyEmailDeliveryExecution(p,hash,{client:op.client,readRootConfiguration,
    expectedRootConfigurationDigest:witness.chain.rootConfigurationDigest,now,
    verifyRoot:async()=>{const ens=await readEns('bittrees.eth',{client:op.client});if(ens.resolution.address?.toLowerCase()!==ROOT)throw Error('Controller ENS record changed');}});
   witness=await collect();
   // Final store CAS reuses this exact actual post-proof observation, checks its
   // original deadline at DB clock, and independently locks/checks all DB rows.
   return proof;
  }},{now});
 }finally{op.close();}
}
