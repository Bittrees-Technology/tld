import {consumeRecordedNativeProof} from './recorded-native-message-proof.mjs';
// Dormant V2 orchestration, including genuine initial watch bootstrap.
import {canonical} from '../shared/signed-action.mjs';
import {ROOT} from './policy.mjs';
import {readEns} from './live.mjs';
import {createRecordedProofOperation} from './recorded-proof-operation.mjs';
import {createReadAdmissionPublicationStore} from './read-admission-capsule-store.mjs';
import {activateReadAdmissionCapsule,READ_CAPSULE_KIND,READ_CAPSULE_REVOCATION_KIND} from './read-admission-capsule.mjs';
import {verifyRecordedCapsuleExecution} from './read-admission-capsule-proof.mjs';
export async function activateReadAdmissionOperation({db,proposal,transactionHash,transport,collectDependencies,collectRootDependencies,
 collectBootstrap,initializeBootstrap,verifiedExecution,initialDependency,observedAt:originalObservation,publicationCommand,readNativeEntry,readRootConfiguration,policy,rootReview,now=Date.now}={}) {
 const p=structuredClone(proposal),negative=p?.payload?.kind===READ_CAPSULE_REVOCATION_KIND;
 if(![READ_CAPSULE_KIND,READ_CAPSULE_REVOCATION_KIND].includes(p?.payload?.kind))throw Error('Distinct V2 operation required');
 const op=createRecordedProofOperation(transport),observedAt=originalObservation??now();let witness=initialDependency??null,retainedProof=null;
 const collect=async()=>{
  const value=await(negative?collectRootDependencies:collectDependencies)({transport:op,now:observedAt});
  op.assertHealthy();if(value.checkedAt!==observedAt)throw Error('Dependency observation time changed');return value;
 };
 const store=createReadAdmissionPublicationStore({db,readNativeEntry,publicationCommand,readDependencies:async()=>witness??(witness=await collect()),readRootDependencies:async()=>witness??(witness=await collect()),now});
 const verify=async(candidate,hash)=>verifiedExecution?consumeRecordedNativeProof(verifiedExecution,candidate,hash,{chain:witness,now}):verifyRecordedCapsuleExecution(candidate,hash,{client:op.client,readRootConfiguration,
  expectedRootConfigurationDigest:negative?witness.chain.rootConfigurationDigest:p.payload.document.chain.rootConfigurationDigest,now,
  verifyRoot:async()=>{const ens=await readEns('bittrees.eth',{client:op.client});if(ens.resolution.address?.toLowerCase()!==ROOT)throw Error('Controller ENS record changed');}});
 try {
  const receipt=await store.reconcile(p,transactionHash);if(receipt)return receipt;
  const rows=await db.query('SELECT revision,digest,generation,status FROM public.roles_read_capsule_head WHERE singleton=true');
  const head=rows.rows?.[0];if(!head)throw Error('V2 head unavailable');
  if(!negative&&Number(head.revision)===0&&head.digest===null&&Number(head.generation)===0&&head.status==='empty') {
   if(typeof collectBootstrap!=='function'||typeof initializeBootstrap!=='function')throw Error('Genuine initial observation is not configured');
   // The Root collector calls this actual typed verifier, then seals its genuine
   // canonical observation. No browser proof or mutable healthy flag is accepted.
   const observation=await collectBootstrap({transport:op,capsule:p.payload.document,policy,rootReview,proposal:p,transactionHash,
    verifyExecution:async(candidate,hash)=>{
     if(canonical(candidate)!==canonical(p)||hash!==transactionHash)throw Error('Bootstrap proposal changed');
     retainedProof=await verify(candidate,hash);return retainedProof;
    },now:()=>observedAt});
   op.assertHealthy();await initializeBootstrap(db,observation);witness=observation.dependency;
  }
  return await activateReadAdmissionCapsule(p,transactionHash,{...store,verifyExecution:async(candidate,hash)=>{
   if(retainedProof)return verifiedExecution?consumeRecordedNativeProof(verifiedExecution,candidate,hash,{chain:witness,now}):retainedProof;
   const proof=await verify(candidate,hash);witness=await collect();return proof;
  }},{now});
 }finally{op.close();}
}
