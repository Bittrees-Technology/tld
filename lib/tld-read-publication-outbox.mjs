import {consumeRecordedNativeProof} from './recorded-native-message-proof.mjs';
// TLD-local durable freeze. No Roles tables, network calls or authority writes.
import {canonical} from '../shared/signed-action.mjs';
import {verifyReadPublicationReceipt} from './read-publication-receipt.mjs';
import {ROOT,fail} from './policy.mjs';
const conflict=()=>{throw fail('Publication identity differs from the frozen review. Reconcile the original operation.',409);};
export function createTldReadPublicationOutbox({db,parseCommand,commandDigest,now=Date.now}={}) {
 if(typeof db?.query!=='function'||typeof parseCommand!=='function'||typeof commandDigest!=='function')throw fail('Local publication storage unavailable',503);
 const load=async proposalId=>(await db.query('SELECT * FROM public.tld_read_publication_outbox WHERE proposal_id=$1::uuid',[proposalId])).rows[0]??null;
 async function freeze(input,{authenticationProofDigest,verifiedExecution}={}) {
  const command=parseCommand(input),digest=commandDigest(command),p=command.proposal;
  const prior=await load(p.id);
  if(prior){if(prior.command_digest!==digest||canonical(prior.command)!==canonical(command))conflict();return prior;}
  if(!/^[a-f0-9]{64}$/.test(authenticationProofDigest??'')||command.authentication.principal!==ROOT||Date.parse(command.authentication.authenticatedAt)>now()||Date.parse(command.authentication.authenticatedAt)<now()-300000)throw fail('Fresh native controller authentication required',403);
  consumeRecordedNativeProof(verifiedExecution,p,command.transactionHash,{now});
  const result=await db.query(`WITH proposal AS MATERIALIZED (
   SELECT * FROM public.tld_proposals WHERE id=$1::uuid FOR UPDATE
  ) INSERT INTO public.tld_read_publication_outbox(operation_id,proposal_id,fence,command_digest,command,authentication_proof_digest,frozen_at)
   SELECT $2::uuid,$1::uuid,$3,$4,$5::jsonb,$6,$7::timestamptz FROM proposal p
   WHERE p.status='prepared' AND p.actor=$8 AND p.payload=$9::jsonb AND p.message=$10 AND p.digest=$11
   AND p.safe_tx_hash=$12 AND p.transaction_data=$13::jsonb
   ON CONFLICT DO NOTHING RETURNING *`,[p.id,command.operationId,command.fence,digest,JSON.stringify(command),authenticationProofDigest,command.frozenAt,ROOT,
    JSON.stringify(p.payload),p.message,p.digest,p.safe_tx_hash,JSON.stringify(p.transaction_data)]);
  const row=result.rows[0]??await load(p.id);
  if(!row||row.command_digest!==digest||canonical(row.command)!==canonical(command))conflict();return row;
 }
 async function complete(input,receipt) {
  const command=parseCommand(input),digest=commandDigest(command),verified=verifyReadPublicationReceipt(receipt,command,{now:now()});
  const prior=await load(command.proposal.id);
  if(!prior||prior.command_digest!==digest||canonical(prior.command)!==canonical(command))conflict();
  if(prior.state==='applied'&&canonical(prior.receipt)!==canonical(verified))conflict();
  const result=await db.query('SELECT public.tld_read_finalize_publication($1::uuid,$2,$3::jsonb) AS operation_id',
   [command.operationId,digest,JSON.stringify(verified)]);
  if(result.rows[0]?.operation_id!==command.operationId)conflict();
  const row=await load(command.proposal.id);
  if(!row||row.state!=='applied'||canonical(row.receipt)!==canonical(verified))conflict();return row;
 }
 return {load,freeze,complete};
}
