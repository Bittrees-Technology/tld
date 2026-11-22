import {ROOT} from '../lib/policy.mjs';
import {registerReadPublicationIntent} from '../lib/read-publication-contract.mjs';
export const nativeFixtureEntry=async()=>({principal:ROOT,checkedAt:Date.now(),expiresAt:Date.now()+5000});
export async function registerFixtureIntent(db,proposal,transactionHash) {
 const h=(await db.query('SELECT revision,digest FROM public.roles_authority_head WHERE singleton=true')).rows[0],at=new Date().toISOString();
 const command={version:1,kind:'roles-read-publication-command',source:'bittrees-tld.vercel.app',target:'roles-read-publication-intents-v1',
  operationId:proposal.id,fence:1,frozenAt:at,authentication:{principal:ROOT,authenticatedAt:at},controller:{revision:Number(h.revision),digest:h.digest},transactionHash,
  proposal:Object.fromEntries(['id','payload','message','digest','safe_tx_hash','transaction_data'].map(k=>[k,proposal[k]]))};
 await registerReadPublicationIntent(db,command);return command;
}
