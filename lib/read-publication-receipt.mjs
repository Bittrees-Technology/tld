import {canonical} from '../shared/signed-action.mjs';
import {parseReadPublicationReceipt} from './read-publication-contract.mjs';
export function verifyReadPublicationReceipt(input,command,{proof,now=Date.now()}={}) {
 const r=parseReadPublicationReceipt(input,command);
 if(Date.parse(r.committedAt)>now+1000||(proof&&canonical(r.proof)!==canonical(proof)))throw Error('Publication receipt differs from its verified proof');
 return r;
}
