import {z} from 'zod';
import {getAddress,encodeFunctionData,parseAbi} from 'viem';
const call=z.object({
 to:z.string().regex(/^0x[0-9a-fA-F]{40}$/).transform(v=>getAddress(v.toLowerCase())),
 value:z.string().regex(/^(0|[1-9][0-9]{0,77})$/).refine(v=>BigInt(v)<2n**256n),
 data:z.string().regex(/^0x(?:[0-9a-fA-F]{2})*$/).max(62000),
 operation:z.literal(0).optional(),
 name:z.string().min(1).max(160).optional(),
}).strict();
export function parseBatch(input){
 const calls=z.array(call).min(2).max(100).parse(input);
 // Leave room for the MultiSend encoding in the existing transaction limit.
 if(calls.reduce((n,c)=>n+(c.data.length-2)/2+85,0)>31000)throw Error('Combined contract data is too large');
 return calls.map(c=>({...c,operation:0}));
}
export async function buildCallBatch(kit,input,nonce){
 const calls=parseBatch(input);
 const tx=await kit.createTransaction({transactions:calls.map(({name,...c})=>c),onlyCalls:true,options:{nonce}});
 return {tx,calls};
}
const simulationAbi=parseAbi(['function simulateAndRevert(address,bytes)']);
export async function simulateCallBatch(client,safe,transaction){
 try{await client.call({to:safe,gas:16700000n,data:encodeFunctionData({abi:simulationAbi,functionName:'simulateAndRevert',args:[transaction.to,transaction.data]})});}
 catch(error){
  for(let e=error,i=0;e&&i<12;e=e.cause,i++){
   const d=typeof e.data==='string'?e.data:e.data?.data;
   if(typeof d==='string'&&/^0x[0-9a-f]{128}$/i.test(d)&&BigInt('0x'+d.slice(2,66))===1n&&BigInt('0x'+d.slice(66))===0n)return {passed:true,readOnly:true};
  }
  throw Object.assign(Error('Batch simulation failed or could not be verified. No proposal was signed.'),{status:409});
 }
 throw Object.assign(Error('Batch simulation proof was missing'),{status:409});
}
