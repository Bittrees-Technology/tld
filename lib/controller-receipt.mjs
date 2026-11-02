import {createPublicClient,http} from 'viem';
import {mainnet} from 'viem/chains';
import {fail} from './policy.mjs';
let history;
const publicHistory=()=>history??=createPublicClient({chain:mainnet,ccipRead:false,transport:http('https://eth.blockscout.com/api/eth-rpc',{timeout:5000,retryCount:0})});
// Some RPC receipt indexes omit older transactions that remain in canonical
// blocks. This bounded, accountless read does not replace finality, canonical
// block, Safe execution-event or exact-message checks in verifyExecution.
export async function controllerReceipt(hash,client,{fallback=publicHistory()}={}){
 if(!/^0x[a-f0-9]{64}$/i.test(hash||''))throw fail('Ethereum execution transaction hash required');
 let receipt;
 try{receipt=await client.getTransactionReceipt({hash});}catch{}
 if(!receipt){try{receipt=await fallback.getTransactionReceipt({hash});}catch{}}
 if(!receipt)throw Object.assign(fail('The controller execution receipt is temporarily unavailable. Check the transaction hash and retry; no policy was changed.',503),{code:'CONTROLLER_RECEIPT_UNAVAILABLE'});
 if(receipt.transactionHash?.toLowerCase()!==hash.toLowerCase())throw fail('Controller execution receipt does not match the requested transaction',409);
 return receipt;
}
