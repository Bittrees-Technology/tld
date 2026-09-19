import {hashMessage,parseAbi} from 'viem';
import {ethereumClient} from './live.mjs';
export const erc1271Abi=parseAbi(['function isValidSignature(bytes32 hash,bytes signature) view returns(bytes4)']);
export async function verifyWalletMessage({address,message,signature,blockNumber},client=ethereumClient()){
 try{if(await client.readContract({address,abi:erc1271Abi,functionName:'isValidSignature',args:[hashMessage(message),signature],...(blockNumber?{blockNumber}:{})})==='0x1626ba7e')return true;}catch{}
 if(signature==='0x')return false;
 return client.verifyMessage({address,message,signature,...(blockNumber?{blockNumber}:{})});
}
