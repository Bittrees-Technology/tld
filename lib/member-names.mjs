import {ethereumClient} from './live.mjs';
import {getAddress} from 'viem';
const cache=new Map();
export async function verifiedEthName(address,client=ethereumClient()){
 const name=await client.getEnsName({address:getAddress(address)});
 if(!name?.endsWith('.eth'))return null;
 const resolved=await client.getEnsAddress({name});
 return resolved?.toLowerCase()===address.toLowerCase()?name:null;
}
export async function memberNames(addresses){
 const result={};let cursor=0;
 await Promise.all(Array.from({length:Math.min(4,addresses.length)},async()=>{
  while(cursor<addresses.length){
   const address=addresses[cursor++].toLowerCase();let entry=cache.get(address);
   if(!entry||Date.now()-entry.at>300000){
    entry={at:Date.now(),promise:verifiedEthName(address)};cache.set(address,entry);
    if(cache.size>1000)cache.delete(cache.keys().next().value);
   }
   try{result[address]=await entry.promise}catch{cache.delete(address)}
  }
 }));
 return result;
}
