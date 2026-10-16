import {AsyncLocalStorage} from 'node:async_hooks';
import {createPublicClient,http,defineChain} from 'viem';
import {networkFor} from './networks.mjs';
const context=new AsyncLocalStorage(),clients=new Map();
export const safeNetwork=()=>context.getStore()||networkFor(1);
export const withSafeNetwork=(chainId,run)=>context.run(networkFor(chainId),run);
export const networkRpc=(id=safeNetwork().id)=>{const n=networkFor(id);return process.env[n.env]||n.rpc};
export const networkService=(id=safeNetwork().id)=>`https://api.safe.global/tx-service/${networkFor(id).short}`;
export function networkClient(id=safeNetwork().id){
 const n=networkFor(id),rpc=networkRpc(id),key=id+':'+rpc;
 if(!clients.has(key))clients.set(key,createPublicClient({chain:defineChain({id:n.id,name:n.name,nativeCurrency:{name:'Ether',symbol:'ETH',decimals:18},rpcUrls:{default:{http:[rpc]}},testnet:n.testnet}),ccipRead:false,transport:http(rpc,{timeout:8000,retryCount:0,batch:{wait:10,batchSize:50}})}));
 return clients.get(key);
}
