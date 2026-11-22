// One proof operation, one already bounded source. No provider, fallback or poll.
import {createPublicClient,custom} from 'viem';
import {mainnet} from 'viem/chains';
import {canonical} from '../shared/signed-action.mjs';
export function createRecordedProofOperation(transport,{maxEntries=512,maxBytes=2097152}={}) {
 if(typeof transport?.client?.request!=='function'||typeof transport.assertHealthy!=='function'||
  !Number.isInteger(maxEntries)||maxEntries<1||maxEntries>512||!Number.isInteger(maxBytes)||maxBytes<1||maxBytes>2097152)throw Error('Bounded proof transport required');
 const anchors=new Map(),cache=new Map();let bytes=0,hits=0,closed=false;
 const healthy=()=>{if(closed)throw Error('Proof operation closed');transport.assertHealthy();};
 const raw=args=>transport.client.request(args,{retryCount:0});
 const request=async args=>{
  healthy();
  // Every head, canonical block check, receipt, transaction and log stays fresh.
  if(args.method==='eth_getBlockByNumber') {
   let value;
   try{value=await raw(args);healthy();}catch(error){cache.clear();anchors.clear();bytes=0;throw error;}
   if(value&&/^0x[0-9a-f]+$/i.test(value.number??'')&&/^0x[a-f0-9]{64}$/i.test(value.hash??'')) {
    const number=BigInt(value.number).toString();
    if(anchors.get(number)!==value.hash.toLowerCase()) {
     // Clear entries at a changed block before the new hash can be used.
     for(const [key,item] of cache)if(item.block===number){bytes-=item.bytes;cache.delete(key);}
    }
    anchors.set(number,value.hash.toLowerCase());
   }else{cache.clear();anchors.clear();bytes=0;}
   return value;
  }
  const p=args.params;
  const index=args.method==='eth_getStorageAt'?2:1;
  const expected=args.method==='eth_getStorageAt'?3:2;
  const eligible=['eth_call','eth_getCode','eth_getStorageAt'].includes(args.method)&&Array.isArray(p)&&p.length===expected&&
   typeof p[index]==='string'&&/^0x(?:0|[1-9a-f][0-9a-f]*)$/i.test(p[index]);
  const callSafe=args.method!=='eth_call'||(p?.[0]&&typeof p[0]==='object'&&!Array.isArray(p[0])&&
   Object.keys(p[0]).every(key=>['to','from','data','input','value','gas','gasPrice','maxFeePerGas','maxPriorityFeePerGas'].includes(key)));
  const block=eligible&&callSafe?BigInt(p[index]).toString():null,hash=block&&anchors.get(block);
  if(!hash)return raw(args);
  // Raw RPC values are cached, so each caller still decodes with its own ABI.
  // Full call parameters are part of the key; no state override is reused.
  const normalized=p.map((value,i)=>typeof value==='string'&&value.startsWith('0x')?value.toLowerCase():
   i===0&&value&&typeof value==='object'?Object.fromEntries(Object.entries(value).map(([key,v])=>[key,typeof v==='string'&&v.startsWith('0x')?v.toLowerCase():v])):value);
  const key=canonical([1,hash,args.method,normalized]);
  if(cache.has(key)){hits++;const value=await cache.get(key).promise;healthy();return structuredClone(value);}
  if(cache.size>=maxEntries)throw Error('Proof immutable read capacity exceeded');
  const item={block,bytes:0,promise:null};
  item.promise=Promise.resolve().then(()=>raw(args)).then(value=>{
   healthy();const size=Buffer.byteLength(JSON.stringify(value));
   if(cache.get(key)===item) {
    if(bytes+size>maxBytes){cache.delete(key);throw Error('Proof immutable response capacity exceeded');}
    item.bytes=size;bytes+=size;
   }
   return structuredClone(value);
  }).catch(error=>{if(cache.get(key)===item){bytes-=item.bytes;cache.delete(key);}throw error;});
  cache.set(key,item);return structuredClone(await item.promise);
 };
 const client=createPublicClient({chain:mainnet,cacheTime:0,batch:{multicall:false},transport:custom({request},{retryCount:0})});
 return {...transport,client,assertHealthy:healthy,cacheUsage:()=>({hits,entries:cache.size,bytes}),
  clear(){cache.clear();anchors.clear();bytes=0;},
  close(){closed=true;cache.clear();anchors.clear();bytes=0;transport.close();}};
}
