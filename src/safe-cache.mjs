// Display-only cache. Server authorization and transaction simulation stay live.
export function createSafeCache({now=Date.now,ttl=15000,maxAge=300000}={}){
 const entries=new Map();let generation=0;
 return {
  peek(key){const e=entries.get(key);return e?.value&&now()-e.at<maxAge?e.value:null},
  updatedAt(key){return entries.get(key)?.at??null},
  clear(){generation++;entries.clear()},
  async read(key,fetcher,{force=false}={}){
   let e=entries.get(key);
   if(e?.pending)return e.pending;
   if(!force&&e?.value&&now()-e.at<ttl)return e.value;
   if(!e){e={};entries.set(key,e)}
   const version=generation;
   e.pending=Promise.resolve().then(fetcher).then(value=>{
    if(version===generation){e.value=value;e.at=now()}
    return value;
   }).finally(()=>{e.pending=null});
   // Keep the cache bounded when paging through history.
   if(entries.size>40)entries.delete(entries.keys().next().value);
   return e.pending;
  }
 }
}
export const safeDataKey=(safe,view,offset,chainId=1)=>`${chainId}:${safe}:${view==='history'?'history':'pending'}:${view==='history'||view==='pending'?offset:0}`;
export function transactionStatus(tx,threshold){
 if(tx.isExecuted)return tx.isSuccessful?'Executed on-chain':'Execution failed';
 return (tx.confirmations?.length||0)>=threshold?'Ready to execute — not yet sent to the network':'Awaiting signatures — not executed';
}
