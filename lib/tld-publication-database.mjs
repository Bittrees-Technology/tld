// Existing native TLD connection, feature queries only. Settings live in the
// SAME real HTTP transaction as the query; no global role/app setting changes.
export const TLD_PUBLICATION_QUERY_CONFIG="SELECT pg_catalog.set_config('statement_timeout','3s',true) AS statement_timeout,pg_catalog.set_config('lock_timeout','500ms',true) AS lock_timeout,pg_catalog.set_config('search_path','pg_catalog,public,pg_temp',true) AS search_path";
export function tldPublicationDatabase(sql) {
 if(typeof sql?.query!=='function'||typeof sql?.transaction!=='function')throw Error('Native transactional TLD handle required');
 return {query:async(text,params=[],{signal}={})=>{
  if(signal?.aborted)throw signal.reason??Error('TLD query cancelled');
  const results=await sql.transaction(tx=>[tx.query(TLD_PUBLICATION_QUERY_CONFIG),tx.query(text,params)],
   {isolationLevel:'ReadCommitted',arrayMode:false,fullResults:true,fetchOptions:{signal}});
  const result=results.at(-1);
  if(!Array.isArray(result?.rows))throw Error('Bounded TLD query result unavailable');
  return result;
 }};
}
