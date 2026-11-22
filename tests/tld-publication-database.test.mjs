import test from 'node:test';
import assert from 'node:assert/strict';
import {neon,neonConfig} from '@neondatabase/serverless';
import {tldPublicationDatabase,TLD_PUBLICATION_QUERY_CONFIG} from '../lib/tld-publication-database.mjs';
const connection='postgresql://fixture:unused@fixture.invalid/tld';
test('installed Neon driver sends local query bounds and actual query in one transaction with original signal',async()=>{
 const original=neonConfig.fetchFunction,calls=[],controller=new AbortController();
 neonConfig.fetchFunction=async(_url,init)=>{
  calls.push({body:JSON.parse(init.body),signal:init.signal});
  return Response.json({results:[
   {command:'SELECT',rowCount:1,fields:[{name:'statement_timeout',dataTypeID:25},{name:'lock_timeout',dataTypeID:25},{name:'search_path',dataTypeID:25}],rows:[['3s','500ms','pg_catalog,public,pg_temp']]},
   {command:'SELECT',rowCount:1,fields:[{name:'value',dataTypeID:23}],rows:[['7']]}
  ]});
 };
 try{
  const db=tldPublicationDatabase(neon(connection)),result=await db.query('SELECT $1::int AS value',[7],{signal:controller.signal});
  assert.deepEqual(result.rows,[{value:7}]);assert.equal(calls.length,1);assert.equal(calls[0].signal,controller.signal);
  assert.equal(calls[0].body.queries.length,2);assert.equal(calls[0].body.queries[0].query,TLD_PUBLICATION_QUERY_CONFIG);
  assert.equal(calls[0].body.queries[1].query,'SELECT $1::int AS value');assert.deepEqual(calls[0].body.queries[1].params,['7']);
 }finally{neonConfig.fetchFunction=original;}
});
test('installed driver receives in-flight cancellation and pre-cancelled jobs never send a query',async()=>{
 const original=neonConfig.fetchFunction,controller=new AbortController();let started,fetches=0,seen;
 const began=new Promise(resolve=>{started=resolve;});
 neonConfig.fetchFunction=async(_url,init)=>{
  fetches++;seen=init.signal;started();return new Promise((_,reject)=>{
   const abort=()=>reject(init.signal.reason??Error('Fixture abort'));
   if(init.signal.aborted)abort();else init.signal.addEventListener('abort',abort,{once:true});
  });
 };
 try{
  const db=tldPublicationDatabase(neon(connection)),pending=db.query('SELECT 1',[],{signal:controller.signal});
  await Promise.race([began,pending.then(()=>{throw Error('Expected pending installed-driver request');})]);
  controller.abort(Error('Fixture request cancelled'));await assert.rejects(pending);
  assert.equal(seen,controller.signal);assert.equal(fetches,1);
  await assert.rejects(()=>db.query('SELECT 2',[],{signal:controller.signal}));assert.equal(fetches,1);
 }finally{controller.abort();neonConfig.fetchFunction=original;}
});
