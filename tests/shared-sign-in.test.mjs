import test from 'node:test';
import assert from 'node:assert/strict';
import {PGlite} from '@electric-sql/pglite';
import {readFile} from 'node:fs/promises';
import {tldSessionAdapter,tldSso,currentTldAccess} from '../lib/shared-sign-in.mjs';
import {issueMcpCredential} from '../lib/mcp-credentials.mjs';
import {ROOT} from '../lib/policy.mjs';
import {digest} from '../shared/sso/client.mjs';
const origin='https://tld.bittrees.org',wallet='0x'+'1'.repeat(40);
async function fixture(){const pg=new PGlite();await pg.exec(await readFile(new URL('../schema.sql',import.meta.url),'utf8'));const sql=(ss,...vv)=>pg.query(ss.reduce((s,x,i)=>s+(i?'$'+i:'')+x,''),vv).then(r=>r.rows);return {pg,sql};}
const request=key=>new Request(origin+'/api/sso/status',{headers:{cookie:'__Host-tld='+key}});
test('shared wallet proof creates only a bounded native session and retains original freshness for MCP',async()=>{
 const {pg,sql}=await fixture();try{
  const at=Date.now(),authTime=at-600000,adapter=tldSessionAdapter(sql,{evaluate:async()=>({read:true}),now:()=>at});
  const result=await adapter.establish(wallet,authTime);assert.match(result.key,/^[0-9a-f]{64}$/);assert.match(result.cookies[0],/HttpOnly; Secure; SameSite=Strict; Max-Age=28800/);
  const [row]=await sql`SELECT * FROM tld_sessions`;assert.equal(row.hash,digest(result.key));assert.equal(row.principal,wallet);assert.ok(Math.abs(row.authenticated_at.getTime()-authTime)<2);assert.ok(Date.parse(row.expires_at)<=at+28800000);
  const current=await adapter.current(request(result.key));assert.equal(current.identity,wallet);assert.ok(Math.abs(current.authTime-authTime)<2);
  await assert.rejects(()=>issueMcpCredential(sql,row.hash,{label:'old proof',prepare:false,minutes:15},{evaluate:async()=>({access:{read:true}}),now:at}),e=>e.status===401);
  assert.equal((await sql`SELECT count(*)::int n FROM tld_mcp_credentials`)[0].n,0);assert.equal((await sql`SELECT count(*)::int n FROM tld_safe_activity`)[0].n,0);
 }finally{await pg.close();}
});
test('access is rechecked at handoff and status, and native revocation stops shared publication',async()=>{
 const {pg,sql}=await fixture();try{let allowed=true;const adapter=tldSessionAdapter(sql,{evaluate:async()=>{if(!allowed)throw Error('revoked');}});const result=await adapter.establish(wallet,Date.now());allowed=false;await assert.rejects(()=>adapter.current(request(result.key)),/revoked/);await assert.rejects(()=>adapter.establish(wallet,Date.now()),/revoked/);assert.equal((await sql`SELECT count(*)::int n FROM tld_sessions`)[0].n,1);allowed=true;await sql`DELETE FROM tld_sessions`;assert.equal(await adapter.current(request(result.key)),null);}finally{await pg.close();}
});
test('email, controller identity and expired/future proof cannot establish TLD authority',async()=>{
 const {pg,sql}=await fixture();try{const adapter=tldSessionAdapter(sql,{evaluate:async()=>{throw Error('should not reach authority');}});for(const [id,age]of [['person@example.org',0],[ROOT,0],[wallet,-604801000],[wallet,31000]])await assert.rejects(()=>adapter.establish(id,Date.now()+age),/Eligible wallet proof/);assert.equal((await sql`SELECT count(*)::int n FROM tld_sessions`)[0].n,0);await assert.rejects(()=>currentTldAccess(sql,wallet),/Workspace unavailable/);}finally{await pg.close();}
});
test('native controller sessions never publish or resume over their required Safe sign-in',async()=>{
 const {pg,sql}=await fixture();try{const key='a'.repeat(64);await sql`INSERT INTO tld_sessions(hash,principal,expires_at,authenticated_at) VALUES(${digest(key)},${ROOT},now()+interval '1 hour',now())`;const handle=tldSso(sql,{enabled:true,secret:'test-secret-'.repeat(5)});const response=await handle(request(key));assert.deepEqual(await response.json(),{configured:true,action:null});assert.equal(response.headers.get('location'),null);}finally{await pg.close();}
});
test('near-expiry proof shortens native lifetime and invalid cookies never authenticate',async()=>{
 const {pg,sql}=await fixture();try{const at=Date.now(),adapter=tldSessionAdapter(sql,{evaluate:async()=>({read:true}),now:()=>at});const result=await adapter.establish(wallet,at-604740000);assert.match(result.cookies[0],/Max-Age=60$/);assert.equal(await adapter.current(request('bad-cookie')),null);await sql`UPDATE tld_sessions SET expires_at=now()-interval '1 second'`;assert.equal(await adapter.current(request(result.key)),null);}finally{await pg.close();}
});
