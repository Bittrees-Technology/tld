import {neon} from '@neondatabase/serverless';
import {randomBytes,createHash,randomUUID} from 'node:crypto';
import {createSiweMessage} from 'viem/siwe';
import {getAddress} from 'viem';
import {ROOT,SOURCES,decide,apply,fail} from '../lib/policy.mjs';
import {membershipSources,memberships,ethereumClient,verifyRoot} from '../lib/membership.mjs';
const origin=()=>process.env.APP_ORIGIN||'https://tld.bittrees.org',hash=v=>createHash('sha256').update(v).digest('hex'),token=()=>randomBytes(32).toString('hex');
const cookie=(req,name)=>String(req.headers.cookie||'').split(';').map(v=>v.trim()).find(v=>v.startsWith(name+'='))?.slice(name.length+1)||'';
const setCookie=(res,name,value,age)=>res.setHeader('Set-Cookie',`${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`);
export default async function handler(req,res){
 res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');
 const send=(code,value)=>res.status(code).json(value);
 try{
 const route=new URL(req.url,origin()).pathname.replace(/^\/api\/?/,'');
 if(route==='health'&&req.method==='GET')return send(200,{ok:true,site:'tld.bittrees.org',controller:'bittrees.eth',scope:'tld-only'});
 if(!['GET','POST'].includes(req.method))return send(405,{error:'Method not allowed'});
 if(req.method==='POST'&&req.headers.origin!==origin())throw fail('Request origin rejected',403);
 if(!process.env.DATABASE_URL)throw fail('Storage is not configured',503);
 const sql=neon(process.env.DATABASE_URL);
 let body=req.body||{};if(Buffer.byteLength(typeof body==='string'?body:JSON.stringify(body))>18000)throw fail('Request too large',413);
 if(typeof body==='string'){try{body=JSON.parse(body||'{}');}catch{throw fail('Invalid JSON');}}
 if(!body||typeof body!=='object'||Array.isArray(body))throw fail('Invalid request');
 if(req.method==='POST'){
 const key=hash(`${route}|${req.headers['x-forwarded-for']||'unknown'}|${Math.floor(Date.now()/300000)}`);
 const [limit]=await sql`INSERT INTO tld_limits(key,count,expires_at) VALUES(${key},1,now()+interval '5 minutes') ON CONFLICT(key) DO UPDATE SET count=tld_limits.count+1 RETURNING count`;
 if(limit.count>40)throw fail('Too many requests. Try again in five minutes.',429);
 }
 if(route==='auth/challenge'&&req.method==='POST'){
 let address;try{address=getAddress(String(body.address).toLowerCase());}catch{throw fail('Valid Ethereum address required');}
 const nonce=token(),message=createSiweMessage({address,chainId:1,domain:new URL(origin()).host,uri:origin(),version:'1',nonce,statement:'Sign in to the TLD Bittrees workspace.',issuedAt:new Date(),expirationTime:new Date(Date.now()+300000)});
 await sql`DELETE FROM tld_challenges WHERE expires_at<now()`;
 await sql`DELETE FROM tld_sessions WHERE expires_at<now()`;
 await sql`DELETE FROM tld_limits WHERE expires_at<now()`;
 await sql`INSERT INTO tld_challenges(hash,address,message,expires_at) VALUES(${hash(nonce)},${address.toLowerCase()},${message},now()+interval '5 minutes')`;
 setCookie(res,'__Host-tld-nonce',nonce,300);return send(200,{message});
 }
 if(route==='auth/verify'&&req.method==='POST'){
 const nonce=cookie(req,'__Host-tld-nonce');if(!nonce)throw fail('Sign-in challenge expired',401);
 const [challenge]=await sql`DELETE FROM tld_challenges WHERE hash=${hash(nonce)} AND expires_at>now() RETURNING address,message`;
 if(!challenge||typeof body.signature!=='string'||!/^0x[0-9a-f]+$/i.test(body.signature))throw fail('Invalid sign-in challenge',401);
 if(!await ethereumClient().verifyMessage({address:challenge.address,message:challenge.message,signature:body.signature}))throw fail('Signature rejected',401);
 const [state]=await sql`SELECT document FROM tld_state WHERE singleton=true`;
 if(challenge.address===ROOT)await verifyRoot();
 const sources=challenge.address===ROOT?[]:await membershipSources(),access=decide(state.document,challenge.address,memberships(challenge.address,sources));
 if(!access.read)throw fail('This wallet has no active TLD access.',403);
 const sid=token();await sql`INSERT INTO tld_sessions(hash,principal,expires_at) VALUES(${hash(sid)},${challenge.address},now()+interval '8 hours')`;
 setCookie(res,'__Host-tld',sid,28800);return send(200,{ok:true});
 }
 if(route==='auth/logout'&&req.method==='POST'){await sql`DELETE FROM tld_sessions WHERE hash=${hash(cookie(req,'__Host-tld'))}`;setCookie(res,'__Host-tld','',0);return send(200,{ok:true});}
 const [session]=await sql`SELECT principal FROM tld_sessions WHERE hash=${hash(cookie(req,'__Host-tld'))} AND expires_at>now()`;
 if(!session)throw fail('Connect and sign in to access the workspace.',401);
 const [state]=await sql`SELECT revision,document FROM tld_state WHERE singleton=true`;
 if(session.principal===ROOT)await verifyRoot();
 const sources=await membershipSources(),member=memberships(session.principal,sources),access=decide(state.document,session.principal,member);
 if(!access.read)throw fail('Access is paused, revoked, or no longer verified.',403);
 if(route==='workspace'&&req.method==='GET'){
 const audit=await sql`SELECT actor,action,revision,created_at FROM tld_audit ORDER BY revision DESC LIMIT 100`;
 return send(200,{...state,principal:session.principal,access,memberships:member,sources,audit,controller:{name:'bittrees.eth',address:ROOT}});
 }
 if(route==='action'&&req.method==='POST'){
 if(!Number.isSafeInteger(body.revision)||body.revision!==state.revision)throw fail('Workspace changed. Refresh before saving.',409);
 const next=apply(state.document,body.action,session.principal,access,randomUUID());
 const rows=await sql`WITH changed AS (UPDATE tld_state SET document=${JSON.stringify(next)}::jsonb,revision=revision+1 WHERE singleton=true AND revision=${body.revision} RETURNING revision), logged AS (INSERT INTO tld_audit(id,actor,action,revision) SELECT ${randomUUID()},${session.principal},${JSON.stringify(body.action)}::jsonb,revision FROM changed RETURNING revision) SELECT revision FROM logged`;
 if(!rows.length)throw fail('Workspace changed. Refresh before saving.',409);
 return send(200,{ok:true,revision:rows[0].revision});
 }
 return send(404,{error:'Not found'});
 }catch(e){const status=e.status|| (e.name==='ZodError'?400:503);return send(status,{error:status===503?'Service unavailable. Retry shortly; access remains protected.':e.name==='ZodError'?'Invalid action fields':e.message});}
}
