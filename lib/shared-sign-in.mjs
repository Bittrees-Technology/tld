import {createSsoClient,digest,readCookie} from '../shared/sso/client.mjs';
import {randomBytes} from 'node:crypto';
import {ROOT} from './policy.mjs';
import {accessFor} from './controller.mjs';
import {membershipSources,memberships} from './membership.mjs';

// Shared identity establishes only the existing native session. Every operation
// still uses TLD's live authority and Safe signature checks.
export async function currentTldAccess(sql,principal){
 const [state]=await sql`SELECT document FROM tld_state WHERE singleton=true`;
 if(!state)throw Error('Workspace unavailable');
 const sources=await membershipSources();
 const access=await accessFor(sql,state.document,principal,memberships(principal,sources));
 if(!access.read)throw Error('Current TLD access required');
 return access;
}
export function tldSessionAdapter(sql,{origin=process.env.APP_ORIGIN||'https://tld.bittrees.org',evaluate=currentTldAccess,now=Date.now}={}){
 const eligible=value=>/^0x[0-9a-f]{40}$/.test(value)&&value!==ROOT;
 return {
  async current(req){
   const key=readCookie(req,'tld',origin);
   if(!/^[0-9a-f]{64}$/.test(key))return null;
   const [row]=await sql`SELECT principal,authenticated_at FROM tld_sessions WHERE hash=${digest(key)} AND expires_at>now()`;
   if(!row)return null;
   // A controller's native Safe proof is never exported or replaced by SSO.
   if(!eligible(row.principal))throw Error('Use native controller sign-in');
   const authTime=row.authenticated_at instanceof Date?row.authenticated_at.getTime():Date.parse(row.authenticated_at);
   if(!Number.isFinite(authTime)||authTime>now()+30000)throw Error('Invalid original authentication time');
   await evaluate(sql,row.principal);
   return {key,identity:row.principal,authTime};
  },
  async establish(principal,authTime){
   const at=now();
   if(!eligible(principal)||!Number.isFinite(authTime)||authTime>at+30000||authTime<at-604800000)throw Error('Eligible wallet proof required');
   await evaluate(sql,principal);
   const nativeKey=randomBytes(32).toString('hex');
   const expires=Math.min(at+28800000,authTime+604800000);
   await sql`INSERT INTO tld_sessions(hash,principal,expires_at,authenticated_at) VALUES(${digest(nativeKey)},${principal},least(now()+interval '8 hours',to_timestamp(${expires/1000})),to_timestamp(${authTime/1000}))`;
   return {key:nativeKey,cookies:[`__Host-tld=${nativeKey}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${Math.max(1,Math.floor((expires-at)/1000))}`]};
  }
 };
}
export function tldSso(sql,options={}){
 return createSsoClient({clientId:'tld',origin:process.env.APP_ORIGIN||'https://tld.bittrees.org',issuer:process.env.BITTREES_SSO_ISSUER||'https://roles.bittrees.org',secret:process.env.BITTREES_SSO_CLIENT_SECRET,enabled:process.env.BITTREES_SSO_ENABLED==='1'&&Boolean(sql),cookiePrefix:'bt-sso-tld',adapter:tldSessionAdapter(sql),...options});
}
