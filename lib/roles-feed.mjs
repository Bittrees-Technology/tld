import {neon} from '@neondatabase/serverless';
import {feedAuthorized,createRoleFeed} from './role-feed-core.mjs';
import {ROOT} from './policy.mjs';
export async function readRoleFeed(sql){
const [stored]=await sql`SELECT document FROM tld_state WHERE singleton=true`;
if(!stored)throw Error('State unavailable');const state=stored.document;
if(!Array.isArray(state.roles)||!Array.isArray(state.grants)||!Array.isArray(state.blocks))throw Error('Invalid state');
const rows=[];
for(const g of state.grants){
 const role=state.roles.find(r=>r.id===g.role);if(g.status!=='active'||role?.status!=='active'||state.blocks.some(b=>b.principal===g.principal&&b.status!=='active'))continue;
 rows.push({identity:g.principal,kind:'wallet',label:role.name,scope:'workspace'});
}
rows.push({identity:ROOT,kind:'wallet',label:'Root controller',scope:'workspace',permissions:[{id:'site.read',label:'Read workspace'},{id:'site.write',label:'Write workspace'},{id:'roles.manage',label:'Manage workspace roles'}]});
for(const b of state.blocks)if(b.status!=='active'&&b.principal!==ROOT)rows.push({identity:b.principal,kind:'wallet',scope:'workspace',permissions:['site.read','site.write','roles.manage'].map(id=>({id,effect:'deny',status:'suspended'}))});
return createRoleFeed('bittrees-tld.vercel.app',rows,{coverageNote:'Configured local grants, local access blocks and the root controller. The connected controller policy may supersede these local records; this is not an effective-access report. Safe-derived membership is observed separately in Roles; this feed does not recompute it. Root sign-in still requires the source ENS check.',roledefs:state.roles.map(r=>r.name)});
}
export async function handleRoleFeed(req,res){
 res.setHeader('Cache-Control','private, no-store');
 if(req.method!=='GET')return res.status(405).json({error:'Method not allowed'});
 if(!feedAuthorized(req.headers.authorization,process.env.ROLES_FEED_READ_TOKEN))return res.status(401).json({error:'Feed authentication required'});
 try {if(!process.env.DATABASE_URL)throw Error('Storage unavailable');return res.status(200).json(await readRoleFeed(neon(process.env.DATABASE_URL)));}
 catch {return res.status(503).json({error:'Role feed unavailable'});}
}
