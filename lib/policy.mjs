import {projectDirectory} from './project-directory.mjs';
import {projectSafeSchema,safeRegistrationSchema,safeUpdateSchema,projectUpdateSchema} from './project-safe-config.mjs';
import { z } from 'zod';
export const ROOT='0x1b6c450fadb7c77191f152473fc2f79dc515fa77';
export const SOURCES=[
 {name:'gov.bittrees.eth',label:'Governance',address:'0xa657a18caafbdb58536b8ce366a570cd3dbcac61'},
 {name:'capital.bittrees.eth',label:'Capital',address:'0x6e4063a6481ab48fed6eeebcea440d3bfe1e5dcd'},
 {name:'research.bittrees.eth',label:'Research',address:'0x2f8f86e6e1ff118861beb7e583de90f0449a264f'}
];
export const initial=()=>({roles:[{id:'superadmin',name:'Superadmin',permissions:['site.read','site.write','roles.manage'],status:'active',protected:true},{id:'admin',name:'Admin',permissions:['site.read','site.write'],status:'active'},{id:'member',name:'Signer / proposer',permissions:['site.read','site.write'],status:'active',protected:true}],permissions:[{id:'site.read',name:'Read workspace',status:'active'},{id:'site.write',name:'Write workspace',status:'active'}],grants:[],blocks:[],entries:[]});
export const fail=(message,status=400)=>Object.assign(Error(message),{status});
export function decide(state,principal,membership=[]){
 if(principal===ROOT)return {read:true,write:true,manage:true,reason:'bittrees.eth controller'};
 if(state.blocks.some(x=>x.principal===principal&&x.status!=='active'))return {read:false,write:false,manage:false,reason:'Access paused or revoked'};
 const grants=state.grants.filter(g=>g.principal===principal&&g.status==='active');
 const roles=state.roles.filter(r=>r.status==='active'&&(grants.some(g=>g.role===r.id)||(r.id==='member'&&membership.length)));
 const manage=roles.some(r=>r.id==='superadmin');
 const allowed=p=>manage||(state.permissions.some(x=>x.id===p&&x.status==='active')&&roles.some(r=>r.permissions.includes(p)));
 return {read:allowed('site.read'),write:allowed('site.read')&&allowed('site.write'),manage,reason:manage?'Assigned superadmin':roles.map(r=>r.name).join(', ')||'No active access'};
}
const id=z.string().regex(/^[a-z][a-z0-9._-]{1,63}$/), address=z.string().regex(/^0x[a-fA-F0-9]{40}$/).transform(v=>v.toLowerCase()),status=z.enum(['active','paused','revoked']);
const actionSchema=z.discriminatedUnion('type',[
 safeRegistrationSchema,safeUpdateSchema,projectUpdateSchema,
 z.object({type:z.literal('safe.register-batch'),safes:z.array(projectSafeSchema).min(1).max(20)}).strict(),
 z.object({type:z.literal('role.create'),id,name:z.string().trim().min(1).max(80),permissions:z.array(id).min(1).max(30)}).strict(),
 z.object({type:z.literal('permission.create'),id,name:z.string().trim().min(1).max(80)}).strict(),
 z.object({type:z.literal('grant.create'),principal:address,role:id}).strict(),
 z.object({type:z.literal('status'),kind:z.enum(['roles','permissions','grants']),id:z.string().min(1).max(100),status}).strict(),
 z.object({type:z.literal('access'),principal:address,status}).strict(),
 z.object({type:z.literal('entry.create'),text:z.string().trim().min(1).max(5000)}).strict()
]);
export function apply(state,input,actor,access,uuid,now=new Date().toISOString()){
 const a=actionSchema.parse(input),next=structuredClone(state);
 if(a.type==='safe.register-batch'){if(actor!==ROOT||!access.manage)throw fail('Only the controller can register project Safes',403);return a.safes.reduce((value,config)=>apply(value,{type:'safe.register',...config},actor,access,uuid,now),next);}
 if(a.type==='entry.create'){
  if(!access.write)throw fail('Write access required',403);
  if(next.entries.length>=1000)throw fail('Workspace limit reached');
  next.entries.unshift({id:uuid,text:a.text,actor,createdAt:now});return next;
 }
 if(!access.manage)throw fail('Superadmin access required',403);
 if(a.type==='safe.register'){
  if(actor!==ROOT)throw fail('Only the controller can register project Safes',403);
  const existing=next.projectSafes||[];
  if((a.chainId===1&&(a.address===ROOT||SOURCES.some(s=>s.address===a.address)))||existing.some(s=>(s.chainId??1)===a.chainId&&(s.address===a.address||s.project===a.project))||existing.length>=300)throw fail('Project or Safe already registered, or limit reached');
  next.projectSafes=[...existing,{project:a.project,label:a.label,address:a.address,ens:a.ens,chainId:a.chainId,registeredAt:now}];
 }else if(a.type==='project.update'){
  if(actor!==ROOT)throw fail('Only the controller can update the shared project directory',403);
  if(!projectDirectory.some(p=>p.id===a.project)&&!next.projectSafes?.some(s=>s.project===a.project))throw fail('Unknown project');
  const {type,...metadata}=a;next.projectDirectory=[...(next.projectDirectory||[]).filter(p=>p.project!==a.project),metadata];
 }else if(a.type==='safe.update'){
  if(actor!==ROOT)throw fail('Only the controller can update project Safe assignments',403);
  const existing=next.projectSafes||[],index=existing.findIndex(s=>s.project===a.project&&(s.chainId??1)===a.chainId&&s.address===a.previousAddress);
  if(index<0)throw fail('Safe assignment changed or is protected. Refresh before editing');
  if((a.chainId===1&&(a.address===ROOT||SOURCES.some(s=>s.address===a.address)))||existing.some((s,i)=>i!==index&&(s.chainId??1)===a.chainId&&s.address===a.address))throw fail('Safe already assigned');
  next.projectSafes=[...existing];next.projectSafes[index]={...existing[index],label:a.label,address:a.address,ens:a.ens,updatedAt:now};
 }else if(a.type==='role.create'){
  if(next.roles.length>=200||next.roles.some(r=>r.id===a.id))throw fail('Role already exists or limit reached');
  if(a.permissions.some(p=>!next.permissions.some(v=>v.id===p&&v.status==='active')))throw fail('Unknown or inactive permission');
  next.roles.push({id:a.id,name:a.name,permissions:[...new Set(a.permissions)],status:'active'});
 }else if(a.type==='permission.create'){
  if(a.id==='roles.manage'||next.permissions.some(p=>p.id===a.id)||next.permissions.length>=100)throw fail('Permission reserved, duplicate, or limit reached');
  next.permissions.push({id:a.id,name:a.name,status:'active'});
 }else if(a.type==='grant.create'){
  if(a.principal===ROOT)throw fail('Controller access is permanent');
  if(!next.roles.some(r=>r.id===a.role&&r.status==='active'))throw fail('Active role required');
  if(next.grants.length>=2000||next.grants.some(g=>g.principal===a.principal&&g.role===a.role&&g.status!=='revoked'))throw fail('Assignment exists or limit reached');
  next.grants.push({id:uuid,principal:a.principal,role:a.role,status:'active',createdAt:now,actor});
 }else if(a.type==='status'){
  const item=next[a.kind].find(v=>v.id===a.id);if(!item)throw fail('Item not found',404);
  if(item.protected)throw fail('Built-in role is protected. Manage its assignments instead.');
  if(item.status==='revoked')throw fail('Revocation is permanent. Create a new assignment or definition.');
  item.status=a.status;
 }else if(a.type==='access'){
  if(a.principal===ROOT)throw fail('Controller cannot be paused or revoked');
  const block=next.blocks.find(b=>b.principal===a.principal);
  if(block?.status==='revoked')throw fail('Revoked access cannot be resumed');
  if(block)block.status=a.status;else next.blocks.push({principal:a.principal,status:a.status});
 }
 return next;
}
