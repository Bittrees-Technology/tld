import {createHash,createPublicKey,verify} from 'node:crypto';
import {z} from 'zod';
import {canonical} from './signed-action.mjs';
export const MCP_AUDIENCE='https://mcp.bittrees.org';
export const DECISION_ENDPOINT='https://roles.bittrees.org/api/authority/mcp-decision';
export const principalId=z.string().regex(/^(person|service|agent):[a-f0-9-]{36}$/).refine(v=>z.uuid().safeParse(v.slice(v.indexOf(':')+1)).success);
const exact=z.string().min(1).max(128).regex(/^[a-zA-Z0-9][a-zA-Z0-9._:/@-]*$/).refine(v=>!v.includes('*'));
export const tupleSchema=z.object({tenant:exact,workspace:exact,project:exact,resource:z.string().min(1).max(512).refine(v=>!v.includes('*')&&!/[\x00-\x1f]/.test(v))}).strict();
export const permissionSchema=tupleSchema.extend({action:z.string().regex(/^[a-z0-9][a-z0-9._:-]{0,127}$/).refine(v=>!v.startsWith('delegate:'))});
export const requestSchema=permissionSchema.extend({version:z.literal(1),source:z.literal('mcp.bittrees.org'),audience:z.literal(DECISION_ENDPOINT),requestId:z.uuid(),operationId:z.uuid(),parametersDigest:z.string().regex(/^[a-f0-9]{64}$/),issuedAt:z.int(),principal:principalId,credentialId:z.string().regex(/^[a-f0-9]{64}$/),delegationId:z.uuid().nullable(),stage:z.enum(['interactive','enqueue','execute']),leaseId:z.uuid().optional(),runtimeBindingDigest:z.string().regex(/^[a-f0-9]{64}$/).optional()}).strict().refine(r=>(r.leaseId===undefined&&r.runtimeBindingDigest===undefined)||(r.leaseId!==undefined&&r.runtimeBindingDigest!==undefined&&r.delegationId===null),'Lease fields must be paired without delegation');
export const excludedProjects=new Set(['bitlogic','bittrees-vault','vault','skillmesh','metatokens','wallet','treeswap','builders-advocacy-group','buildersadvocacy','bag-membership','mycloud','node','bittrees-node']);
export const resourceKey=input=>'mcp:v1:'+createHash('sha256').update(canonical(tupleSchema.parse({tenant:input.tenant,workspace:input.workspace,project:input.project,resource:input.resource}))).digest('hex');
export const requestMessage=r=>'Bittrees MCP authority request v1\n'+canonical(r);
export const decisionMessage=d=>'Bittrees MCP authority decision v1\n'+canonical(d);
export function verifyEd25519(message,signature,pem){try{const key=createPublicKey(pem);return key.asymmetricKeyType==='ed25519'&&typeof signature==='string'&&signature.length<=128&&verify(null,Buffer.from(message),key,Buffer.from(signature,'base64'));}catch{return false;}}
export function verifyDecision(envelope,request,pem,now=Date.now()){
 const d=envelope?.decision;
 if(!d||d.version!==1||d.issuer!=='https://roles.bittrees.org'||d.audience!==MCP_AUDIENCE||canonical(d.request)!==canonical(request)||!verifyEd25519(decisionMessage(d),envelope.signature,pem)||!Number.isSafeInteger(d.checkedAt)||!Number.isSafeInteger(d.expiresAt)||d.checkedAt>now+1000||d.expiresAt<=now||d.expiresAt-d.checkedAt>5000||d.requiresSourceAuthorization!==true||typeof d.allowed!=='boolean')throw Error('Roles authority decision rejected');
 return d;
}
