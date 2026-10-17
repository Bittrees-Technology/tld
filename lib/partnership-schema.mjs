import {z} from 'zod';
const invalid=message=>Object.assign(Error(message),{status:400});
export const partnershipSchema=z.object({version:z.literal(1),id:z.uuid(),rule:z.literal('strict-majority'),initialPartners:z.array(z.string().regex(/^0x[a-f0-9]{40}$/)).min(1).max(100),projects:z.array(z.string().regex(/^[a-z][a-z0-9-]{0,40}$/)).max(50)}).strict();
export function validatePartnership(policy){
 const c=policy.partnership;if(!c)return;
 if(new Set(c.initialPartners).size!==c.initialPartners.length||new Set(c.projects).size!==c.projects.length)throw invalid('Duplicate partnership configuration');
 for(const scope of ['partnership','workflow'])if(!policy.scopes.some(s=>s.id===scope&&s.mode==='roles-authoritative'))throw invalid('Partnership and workflow authority must be active scopes');
 const templates=[policy.workflowMembershipMode==='explicit-grants'?['bittrees.partner','partnership',['membership.read']]:['bittrees.partner','workflow',['workflow.ecosystem.read','workflow.roles.read']],['bittrees.junior-partner','partnership',['membership.read']],['bittrees.associate','partnership',['membership.read']],...c.projects.map(project=>[`workflow.project.${project}.administrator`,'workflow',['workflow.project.read','workflow.project.manage','workflow.roles.read']])];
 for(const [id,scope,actions] of templates){const r=policy.roles.find(r=>r.id===id);if(!r||r.scope!==scope||r.authentication!=='verified-identity'||r.actions.length!==actions.length||!actions.every(a=>r.actions.includes(a)))throw invalid('Invalid partnership role template: '+id);}
}
