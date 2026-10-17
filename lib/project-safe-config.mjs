import {z} from 'zod';
import {NETWORKS} from './networks.mjs';
export const projectSafeSchema=z.object({
 chainId:z.number().int().refine(id=>NETWORKS.some(n=>n.id===id),'Unsupported network').default(1),
 project:z.string().trim().regex(/^[a-z][a-z0-9-]{1,47}$/),
 label:z.string().trim().min(1).max(80),
 address:z.string().regex(/^0x[a-fA-F0-9]{40}$/).transform(a=>a.toLowerCase()),
 ens:z.string().regex(/^(?:[a-z0-9-]+\.)+eth$/).max(255).nullable().default(null)
}).strict();
export const safeRegistrationSchema=projectSafeSchema.extend({type:z.literal('safe.register')}).strict();
export const safeCreationSchema=projectSafeSchema.omit({address:true}).extend({
 owners:z.array(z.string().regex(/^0x[a-fA-F0-9]{40}$/).transform(a=>a.toLowerCase())).min(1).max(20),
 threshold:z.number().int().min(1).max(20)
}).strict().superRefine((v,ctx)=>{
 if(v.threshold>v.owners.length)ctx.addIssue({code:'custom',message:'Threshold exceeds signer count'});
 if(new Set(v.owners).size!==v.owners.length)ctx.addIssue({code:'custom',message:'Duplicate signer'});
 if(v.owners.includes('0x'+'0'.repeat(40)))ctx.addIssue({code:'custom',message:'Zero address cannot sign'});
});

export const safeUpdateSchema=projectSafeSchema.extend({type:z.literal('safe.update'),previousAddress:projectSafeSchema.shape.address}).strict();
export const projectUpdateSchema=z.object({type:z.literal('project.update'),project:projectSafeSchema.shape.project,label:projectSafeSchema.shape.label,ens:projectSafeSchema.shape.ens,website:z.string().url().max(300).refine(value=>{const u=new URL(value);return u.protocol==='https:'&&!u.username&&!u.password},'Use an HTTPS website URL').nullable()}).strict();
