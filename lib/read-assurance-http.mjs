// Called only after native TLD session lookup. Default OFF, no route callbacks from HTTP.
import {createReadAssuranceRuntime} from './read-assurance-runtime.mjs';
export async function readAssuranceHttp(route,{method,body,session,sessionHash,tldDb,startedAt,env=process.env,runtimeFactory=createReadAssuranceRuntime}) {
 if(env.TLD_READ_ASSURANCE_ADMIN_ENABLED!=='1')return {status:404,body:{error:'Not found'}};
 let runtime;
 try {
  runtime=await runtimeFactory({principal:session?.principal,authenticatedAt:session?.authenticated_at,sessionHash,tldDb,startedAt,env});
  const action=route.replace(/^controller\/read-assurance\//,'');
  if(action==='state'&&method==='GET')return {status:200,body:await runtime.state()};
  if(method!=='POST'||!['review','record','activate'].includes(action))return {status:404,body:{error:'Not found'}};
  return {status:200,body:await runtime[action](body)};
 }catch(e){
  const status=[400,401,403,404,409,413].includes(e.status)?e.status:503;
  if(e.code==='execution-unverified-unreserved')return {status,body:{error:'Execution could not be verified. No publication was reserved; check the Ethereum execution hash and retry this review.'}};
  return {status,body:{error:status===503?'Read approval verification is unavailable. Reconcile the saved review before retrying.':status===403?'Native controller sign-in required.':'Read approval request could not be completed.'}};
 }finally{runtime?.close();}
}
