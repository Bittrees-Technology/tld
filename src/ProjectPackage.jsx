import React,{useState} from 'react';
const ROOT='0x1B6c450FaDB7c77191f152473FC2f79dC515FA77';
export default function ProjectPackage({api,onReview,projects,canPreparePolicy}){
 const [create,setCreate]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState('');
 return <details className="panel roster"><summary>Prepare a combined project approval</summary><p>One Ethereum Safe transaction can deploy a project Safe, assign its ENS name, register it in TLD, and approve an optional reviewed policy and registry update. Activation requires finalized execution.</p><form onSubmit={async e=>{e.preventDefault();setBusy(true);setError('');const f=Object.fromEntries(new FormData(e.currentTarget));try{const input={project:f.project.trim(),label:f.label.trim(),ens:f.ens.trim(),createSafe:create,...(!create?{address:f.address.trim()}:{}),...(canPreparePolicy&&f.policy?.trim()?{document:JSON.parse(f.policy)}:{})};onReview(await api('controller/package',input));}catch(e){setError(e.message)}finally{setBusy(false)}}}>
 <label>Project identifier<select name="project" required defaultValue=""><option value="">Choose an authorized project</option>{projects.map(id=><option key={id}>{id}</option>)}</select></label>
 <label>Safe display name<input name="label" required maxLength={80} placeholder="AutoNote governing Safe"/></label>
 <label>Project ENS name<input name="ens" required placeholder="autonote.bittrees.eth"/></label>
 <label><input type="checkbox" checked={create} onChange={e=>setCreate(e.target.checked)}/> Create a new project Safe</label>
 {create?<p>New Safe: root controller {ROOT} as sole owner, threshold 1. No individual signers are added.</p>:<label>Existing Safe address<input name="address" required pattern="0x[a-fA-F0-9]{40}" placeholder="0x…"/></label>}
 <p>Existing Safe owners and threshold are preserved. Registration does not grant application roles or login access.</p>
 {canPreparePolicy?<details><summary>Include a reviewed policy update (optional)</summary><p>Paste the exact next policy document. The same transaction updates the on-chain registry. Leave blank if its approval is already prepared or executed.</p><label>Reviewed policy document<textarea name="policy" rows={8} spellCheck="false"/></label></details>:<p className="help">Including a shared policy requires separate TLD preparation permission.</p>}
 {error&&<p role="alert" className="warning">{error}</p>}<button className="primary" disabled={busy}>{busy?'Validating package…':'Validate & prepare one proposal'}</button>
 </form></details>;
}
