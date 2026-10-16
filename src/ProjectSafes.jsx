import React,{useState} from 'react';
export default function ProjectSafes({api,safes,canPrepare,onReview}){
 const [drafts,setDrafts]=useState(()=>{try{const value=JSON.parse(sessionStorage.getItem('tld-project-safe-drafts')||'[]');return Array.isArray(value)?value.slice(0,20):[]}catch{return []}});
 const [open,setOpen]=useState(false),[mode,setMode]=useState('existing'),[busy,setBusy]=useState(false),[error,setError]=useState(''),[checked,setChecked]=useState(null);
 async function submit(event){
  event.preventDefault();setBusy(true);setError('');
  const f=Object.fromEntries(new FormData(event.currentTarget));
  const config={project:f.project,label:f.label,ens:f.ens.trim()||null};
  try{
   if(mode==='new'){
    const owners=f.owners.split(/[\s,]+/).filter(Boolean);
    const prepared=await api('safe/create',{...config,owners,threshold:Number(f.threshold)});
    const next=[prepared.projectSafe,...drafts.filter(d=>d.address!==prepared.projectSafe.address)].slice(0,20);setDrafts(next);try{sessionStorage.setItem('tld-project-safe-drafts',JSON.stringify(next))}catch{}
    onReview(prepared);setOpen(false);
   }else{
    const result=await api('safe/inspect',{...config,address:f.address.trim()});setChecked(result);
   }
  }catch(e){setError(e.message)}finally{setBusy(false)}
 }
 return <section className="project-safes"><button className="secondary" onClick={()=>setOpen(!open)}>Manage project Safes</button>{open&&<section className="panel roster">
 <h2>Project Safes</h2><p>Register an existing Ethereum Safe or prepare a new one. Registration requires finalized bittrees.eth approval and does not grant TLD login access.</p>
 <div className="table-wrap"><table><thead><tr><th>Project</th><th>Safe</th><th>Address</th></tr></thead><tbody>{safes.map(s=><tr key={s.address}><td>{s.project||s.label||s.name}</td><td>{s.name}</td><td className="address">{s.address}</td></tr>)}</tbody></table></div>
 {canPrepare&&drafts.length>0&&<section className="panel roster"><h3>Prepared Safe addresses</h3><p className="help">Saved for this browser session. A draft is not proof of deployment. After execution, verify the address before preparing registration.</p>{drafts.map(d=><div key={d.address}><strong>{d.label}</strong><p className="address">{d.address}</p><button className="secondary" disabled={busy} onClick={async()=>{setBusy(true);setError('');try{setMode('existing');setChecked(await api('safe/inspect',{project:d.project,label:d.label,address:d.address,ens:d.ens}));}catch(e){setError(e.message)}finally{setBusy(false)}}}>Verify for registration</button></div>)}</section>}
 {canPrepare?<><div className="segmented">{[['existing','Register existing Safe'],['new','Prepare new Safe']].map(([value,label])=><button key={value} className={mode===value?'active':''} onClick={()=>{setMode(value);setChecked(null);setError('')}}>{label}</button>)}</div>
 {error&&<p role="alert" className="warning">{error}</p>}
 <form key={mode} onSubmit={submit} onChange={()=>setChecked(null)}>
 <label>Project identifier<input name="project" required pattern="[a-z][a-z0-9-]{1,47}" placeholder="project-name"/></label>
 <label>Safe display name<input name="label" required maxLength={80} placeholder="Project treasury"/></label>
 {mode==='existing'?<label>Deployed Safe address<input name="address" required pattern="0x[a-fA-F0-9]{40}" placeholder="0x…"/></label>:<><label>Signer addresses<textarea name="owners" required rows={3} placeholder="One Ethereum address per line"/></label><label>Required signatures<input name="threshold" type="number" min="1" max="20" required defaultValue="1"/></label><p className="help">Review every signer. The controller is not automatically added as an owner. Deployment is proposed to bittrees.eth and requires signatures and gas-paying execution.</p></>}
 <label>ENS name (optional)<input name="ens" placeholder="project.bittrees.eth"/></label><p className="help">Registration verifies that the name resolves to this Safe. Creating a Safe does not assign an ENS name.</p>
 <button className="primary" disabled={busy}>{busy?'Preparing…':mode==='existing'?'Verify Safe':'Review deployment proposal'}</button>
 </form>
 {checked&&<section className="panel roster"><h3>Verified Safe</h3><p>{checked.threshold} of {checked.owners.length} signatures · Safe {checked.version}</p>{checked.owners.map(a=><p className="address" key={a}>{a}</p>)}<button className="primary" disabled={busy} onClick={async()=>{setBusy(true);setError('');try{onReview(await api('controller/prepare',{kind:'workspace-action',action:{type:'safe.register',...checked.config}}));setOpen(false)}catch(e){setError(e.message)}finally{setBusy(false)}}}>Prepare controller registration</button></section>}
 </>:<p className="help">A TLD member with preparation access or an administrator can prepare project Safe changes.</p>}
 </section>}</section>
}
