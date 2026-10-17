import ProjectPackage from './ProjectPackage';
import {networkFor,safeUrl} from '../lib/networks.mjs';
import React,{useState,useEffect,useRef} from 'react';
import {projectSafeDirectory} from '../lib/project-directory.mjs';
export default function ProjectSafes({api,safes,canPrepare,onReview,chainId=1}){
 const [drafts,setDrafts]=useState(()=>{try{const value=JSON.parse(sessionStorage.getItem('tld-project-safe-drafts')||'[]');return Array.isArray(value)?value.slice(0,20):[]}catch{return []}});
 const [ensChecks,setEnsChecks]=useState({});
 async function checkEns(safe){const key=chainId+':'+safe.address;setEnsChecks(x=>({...x,[key]:{status:'checking'}}));try{const result=await api('safe/ens?safe='+encodeURIComponent(safe.address)+'&chainId='+chainId);setEnsChecks(x=>({...x,[key]:result}));}catch{setEnsChecks(x=>({...x,[key]:{status:'unavailable'}}));}}
 const [selected,setSelected]=useState(null);
 const rows=projectSafeDirectory(safes,chainId);
 const formPanel=useRef(null);
 function choose(project,mode){setSelected(project);setMode(mode);setChecked(null);setError('');setOpen(true)}
 const [open,setOpen]=useState(false),[mode,setMode]=useState('existing'),[busy,setBusy]=useState(false),[error,setError]=useState(''),[checked,setChecked]=useState(null);
 useEffect(()=>{if(open)formPanel.current?.scrollIntoView({behavior:'smooth',block:'start'})},[open,selected,mode]);
 async function submit(event){
  event.preventDefault();setBusy(true);setError('');
  const f=Object.fromEntries(new FormData(event.currentTarget));
  const config={chainId,project:f.project,label:f.label,ens:f.ens.trim()||null};
  try{
   if(mode==='new'){
    const owners=f.owners.split(/[\s,]+/).filter(Boolean);
    const prepared=await api('safe/create',{...config,owners,threshold:Number(f.threshold)});
    const next=[prepared.projectSafe,...drafts.filter(d=>d.address!==prepared.projectSafe.address||(d.chainId??1)!==chainId)].slice(0,20);setDrafts(next);try{sessionStorage.setItem('tld-project-safe-drafts',JSON.stringify(next))}catch{}
    onReview(prepared);setOpen(false);
   }else{
    const result=await api('safe/inspect',{...config,address:f.address.trim()});setChecked(result);
   }
  }catch(e){setError(e.message)}finally{setBusy(false)}
 }
 return <section className="project-safes">
 {canPrepare&&chainId===1&&<ProjectPackage api={api} onReview={onReview}/>}
 <section className="panel roster"><h2>Projects &amp; subDAOs</h2><p>{networkFor(chainId).name} Safe accounts. “Not registered” means TLD has no account recorded for that project.</p>
 <div className="table-wrap"><table><thead><tr><th>Project</th><th>Type</th><th>Safe status</th><th>Account</th><th>ENS address record</th><th>Actions</th></tr></thead><tbody>{rows.map(p=><tr key={p.id}><td><strong>{p.label}</strong>{p.kind==='SubDAO'&&<div className="help">Governance subDAO</div>}</td><td>{p.kind}</td><td>{p.safe?(p.shared?'Root controller':'Registered'):'Not registered'}</td><td>{p.safe?<><div>{p.safe.name}</div><a className="address" href={safeUrl(p.safe.address,chainId)} target="_blank" rel="noreferrer">{p.safe.address.slice(0,8)}…{p.safe.address.slice(-6)}</a></>:'—'}</td><td>{p.safe?<><div className="address">{(p.safe.projectSafe?p.safe.ens:p.safe.name)||'No ENS name recorded'}</div><small>{({checking:'Checking…',matching:'Verified: resolves to this Safe',mismatch:'Mismatch or missing address record',unavailable:'Could not verify', 'not-configured':'Not configured'})[ensChecks[chainId+':'+p.safe.address]?.status]||'Not checked in this view'}</small><button className="secondary" disabled={ensChecks[chainId+':'+p.safe.address]?.status==='checking'} onClick={()=>checkEns(p.safe)}>Check ENS</button></>:'Register the governing Safe first'}</td><td>{(!p.safe||p.shared)&&canPrepare?<div className="project-safe-actions"><button className="secondary" onClick={()=>choose(p,'existing')}>Register existing Safe</button><button className="secondary" onClick={()=>choose(p,'new')}>Prepare new Safe</button></div>:p.safe?'Account available':'Preparation access required'}</td></tr>)}</tbody></table></div>
 {canPrepare&&<button className="secondary" onClick={()=>choose(null,'existing')}>Add another project</button>}
 </section>
 {open&&<section ref={formPanel} className="panel roster">
 <div className="project-safe-actions"><h3>{selected?`${selected.label} Safe`:'Add project Safe'}</h3><button className="secondary" onClick={()=>{setOpen(false);setChecked(null)}}>Close</button></div>
 <p>Registration requires finalized bittrees.eth approval and does not grant TLD login access.</p>
 {canPrepare&&drafts.length>0&&<section className="panel roster"><h3>Prepared Safe addresses</h3><p className="help">Saved for this browser session. A draft is not proof of deployment. After execution, verify the address before preparing registration.</p>{drafts.filter(d=>(d.chainId??1)===chainId).map(d=><div key={d.address}><strong>{d.label}</strong><p className="address">{d.address}</p><button className="secondary" disabled={busy} onClick={async()=>{setBusy(true);setError('');try{setMode('existing');setChecked(await api('safe/inspect',{chainId,project:d.project,label:d.label,address:d.address,ens:d.ens}));}catch(e){setError(e.message)}finally{setBusy(false)}}}>Verify for registration</button></div>)}</section>}
 {canPrepare?<><div className="segmented">{[['existing','Register existing Safe'],['new','Prepare new Safe']].map(([value,label])=><button key={value} className={mode===value?'active':''} onClick={()=>{setMode(value);setChecked(null);setError('')}}>{label}</button>)}</div>
 {error&&<p role="alert" className="warning">{error}</p>}
 <form key={`${selected?.id||'custom'}-${mode}`} onSubmit={submit} onChange={()=>setChecked(null)}>
 <label>Project identifier<input name="project" defaultValue={selected?.id||''} readOnly={!!selected} required pattern="[a-z][a-z0-9-]{1,47}" placeholder="project-name"/></label>
 <label>Safe display name<input name="label" defaultValue={selected?`${selected.label} treasury`:''} required maxLength={80} placeholder="Project treasury"/></label>
 {mode==='existing'?<label>Deployed Safe address<input name="address" required pattern="0x[a-fA-F0-9]{40}" placeholder="0x…"/></label>:<><label>Signer addresses<textarea name="owners" required rows={3} placeholder="One Ethereum address per line"/></label><label>Required signatures<input name="threshold" type="number" min="1" max="20" required defaultValue="1"/></label><p className="help">Review every signer. The controller is not automatically added as an owner. {chainId===1?'Deployment is proposed to bittrees.eth and requires signatures and gas-paying execution.':'Deployment requires a wallet transaction on '+networkFor(chainId).name+'. Registration then requires bittrees.eth approval on Ethereum.'}</p></>}
 <label>ENS name (optional)<input name="ens" placeholder="project.bittrees.eth"/></label><p className="help">Registration checks the Ethereum ENS address record against this Safe address. Creating a Safe does not assign an ENS name.</p>
 <button className="primary" disabled={busy}>{busy?'Preparing…':mode==='existing'?'Verify Safe':'Review deployment proposal'}</button>
 </form>
 {checked&&<section className="panel roster"><h3>Verified Safe</h3><p>{checked.threshold} of {checked.owners.length} signatures · Safe {checked.version}</p>{checked.owners.map(a=><p className="address" key={a}>{a}</p>)}<button className="primary" disabled={busy} onClick={async()=>{setBusy(true);setError('');try{onReview(await api('controller/prepare',{kind:'workspace-action',action:{type:'safe.register',...checked.config}}));setOpen(false)}catch(e){setError(e.message)}finally{setBusy(false)}}}>Prepare controller registration</button></section>}
 </>:<p className="help">A TLD member with preparation access or an administrator can prepare project Safe changes.</p>}
 </section>}</section>
}
