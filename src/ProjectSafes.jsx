import {startVisiblePolling} from '../lib/visible-polling.mjs';
import ProjectPackage from './ProjectPackage';
import {networkFor,safeUrl} from '../lib/networks.mjs';
import React,{useState,useEffect,useRef} from 'react';
import {projectSafeDirectory} from '../lib/project-directory.mjs';
export default function ProjectSafes({api,safes,preparation,onReview,chainId=1,directoryOverrides=[],active=true}){
 const projects=preparation?.projects??[],canPrepare=projects.length>0;
 const [drafts,setDrafts]=useState(()=>{try{const value=JSON.parse(sessionStorage.getItem('tld-project-safe-drafts')||'[]');return Array.isArray(value)?value.slice(0,20):[]}catch{return []}});
 const [selected,setSelected]=useState(null);
 const rows=projectSafeDirectory(safes,chainId,directoryOverrides);
 const [observations,setObservations]=useState({}),[checking,setChecking]=useState(false),[lookupError,setLookupError]=useState(''),[filter,setFilter]=useState('all'),[search,setSearch]=useState('');
 const lastCheck=useRef(0),lastDirectory=useRef(''),directoryKey=JSON.stringify([chainId,rows.map(p=>[p.id,p.ens,p.safe?.address])]);
 useEffect(()=>{
  if(!active)return;let cancelled=false;if(lastDirectory.current!==directoryKey){lastCheck.current=0;lastDirectory.current=directoryKey;setObservations({})}
  const stop=startVisiblePolling(async()=>{
   if(Date.now()-lastCheck.current<300000)return;
   setChecking(true);setLookupError('');let complete=true;
   try{for(let i=0;i<rows.length;i+=3){if(cancelled||document.hidden){complete=false;break}const result=await api('safe/project-status',{chainId,projects:rows.slice(i,i+3).map(p=>p.id)});if(!cancelled)setObservations(previous=>({...previous,...Object.fromEntries(result.items.map(item=>[item.project,item]))}));}if(complete)lastCheck.current=Date.now();}
   catch{if(!cancelled)setLookupError('Automatic ENS checks are temporarily unavailable. Safe registrations are unchanged.');}
   finally{if(!cancelled)setChecking(false)}
  },{intervalMs:300000});return()=>{cancelled=true;stop()};
 },[active,chainId,directoryKey]);
 const visibleRows=rows.filter(p=>(filter==='all'||(filter==='registered'?!!p.safe:!p.safe))&&[p.label,p.id,p.ens].some(v=>v?.toLowerCase().includes(search.toLowerCase())));
 const formPanel=useRef(null);
 function choose(project,mode){setSelected(project);setMode(mode);setChecked(null);setError('');setOpen(true)}
 const [open,setOpen]=useState(false),[mode,setMode]=useState('existing'),[busy,setBusy]=useState(false),[error,setError]=useState(''),[checked,setChecked]=useState(null);
 useEffect(()=>{if(open)formPanel.current?.scrollIntoView({behavior:'smooth',block:'start'})},[open,selected,mode]);
 async function submit(event){
  event.preventDefault();setBusy(true);setError('');
  const f=Object.fromEntries(new FormData(event.currentTarget));
  const config={chainId,project:f.project,label:f.label,ens:f.ens.trim()||null};
  try{
   if(mode==='details'){
    onReview(await api('controller/prepare',{kind:'workspace-action',action:{type:'project.update',project:f.project,label:f.label,ens:config.ens,website:f.website.trim()||null}}));setOpen(false);
   }else if(mode==='new'){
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
 {canPrepare&&chainId===1&&<ProjectPackage api={api} onReview={onReview} projects={projects} canPreparePolicy={preparation.policy}/>}
 <section className="panel roster"><h2>Projects &amp; subDAOs</h2><p>{networkFor(chainId).name} Safe accounts. “Not registered” means TLD has no account recorded for that project.</p>
 <p className="help">Registration authority: bittrees.eth on Ethereum. Safe transactions require each account’s signers. ENS checks read Ethereum address records and inspect the resolved address on {networkFor(chainId).name}; results are cached for five minutes and never assign authority automatically.</p>
 <div className="project-safe-actions"><label>Find a project<input value={search} onChange={e=>setSearch(e.target.value)} placeholder="Name or ENS"/></label><label>View<select value={filter} onChange={e=>setFilter(e.target.value)}><option value="all">All projects</option><option value="registered">Assigned Safes</option><option value="missing">Needs registration</option></select></label><span className="help">{checking?'Checking ENS in the background…':'ENS checks update automatically'}</span></div>
 {lookupError&&<p className="warning" role="status">{lookupError}</p>}
 <div className="table-wrap"><table><thead><tr><th>Project</th><th>ENS / on-chain check</th><th>Safe assignment</th><th>Manage</th></tr></thead><tbody>{visibleRows.map(p=>{
 const observation=observations[p.id]?.ens===p.ens?observations[p.id]:null,resolved=observation?.address;
 return <tr key={p.id}><td><strong>{p.website?<a href={p.website} target="_blank" rel="noreferrer">{p.label}</a>:p.label}</strong><div className="help">{p.kind==='SubDAO'?'Governance subDAO':p.kind}</div></td>
 <td>{p.ens?<a href={'https://app.ens.domains/'+encodeURIComponent(p.ens)} target="_blank" rel="noreferrer">{p.ens}</a>:'No ENS name set'}<div className="help">{!p.ens?'':!observation?'Awaiting check':({ 'safe-found':'Resolves to a Safe','no-address':'No Ethereum address record','wallet-address':'Address has no contract on this network','unverified-contract':'Contract found · Safe not verified','unavailable':'Check unavailable','not-configured':'No ENS name set' })[observation.status]}</div>
 {resolved&&<a className="address" href={networkFor(chainId).explorer+'/address/'+resolved} target="_blank" rel="noreferrer">{resolved.slice(0,8)}…{resolved.slice(-6)}</a>}
 {observation?.matchesAssignment===false&&<div className="warning">ENS differs from assigned Safe</div>}{observation?.matchesAssignment===true&&<div className="help">Matches assigned Safe</div>}{observation?.owners&&<details><summary>Safe signers · {observation.threshold} of {observation.owners.length}</summary>{observation.owners.map(owner=><div className="address" key={owner}>{owner.toLowerCase()==='0x1b6c450fadb7c77191f152473fc2f79dc515fa77'?'bittrees.eth (root Safe)':owner}</div>)}</details>}{observation?.checkedAt&&<div className="help">Checked {new Date(observation.checkedAt).toLocaleTimeString()}</div>}</td>
 <td>{p.safe?<><strong>{p.shared?'Assigned · Root controller':'Registered'}</strong><div>{p.safe.name}</div><a className="address" href={safeUrl(p.safe.address,chainId)} target="_blank" rel="noreferrer">{p.safe.address.slice(0,8)}…{p.safe.address.slice(-6)}</a>{p.id==='bittrees-org'&&<div className="help">Assigned Safe and authority: bittrees.eth</div>}</>:<><strong>Not registered</strong>{observation?.status==='safe-found'&&<div className="help">Safe detected · controller approval required</div>}</>}</td>
 <td>{projects.includes(p.id)?<div className="project-safe-actions"><button className="secondary" onClick={()=>choose(p,'details')}>Edit project</button>{p.safe?.projectSafe&&<button className="secondary" onClick={()=>choose(p,'update')}>Edit Safe assignment</button>}{(!p.safe||p.shared)&&<><button className="secondary" onClick={()=>choose(p,'existing')}>Register existing Safe</button><button className="secondary" onClick={()=>choose(p,'new')}>Prepare new Safe</button>{observation?.status==='safe-found'&&<button className="secondary" onClick={()=>choose({...p,resolvedAddress:resolved},'existing')}>Use resolved Safe</button>}</>}</div>:<span className="help">Preparation access required</span>}</td></tr>
 })}</tbody></table></div>
 {canPrepare&&<button className="secondary" onClick={()=>choose(null,'existing')}>Add another project</button>}
 </section>
 {open&&<section ref={formPanel} className="panel roster">
 <div className="project-safe-actions"><h3>{selected?`${selected.label} · ${mode==='details'?'Project details':'Safe'}`:'Add project Safe'}</h3><button className="secondary" onClick={()=>{setOpen(false);setChecked(null)}}>Close</button></div>
 <p>Shared changes require finalized bittrees.eth approval. Editing the ENS name here changes the directory only; it does not create or change on-chain ENS records or grant access.</p>
 {canPrepare&&drafts.length>0&&<section className="panel roster"><h3>Prepared Safe addresses</h3><p className="help">Saved for this browser session. A draft is not proof of deployment. After execution, verify the address before preparing registration.</p>{drafts.filter(d=>projects.includes(d.project)&&(d.chainId??1)===chainId).map(d=><div key={d.address}><strong>{d.label}</strong><p className="address">{d.address}</p><button className="secondary" disabled={busy} onClick={async()=>{setBusy(true);setError('');try{setMode('existing');setChecked(await api('safe/inspect',{chainId,project:d.project,label:d.label,address:d.address,ens:d.ens}));}catch(e){setError(e.message)}finally{setBusy(false)}}}>Verify for registration</button></div>)}</section>}
 {canPrepare?<>{!['details','update'].includes(mode)&&<div className="segmented">{[['existing','Register existing Safe'],['new','Prepare new Safe']].map(([value,label])=><button key={value} className={mode===value?'active':''} onClick={()=>{setMode(value);setChecked(null);setError('')}}>{label}</button>)}</div>}
 {error&&<p role="alert" className="warning">{error}</p>}
 <form key={`${selected?.id||'custom'}-${mode}`} onSubmit={submit} onChange={()=>setChecked(null)}>
 <label>Project identifier<select name="project" required defaultValue={selected?.id||''}><option value="">Choose a project</option>{projects.filter(id=>!selected||selected.id===id).map(id=><option key={id}>{id}</option>)}</select></label>
 <label>{mode==='details'?'Project label':'Safe display name'}<input name="label" defaultValue={mode==='details'?selected?.label||'':selected?.safe?.label||(selected?`${selected.label} treasury`:'')} required maxLength={80} placeholder="Project treasury"/></label>
 {mode==='details'?<label>Website URL<input name="website" type="url" defaultValue={selected?.website||''} placeholder="https://…"/></label>:mode!=='new'?<label>Deployed Safe address<input name="address" defaultValue={selected?.resolvedAddress||selected?.safe?.address||''} required pattern="0x[a-fA-F0-9]{40}" placeholder="0x…"/></label>:<><label>Signer addresses<textarea name="owners" required rows={3} placeholder="One Ethereum address per line"/></label><label>Required signatures<input name="threshold" type="number" min="1" max="20" required defaultValue="1"/></label><p className="help">Review every signer. The controller is not automatically added as an owner. {chainId===1?'Deployment is proposed to bittrees.eth and requires signatures and gas-paying execution.':'Deployment requires a wallet transaction on '+networkFor(chainId).name+'. Registration then requires bittrees.eth approval on Ethereum.'}</p></>}
 <label>ENS name (optional)<input name="ens" defaultValue={mode==='details'?selected?.ens||'':mode==='update'?selected?.safe?.ens||'':selected?.resolvedAddress?selected?.ens||'':''} placeholder="project.bittrees.eth"/></label><p className="help">{mode==='details'?'This name identifies the project. On-chain checks will report its current resolution separately from approved Safe assignments.':'A Safe binding requires this ENS address record to match the Safe. Leave it blank to register a Safe without an ENS binding.'}</p>
 <button className="primary" disabled={busy}>{busy?'Preparing…':mode==='details'?'Review project changes':mode!=='new'?'Verify Safe':'Review deployment proposal'}</button>
 </form>
 {checked&&<section className="panel roster"><h3>Verified Safe</h3><p>{checked.threshold} of {checked.owners.length} signatures · Safe {checked.version}</p>{checked.owners.map(a=><p className="address" key={a}>{a}</p>)}<button className="primary" disabled={busy} onClick={async()=>{setBusy(true);setError('');try{onReview(await api('controller/prepare',{kind:'workspace-action',action:{type:mode==='update'?'safe.update':'safe.register',...checked.config,...(mode==='update'?{previousAddress:selected.safe.address}:{})}}));setOpen(false)}catch(e){setError(e.message)}finally{setBusy(false)}}}>Prepare controller registration</button></section>}
 </>:<p className="help">Preparing a Safe proposal requires TLD permission for this project.</p>}
 </section>}</section>
}
