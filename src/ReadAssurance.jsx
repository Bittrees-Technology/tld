import React,{useState,useEffect} from 'react';
const types=[['read-admission-capsule','Read access'],['legacy-email-delivery-policy','Email delivery eligibility'],['read-admission-capsule-revocation','Revoke read access'],['legacy-email-delivery-revocation','Revoke email eligibility']];
export default function ReadAssurance({api}) {
 const [state,setState]=useState(null),[kind,setKind]=useState(types[0][0]),[document,setDocument]=useState(''),[transaction,setTransaction]=useState(''),[review,setReview]=useState(null),[error,setError]=useState(''),[note,setNote]=useState(''),[busy,setBusy]=useState(false),[requestId,setRequestId]=useState(()=>crypto.randomUUID());
 const load=async()=>setState(await api('controller/read-assurance/state'));
 useEffect(()=>{load().catch(()=>setError('Read approvals are unavailable.'));},[]);
 const run=async fn=>{setBusy(true);setError('');try{await fn();}catch(e){setError(e.message);}finally{setBusy(false);}};
 const edit=value=>{setDocument(value);setReview(null);setRequestId(crypto.randomUUID());};
 return <section className="panel policy-panel"><h3>Read access approvals</h3><p>These approvals are separate from the shared role policy. Saving a review does not submit a Safe transaction.</p>
 {error&&<p className="alert error" role="alert">{error}</p>}{note&&<p className="alert success" role="status">{note}</p>}
 {state&&<><p>Read access: {state.read.status} · revision {state.read.revision}. Email eligibility: {state.email.status} · revision {state.email.revision}.</p>
 <label>Approval type<select value={kind} onChange={e=>{setKind(e.target.value);setReview(null);setRequestId(crypto.randomUUID());}}>{types.map(([id,label])=><option key={id} value={id}>{label}</option>)}</select></label>
 <label>Reviewed policy document<textarea value={document} onChange={e=>edit(e.target.value)} placeholder="Paste the reviewed policy document" rows={6}/></label>
 <button className="secondary" disabled={busy||!document.trim()} onClick={()=>run(async()=>{const parsed=JSON.parse(document);setReview(await api('controller/read-assurance/review',{kind,document:parsed.policy||parsed.capsule||parsed}));})}>Review draft</button>
 {review&&<><details><summary>Exact approval</summary><pre>{review.message}</pre><p className="address">Digest: {review.digest}</p></details>
 <p>Gas sponsorship is not confirmed here. No transaction will be staged, signed or executed by this form.</p>
 <label>Matching Safe transaction data<textarea value={transaction} onChange={e=>{setTransaction(e.target.value);setRequestId(crypto.randomUUID());}} placeholder="Paste transaction data from the reviewed Safe transaction" rows={4}/></label>
 <button className="secondary" disabled={busy||!transaction.trim()} onClick={()=>run(async()=>{const result=await api('controller/read-assurance/record',{requestId,kind,document:review.document,transactionData:JSON.parse(transaction)});setNote('Review saved. Nothing was submitted to Safe.');await load();})}>Save matching review</button></>}
 <h4>Saved approvals</h4>{state.proposals.length===0?<p>No saved read approvals.</p>:state.proposals.map(p=><article className="policy-proposal" key={p.id}><strong>{types.find(([id])=>id===p.payload.kind)?.[1]||'Read approval'} · revision {p.payload.document.revision}</strong><p>{p.status==='activated'?'Execution verified':'Awaiting verified execution'}</p><details><summary>Exact saved message</summary><pre>{p.message}</pre><p className="address">Safe transaction hash: {p.safe_tx_hash}</p></details>
 <form onSubmit={e=>{e.preventDefault();const transactionHash=new FormData(e.currentTarget).get('hash');run(async()=>{const result=await api('controller/read-assurance/activate',{id:p.id,transactionHash});setNote(result.status==='superseded'?'Historical execution confirmed. A newer approval is current.':result.reconciled?'Saved execution receipt confirmed.':'Finalized execution verified.');await load();});}}><label>Ethereum execution transaction hash<input name="hash" required pattern="0x[a-fA-F0-9]{64}" defaultValue={p.proof?.transactionHash||''} placeholder="0x…"/></label><button className="primary" disabled={busy}>Verify executed approval</button></form></article>)}</>}
 </section>;
}
