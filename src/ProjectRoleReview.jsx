import React, {useState} from 'react';

export default function ProjectRoleReview({status,api}) {
  const [busy,setBusy]=useState(false);
  const [result,setResult]=useState('');
  const [error,setError]=useState('');
  async function submit(event) {
    event.preventDefault();
    const form=new FormData(event.currentTarget);
    setBusy(true);
    setError('');
    setResult('');
    try {
      const file=form.get('package');
      if (!file?.size || file.size>48000) throw Error('Choose the reviewed JSON package, up to 48 KB.');
      const checked=await api('controller/project-roles/verify',{
        package:JSON.parse(await file.text()),transactionHash:String(form.get('transactionHash')).trim(),
      });
      if (!checked.verified) throw Error('Project role execution could not be verified.');
      setResult(`Finalized execution verified. Policy revision ${checked.revision} and all ${checked.proof.appointments} appointments were preserved.`);
    } catch(e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }
  return <section className="panel policy-panel" aria-label="CryptoDirectory project role package">
    <h3>CryptoDirectory project role package</h3>
    <p>Verify finalized Safe execution against the reviewed registry baseline.</p>
    {!status.configured ? <p>Awaiting a reviewed baseline.</p> : <form onSubmit={submit}>
      <label>Reviewed project role package<input name="package" type="file" accept=".json,application/json" required disabled={busy}/></label>
      <label>Project role execution hash<input name="transactionHash" pattern="0x[0-9a-fA-F]{64}" required disabled={busy}/></label>
      <button className="secondary" disabled={busy}>Verify finalized project role execution</button>
    </form>}
    {result&&<p role="status">{result}</p>}
    {error&&<p role="alert">{error}</p>}
  </section>;
}
