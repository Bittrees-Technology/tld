import React,{useState} from 'react';
export default function BatchCalls(){
 const [value,setValue]=useState(''),[error,setError]=useState('');
 return <><p>Combine 2–100 reviewed contract calls into one Safe transaction. Each call must include its destination, value in wei, and contract data. Delegate calls are not accepted.</p><label>Load reviewed calls<input type="file" accept="application/json,.json" onChange={async e=>{setError('');const file=e.target.files?.[0];if(!file)return;if(file.size>100000){setError('The file is too large.');return;}try{const text=await file.text();if(!Array.isArray(JSON.parse(text)))throw Error('Choose a JSON array of contract calls.');setValue(text);}catch(err){setError(err.message);}}}/></label>{error&&<p className="warning">{error}</p>}<label>Reviewed contract calls<textarea name="calls" rows={8} required value={value} onChange={e=>setValue(e.target.value)} spellCheck="false"/></label></>;
}
