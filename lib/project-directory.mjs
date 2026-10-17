// Stable identifiers match the ecosystem registry; aliases preserve imported registrations.
export const projectDirectory = [
 ['bittrees-org','Bittrees.org Hub','Organization','bittrees.eth'],
 ['gov','Governance','DAO','gov.bittrees.eth',['bittrees-gov']],
 ['capital','Capital','DAO','capital.bittrees.eth',['bittrees-capital']],
 ['research','Research','DAO','research.bittrees.eth',['bittrees-research']],
 ['technology','Technology','SubDAO'],['business','Business','SubDAO'],['community','Community','SubDAO'],
 ['operations','Operations','DAO','operations.bittrees.eth'],
 ['agent','Agent Gateway'],['ai','AI'],['autonote','AutoNote'],['bounties','Bounties'],
 ['chat','Chirpy / Chat','Project',null,['chirpy']],['crm','CRM'],['crypto-directory','CryptoDirectory'],
 ['id-agent-control-center','ID Agents Control Center','Project',null,['idacc']],
 ['insights','Insights'],['mail','Mail'],['mercado','Mercado'],['mcp','MCP'],['news','News'],
 ['nftfactory','NFTFactory'],['roles','Roles'],['tcp','Token Compute Partnership'],
 ['tld','TLD','Administration','bittrees.eth'],['verse','Verse'],['wallet','Wallet'],
 ['workflow','Workflows','Project',null,['workflows']]
].map(([id,label,kind='Project',rootName=null,aliases=[]])=>({id,label,kind,rootName,aliases}));
export function projectSafeDirectory(safes=[],chainId=1){
 safes=safes.filter(s=>(s.chainId??1)===chainId);
 const rows=projectDirectory.map(project=>{
  const dedicated=safes.find(s=>[project.id,...project.aliases].includes(s.project));
  const safe=dedicated||safes.find(s=>project.rootName&&s.name===project.rootName);
  return {...project,safe:safe||null,shared:!dedicated&&project.rootName==='bittrees.eth'};
 });
 for(const safe of safes.filter(s=>s.project&&!rows.some(r=>r.safe===s)))rows.push({id:safe.project,label:safe.label||safe.name,kind:'Project',safe,shared:false});
 return rows;
}
