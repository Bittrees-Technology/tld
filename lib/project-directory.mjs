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
 ['workflow','Workflows','Project',null,['workflows']],
 ['index','Bittrees Index'],['calendar','Calendar'],['spacetrader','SpaceTrader'],['bbrf-pt','BBRF Portugal'],
 ['ecrypt','Ecrypt'],['cryptoalegre','CryptoAlegre'],['builders-advocacy-group','Builders Advocacy Group'],['treeswap','TreeSwap']
].map(([id,label,kind='Project',rootName=null,aliases=[]])=>({id,label,kind,rootName,aliases,
 website:({ 'bittrees-org':'https://bittrees.org',spacetrader:'https://captain.bittrees.org',cryptoalegre:'https://ca.bittrees.org','builders-advocacy-group':'https://www.buildersadvocacy.org',nftfactory:'https://nftfactory.org','crypto-directory':'https://cryptodirectory.eth.limo','id-agent-control-center':'https://idacc.bittrees.org',chat:'https://chirpy.bittrees.org',technology:'https://gov.bittrees.org',business:'https://gov.bittrees.org',community:'https://gov.bittrees.org' })[id]||`https://${id}.bittrees.org`,
 ens:({'bittrees-org':'bittrees.eth',nftfactory:'nftfactory.eth','crypto-directory':'cryptodirectory.eth','id-agent-control-center':'idacc.bittrees.eth'})[id]||`${id}.bittrees.eth`
}));
export function projectSafeDirectory(safes=[],chainId=1,overrides=[]){
 safes=safes.filter(s=>(s.chainId??1)===chainId);
 const rows=projectDirectory.map(base=>{
  const project={...base,...overrides.find(p=>p.project===base.id)};
  const dedicated=safes.find(s=>[project.id,...project.aliases].includes(s.project));
  const safe=dedicated||safes.find(s=>project.rootName&&s.name===project.rootName);
  return {...project,ens:overrides.some(p=>p.project===base.id)?project.ens:(['nftfactory','tld','bittrees-org'].includes(base.id)?project.ens:(dedicated?.ens||project.ens)),safe:safe||null,shared:!dedicated&&project.rootName==='bittrees.eth'};
 });
 for(const safe of safes.filter(s=>s.project&&!rows.some(r=>r.safe===s)))rows.push({id:safe.project,label:safe.label||safe.name,kind:'Project',ens:safe.ens,website:null,...overrides.find(p=>p.project===safe.project),safe,shared:false});
 return rows;
}
