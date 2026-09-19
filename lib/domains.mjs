import { normalize } from 'viem/ens';
export function canonicalDomain(v){const n=normalize(v.trim());if(n!=='bittrees.eth'&&!n.endsWith('.bittrees.eth'))throw Error('Bittrees domain required');return n;}
