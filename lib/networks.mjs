// Chain IDs and services verified against each chain's docs and Safe Config Service.
export const NETWORKS=[
 {id:1,name:'Ethereum',testnet:false,short:'eth',rpc:'https://ethereum-rpc.publicnode.com',env:'ETH_RPC_URL',explorer:'https://etherscan.io'},
 {id:8453,name:'Base',testnet:false,short:'base',rpc:'https://mainnet.base.org',env:'BASE_RPC_URL',explorer:'https://basescan.org'},
 {id:4663,name:'Robinhood',testnet:false,short:'robinhood',rpc:'https://rpc.mainnet.chain.robinhood.com',env:'ROBINHOOD_RPC_URL',explorer:'https://robinhoodchain.blockscout.com'},
 {id:11155111,name:'Ethereum Sepolia',testnet:true,short:'sep',rpc:'https://ethereum-sepolia-rpc.publicnode.com',env:'SEPOLIA_RPC_URL',explorer:'https://sepolia.etherscan.io'},
 {id:84532,name:'Base Sepolia',testnet:true,short:'basesep',rpc:'https://sepolia.base.org',env:'BASE_SEPOLIA_RPC_URL',explorer:'https://sepolia.basescan.org'},
 {id:46630,name:'Robinhood Testnet',testnet:true,short:'robinhood-testnet',rpc:'https://rpc.testnet.chain.robinhood.com',env:'ROBINHOOD_TESTNET_RPC_URL',explorer:'https://explorer.testnet.chain.robinhood.com'}
];
export function networkFor(value=1){const network=NETWORKS.find(n=>n.id===Number(value));if(!network){const error=Error('Choose a supported network');error.status=400;throw error}return network;}
export const safeUrl=(address,chainId=1)=>`https://app.safe.global/home?safe=${networkFor(chainId).short}:${address}`;
