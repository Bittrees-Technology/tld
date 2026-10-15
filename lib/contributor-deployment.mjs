import {decodeFunctionData,getCreate2Address,keccak256,parseAbi} from 'viem';
import deployment from '../shared/contributor-deployment.json' with {type:'json'};
import {ROOT,fail} from './policy.mjs';
const abi=parseAbi(['function performCreate2(uint256 value,bytes deploymentData,bytes32 salt) payable returns(address newContract)']);
export async function contributorDeployment(safe,client){
 if(String(safe).toLowerCase()!==ROOT)throw fail('Deploy the contributor contract from bittrees.eth only.');
 if(await client.getChainId()!==1)throw fail('Ethereum mainnet is required.',503);
 const tx=deployment.safeTransaction;
 const decoded=decodeFunctionData({abi,data:tx.data});
 const [value,initCode,salt]=decoded.args;
 if(deployment.root.toLowerCase()!==ROOT||deployment.chainId!==1||tx.operation!==1||tx.value!=='0'||tx.to.toLowerCase()!==deployment.createCall.toLowerCase()||decoded.functionName!=='performCreate2'||value!==0n||salt!==deployment.salt||keccak256(initCode)!==deployment.initCodeHash||getCreate2Address({from:ROOT,salt,bytecode:initCode}).toLowerCase()!==deployment.contract.toLowerCase())throw fail('Deployment package verification failed.',503);
 const [helper,existing]=await Promise.all([client.getCode({address:deployment.createCall}),client.getCode({address:deployment.contract})]);
 if(!helper||keccak256(helper)!==deployment.createCallCodeHash)throw fail('Safe deployment helper code changed.',503);
 if(existing&&existing!=='0x')throw fail(keccak256(existing)===deployment.codeHash?'The contributor contract is already deployed. Do not deploy it again.':'Unexpected code exists at the contributor address.',409);
 return {transaction:{...tx},deployment:{contract:deployment.contract,codeHash:deployment.codeHash,root:deployment.root,rolesSigner:deployment.rolesSigner,estimatedGas:deployment.estimatedGas}};
}
