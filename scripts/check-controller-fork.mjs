import {verifyWalletMessage} from '../lib/signatures.mjs';
import {spawn} from 'node:child_process';
import assert from 'node:assert/strict';
import {createPublicClient,createWalletClient,http,encodeFunctionData,pad,toHex,parseAbi,hashMessage} from 'viem';
import {mainnet} from 'viem/chains';
import {ROOT} from '../lib/policy.mjs';
import {safeAbi,policyTransaction,protocol} from '../lib/safes.mjs';
import {verifyExecution} from '../lib/controller.mjs';
const upstream=process.env.ETH_RPC_URL;if(!upstream)throw Error('RPC required');
const server=spawn('/Users/jhineline/.foundry/bin/anvil',['--fork-url',upstream,'--port','18547','--chain-id','1','--silent'],{stdio:'ignore'});
const url='http://127.0.0.1:18547',client=createPublicClient({chain:mainnet,transport:http(url,{timeout:120000,retryCount:0})});
try{
 let ready=false;for(let i=0;i<50;i++){try{await client.getBlockNumber();ready=true;break}catch{await new Promise(r=>setTimeout(r,300))}}if(!ready)throw Error('Fork startup failed');process.env.ETH_RPC_URL=url;
 const message='Bittrees isolated fork controller approval '+Date.now(),p=await policyTransaction(message,await (await protocol(ROOT)).getNonce()),owner='0xe5350d96fc3161bf5c385843ec5ee24e8b465b2f';
 assert.equal(await verifyWalletMessage({address:ROOT,message,signature:'0x'},client),false);
 await client.request({method:'anvil_impersonateAccount',params:[owner]});await client.request({method:'anvil_setBalance',params:[owner,toHex(10n**20n)]});
 const sig=pad(owner,{size:32})+'0'.repeat(64)+'01',t=p.transaction;
 const data=encodeFunctionData({abi:safeAbi,functionName:'execTransaction',args:[t.to,BigInt(t.value),t.data,t.operation,BigInt(t.safeTxGas),BigInt(t.baseGas),BigInt(t.gasPrice),t.gasToken,t.refundReceiver,sig]});
 const wallet=createWalletClient({chain:mainnet,transport:http(url,{timeout:120000,retryCount:0}),account:owner});const hash=await wallet.sendTransaction({to:ROOT,data,gas:1000000n});const receipt=await client.waitForTransactionReceipt({hash});assert.equal(receipt.status,'success');
 assert.equal(await verifyWalletMessage({address:ROOT,message,signature:'0x'},client),true);
 assert.equal(await verifyWalletMessage({address:ROOT,message:message+'tampered',signature:'0x'},client),false);
 await client.request({method:'anvil_mine',params:['0x41']});
 const proof=await verifyExecution({safe_tx_hash:p.safeTxHash,message},hash,{client,verify:async()=>{}});assert.equal(proof.transactionHash,hash);
 await assert.rejects(()=>verifyExecution({safe_tx_hash:'0x'+'f'.repeat(64),message},hash,{client,verify:async()=>{}}),/does not prove/);
 console.log('PASS: isolated fork executes real Safe SignMessageLib approval; exact-message EIP-1271 and finalized receipt proof succeed; tampered message / wrong proposal fail. No live transaction was sent.');
}finally{server.kill('SIGTERM');process.env.ETH_RPC_URL=upstream;}
