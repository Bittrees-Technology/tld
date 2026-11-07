import {createHash} from 'node:crypto';
import {concatHex, decodeEventLog, decodeFunctionData, encodeFunctionData, encodePacked, keccak256, parseAbi, size, toBytes} from 'viem';
import {canonical} from '../shared/signed-action.mjs';
import {controllerReceipt} from './controller-receipt.mjs';
import {ROOT, fail} from './policy.mjs';
import {parseRegistryTransition, REGISTRY_RELEASE} from './registry-transition.mjs';

const MULTISEND = '0x9641d764fc13c8b624c04430c7356c1c7c8102e2';
const IMPLEMENTATION_SLOT = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
const ZERO = '0x' + '0'.repeat(40);
const hash = /^0x[a-f0-9]{64}$/;
const projectKey = id => keccak256(toBytes('bittrees.project.' + id + '.v1'));
const roleKey = role => keccak256(toBytes('bittrees.project.crypto-directory.role.' + role + '.v1'));
const abi = parseAbi([
  'function ROOT() view returns(address)',
  'function policyDigest() view returns(bytes32)',
  'function policyEpoch() view returns(uint64)',
  'function policyExpiresAt() view returns(uint64)',
  'function paused() view returns(bool)',
  'function projects(bytes32) view returns(bytes32,uint64,bool)',
  'function definitions(bytes32,bytes32) view returns(bytes32,uint64,bool,bool)',
  'function isSuperadmin(bytes32,address) view returns(bool)',
  'function isAdmin(bytes32,address) view returns(bool)',
  'function superadmins(bytes32,address) view returns(uint64,uint64,uint64,uint64,uint64)',
  'function administrators(bytes32,address) view returns(address,uint64,uint64,uint64,uint64,uint64)',
  'function setProject(bytes32,bytes32,bool)',
  'function defineRole(bytes32,bytes32,bytes32,bool,bool)',
  'function appointSuperadmin(bytes32,address,uint64)',
  'function assignAdmin(bytes32,address,uint64)',
  'function multiSend(bytes)',
  'function execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)',
  'function getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256) view returns(bytes32)',
  'event ExecutionSuccess(bytes32 txHash,uint256 payment)',
]);
const indexedSuccess = parseAbi(['event ExecutionSuccess(bytes32 indexed txHash,uint256 payment)']);
const json = value => JSON.stringify(value, (_, v) => typeof v === 'bigint' ? String(v) : v);
const check = condition => {
  if (!condition) throw fail('Project-only registry execution or continuity evidence did not match the reviewed package', 409);
};

export function projectRolePackageCommitment(input) {
  return createHash('sha256').update('Bittrees CryptoDirectory project role package v1\n' + canonical(input)).digest('hex');
}

function transactionArgs(r) {
  const cd = r.projects.find(p => p.id === 'crypto-directory'), key = projectKey(cd.id);
  const appointments = r.appointments.filter(a => a.project === cd.id);
  const superadmin = appointments.find(a => a.role === 'superadmin');
  const admin = appointments.find(a => a.role === 'admin');
  check(appointments.length === 2 && superadmin && admin?.parent === ZERO);
  const call = (functionName, args) => {
    const data = encodeFunctionData({abi, functionName, args});
    return encodePacked(['uint8','address','uint256','uint256','bytes'], [0,r.registry,0n,BigInt(size(data)),data]);
  };
  const calls = [
    call('setProject', [key,cd.manifest,true]),
    ...r.definitions.map(d => call('defineRole', [key,roleKey(d.role),d.capabilities,true,true])),
    call('appointSuperadmin', [key,superadmin.wallet,BigInt(superadmin.expiresAt)]),
    call('assignAdmin', [key,admin.wallet,BigInt(admin.expiresAt)]),
  ];
  return [MULTISEND,0n,encodeFunctionData({abi,functionName:'multiSend',args:[concatHex(calls)]}),1,0n,0n,0n,ZERO,ZERO];
}

async function readState(client, r, blockNumber, release) {
  const [proxy, implementation, code] = await Promise.all([
    client.getCode({address:r.registry,blockNumber}),
    client.getStorageAt({address:r.registry,slot:IMPLEMENTATION_SLOT,blockNumber}),
    client.getCode({address:release.implementation,blockNumber}),
  ]);
  check(proxy && keccak256(proxy) === release.runtimeCodeHash &&
    implementation?.slice(-40).toLowerCase() === release.implementation.slice(2).toLowerCase() &&
    code && keccak256(code) === release.implementationCodeHash);
  const read = (functionName,args=[]) => ({address:r.registry,abi,functionName,args});
  return client.multicall({blockNumber,allowFailure:false,batchSize:8000,contracts:[
    ...['ROOT','policyDigest','policyEpoch','policyExpiresAt','paused'].map(fn => read(fn)),
    ...r.projects.map(p => read('projects',[projectKey(p.id)])),
    ...r.appointments.flatMap(a => {
      const s = a.role === 'superadmin', args = [projectKey(a.project),a.wallet];
      return [read(s?'isSuperadmin':'isAdmin',args),read(s?'superadmins':'administrators',args)];
    }),
    ...r.absentAdmins.map(a => read('isAdmin',[projectKey(a.project),a.wallet])),
    ...r.definitions.map(d => read('definitions',[projectKey('crypto-directory'),roleKey(d.role)])),
  ]});
}

function successor(before, r, oldManifest) {
  const [root,digest,epoch,expiry,paused] = before;
  check(root.toLowerCase() === ROOT && digest === '0x'+r.previousPolicyDigest &&
    epoch === BigInt(r.previousEpoch) && expiry === 2n**64n-1n && !paused);
  const after = structuredClone(before);
  let i = 5;
  for (const p of r.projects) {
    const changed = p.id === 'crypto-directory', nextEpoch = BigInt(p.epoch);
    check(json(before[i]) === json([changed?oldManifest:p.manifest,nextEpoch-(changed?1n:0n),true]));
    if (changed) after[i] = [p.manifest,nextEpoch,true];
    i++;
  }
  for (const a of r.appointments) {
    const s = a.role === 'superadmin', cd = a.project === 'crypto-directory';
    const row = before[i+1], epochIndex = s?4:5;
    const project = r.projects.find(p => p.id === a.project);
    check(before[i] === true && String(row[s?0:2]) === a.expiresAt &&
      row[s?3:4] === epoch && row[epochIndex] === BigInt(project.epoch)-(cd?1n:0n) &&
      (s || row[0].toLowerCase() === a.parent));
    if (cd) {
      after[i+1][s?1:3]++;
      after[i+1][epochIndex]++;
    }
    i += 2;
  }
  for (const _ of r.absentAdmins) check(before[i++] === false);
  for (const d of r.definitions) {
    check(json(before[i]) === json(['0x'+'0'.repeat(64),0n,false,false]) && d.version === '1');
    after[i++] = [d.capabilities,1n,true,true];
  }
  return after;
}

const logKey = l => json([l.blockNumber,l.blockHash,l.transactionHash,l.logIndex,l.address.toLowerCase(),l.topics,l.data]);

// Offline candidate. No preparation, activation, database or HTTP route calls it.
// A full, independently reviewed baseline is pinned outside the request.
export async function verifyProjectRolePackage(input, transactionHash, {client, historyClient, release=REGISTRY_RELEASE}={}) {
  check(process.env.TLD_REVIEWED_PROJECT_ROLE_PACKAGE === projectRolePackageCommitment(input));
  const {baselineBlock,baselineHash,oldManifest,safeTxHash,nonce,transition} = input;
  check(hash.test(baselineHash) && hash.test(oldManifest) && hash.test(safeTxHash) &&
    typeof baselineBlock === 'string' && /^[1-9][0-9]{0,11}$/.test(baselineBlock) &&
    Number.isSafeInteger(nonce) && nonce >= 0 && client && historyClient && client !== historyClient);
  const r = parseRegistryTransition(transition);
  check(r.version === 2 && r.projects.length === 36 && r.appointments.length === 64 &&
    r.absentAdmins.length === 8 && !r.operationalAppointments.length &&
    r.projects.find(p => p.id === 'crypto-directory').manifest !== oldManifest);
  const args = transactionArgs(r);
  const [chain, historyChain, receipt, final, latest, base] = await Promise.all([
    client.getChainId(), historyClient.getChainId(), controllerReceipt(transactionHash,client),
    client.getBlock({blockTag:'finalized'}),client.getBlock({blockTag:'latest'}),
    client.getBlock({blockNumber:BigInt(baselineBlock)}),
  ]);
  check(chain === 1 && historyChain === 1 && base.number === BigInt(baselineBlock) && base.hash === baselineHash && receipt.status === 'success' &&
    base.number < receipt.blockNumber && receipt.blockNumber <= final.number && final.number <= latest.number &&
    latest.number-base.number <= 4998n && Math.abs(Date.now()-Number(latest.timestamp)*1000)<60000);
  const [block, transaction] = await Promise.all([
    client.getBlock({blockNumber:receipt.blockNumber}),client.getTransaction({hash:transactionHash}),
  ]);
  check(block.hash === receipt.blockHash && transaction.blockHash === block.hash &&
    transaction.hash.toLowerCase() === transactionHash.toLowerCase() &&
    block.transactions.some(h => h.toLowerCase() === transactionHash.toLowerCase()) && transaction.to?.toLowerCase() === ROOT && transaction.value === 0n);
  const decoded = decodeFunctionData({abi,data:transaction.input});
  check(decoded.functionName === 'execTransaction' &&
    json(decoded.args.slice(0,9).map(v=>typeof v==='string'?v.toLowerCase():v)) === json(args));
  const expectedHash = await client.readContract({address:ROOT,abi,functionName:'getTransactionHash',args:[...args,BigInt(nonce)],blockNumber:receipt.blockNumber});
  check(expectedHash === safeTxHash && receipt.logs.some(log => {
    if (log.address.toLowerCase() !== ROOT) return false;
    try {
      const event = decodeEventLog({abi:log.topics.length===2?indexedSuccess:abi,topics:log.topics,data:log.data});
      return event.eventName === 'ExecutionSuccess' && event.args.txHash === safeTxHash;
    } catch { return false; }
  }));
  const query = {address:r.registry,fromBlock:base.number+1n,toBlock:latest.number};
  const expectedLogs = receipt.logs.filter(l=>l.address.toLowerCase()===r.registry).map(logKey).sort();
  check(expectedLogs.length === 5);
  const [direct, independent, before, finalState, latestState] = await Promise.all([
    client.getLogs(query),historyClient.getLogs(query),readState(client,r,base.number,release),
    readState(client,r,final.number,release),readState(client,r,latest.number,release),
  ]);
  for (const logs of [direct,independent]) check(json(logs.map(logKey).sort()) === json(expectedLogs));
  const expected = json(successor(before,r,oldManifest));
  check(json(finalState) === expected && json(latestState) === expected);
  for (const anchor of [base,block,final,latest]) {
    check((await client.getBlock({blockNumber:anchor.number})).hash === anchor.hash);
  }
  return {transactionHash,safeTxHash,nonce,globalEpoch:r.previousEpoch,policyDigest:r.previousPolicyDigest,
    finalizedBlock:String(final.number),latestBlock:String(latest.number),projects:36,appointments:64,absentAdmins:8,definitions:2};
}
