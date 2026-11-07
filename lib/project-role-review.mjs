import {createPublicClient, http} from 'viem';
import {mainnet} from 'viem/chains';
import {fail} from './policy.mjs';
import {projectRolePackageCommitment, verifyProjectRolePackage} from './project-role-package.mjs';

const digestPattern = /^[a-f0-9]{64}$/;
const enabled = () => digestPattern.test(process.env.TLD_REVIEWED_PROJECT_ROLE_PACKAGE ?? '');

export function projectRolePackageStatus() {
  return {version:1, configured:enabled(), mode:'read-only-finality-verification'};
}

function publicClient(url) {
  return createPublicClient({chain:mainnet,ccipRead:false,transport:http(url,{timeout:8000,retryCount:0})});
}

export async function verifyProjectRoleExecution(sql, body, {verifyRoot, verify=verifyProjectRolePackage}={}) {
  if (!enabled()) throw fail('Project role package verification is awaiting a reviewed baseline',409);
  const input = body?.package, transactionHash = body?.transactionHash;
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      typeof transactionHash !== 'string' || !/^0x[a-f0-9]{64}$/i.test(transactionHash) ||
      Buffer.byteLength(JSON.stringify(input)) > 48000) {
    throw fail('Supply the reviewed project role package and Ethereum execution hash');
  }
  if (projectRolePackageCommitment(input) !== process.env.TLD_REVIEWED_PROJECT_ROLE_PACKAGE) {
    throw fail('Project role package does not match the reviewed baseline',409);
  }
  const digest = input.transition?.previousPolicyDigest;
  const readHead = async () => (await sql`SELECT revision,digest FROM roles_authority_head WHERE singleton=true`)[0];
  const before = await readHead();
  if (!before || before.digest !== digest) throw fail('Shared policy changed after project role review',409);
  await verifyRoot();
  const proof = await verify(input,transactionHash,{
    client:publicClient('https://ethereum.publicnode.com'),
    historyClient:publicClient('https://rpc.flashbots.net'),
  });
  const after = await readHead();
  if (after?.digest !== digest || after.revision !== before.revision) {
    throw fail('Shared policy changed during project role verification',409);
  }
  return {verified:true,revision:before.revision,proof};
}
