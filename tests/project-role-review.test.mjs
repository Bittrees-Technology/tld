import test from 'node:test';
import assert from 'node:assert/strict';
import {projectRolePackageCommitment} from '../lib/project-role-package.mjs';
import {projectRolePackageStatus, verifyProjectRoleExecution} from '../lib/project-role-review.mjs';

const pin='TLD_REVIEWED_PROJECT_ROLE_PACKAGE';
const digest='a'.repeat(64);
const body={package:{transition:{previousPolicyDigest:digest}},transactionHash:'0x'+'b'.repeat(64)};

test('project role verification stays offline until an exact package is pinned',async t=>{
  const saved=process.env[pin];
  t.after(()=>saved===undefined?delete process.env[pin]:process.env[pin]=saved);
  delete process.env[pin];
  const forbidden=()=>assert.fail('Disabled or invalid verification must not access the database or RPC');
  assert.equal(projectRolePackageStatus().configured,false);
  await assert.rejects(()=>verifyProjectRoleExecution(forbidden,body),e=>e.status===409);
  process.env[pin]=projectRolePackageCommitment(body.package);
  assert.equal(projectRolePackageStatus().configured,true);
  await assert.rejects(()=>verifyProjectRoleExecution(forbidden,{...body,package:{...body.package,nonce:80}}),e=>e.status===409);
  await assert.rejects(()=>verifyProjectRoleExecution(forbidden,{...body,transactionHash:'bad'}),e=>e.status===400);
});

test('project role proof requires the same authenticated policy head before and after verification',async t=>{
  const saved=process.env[pin];
  t.after(()=>saved===undefined?delete process.env[pin]:process.env[pin]=saved);
  process.env[pin]=projectRolePackageCommitment(body.package);
  let reads=0, chainChecks=0, rootChecks=0, head={revision:30,digest};
  const sql=async parts=>{
    assert.match(parts[0],/^SELECT revision,digest FROM roles_authority_head/);
    reads++;
    return [head];
  };
  const verifyRoot=async()=>{rootChecks++;};
  const verify=async(input,hash)=>{
    chainChecks++;
    assert.deepEqual(input,body.package);
    assert.equal(hash,body.transactionHash);
    return {appointments:64};
  };
  const options={verifyRoot,verify};
  assert.deepEqual(await verifyProjectRoleExecution(sql,body,options),
    {verified:true,revision:30,proof:{appointments:64}});
  assert.deepEqual([reads,rootChecks,chainChecks],[2,1,1]);
  head={revision:31,digest:'other'};
  await assert.rejects(()=>verifyProjectRoleExecution(sql,body,options),/changed after/);
  assert.equal(chainChecks,1);
  head={revision:30,digest};
  await assert.rejects(()=>verifyProjectRoleExecution(sql,body,{verifyRoot,verify:async()=>{
    head={revision:31,digest:'other'};
    return {appointments:64};
  }}),/changed during/);
});
