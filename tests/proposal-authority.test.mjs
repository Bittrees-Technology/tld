import test from 'node:test';
import assert from 'node:assert/strict';
import { prepareController, prepareProjectPackage } from '../lib/controller.mjs';
import { initial, ROOT, SOURCES } from '../lib/policy.mjs';
import { preparationOptions, requirePreparation, safeResource } from '../lib/proposal-authority.mjs';
import { registeredSafes } from '../lib/safes.mjs';
import { verifyPackageState } from '../lib/project-package.mjs';

const actor = '0x' + '1'.repeat(40);
const address = '0x' + '2'.repeat(40);
const state = {revision: 0, document: initial()};
const input = {project: 'crm', label: 'CRM', ens: 'crm.bittrees.eth', address};
const denied = {status: 403};
const expiry = new Date(Date.now() + 600000).toISOString();
function policy(resources = ['project:crm'], actions = ['tld.proposal.prepare'], scope = 'tld') {
  return {
    revision: 1, expiresAt: expiry, suspensions: [],
    scopes: [{id: scope, mode: 'roles-authoritative'}],
    roles: [{id: 'admin', scope, actions, authentication: 'wallet'}],
    grants: [{principal: actor, role: 'admin', resources, expiresAt: expiry}],
  };
}
function database(document) {
  return async strings => {
    const query = strings.join('?');
    if (query.includes('JOIN roles_authority_policies')) return document ? [{document}] : [];
    if (query.includes('SELECT revision,digest')) return [{revision: 1, digest: 'head'}];
    if (query.includes('SELECT revision,document')) return [state];
    assert.fail('Unexpected database operation');
  };
}

test('project package rejects cross-project grants, generic Admin and missing TLD authority before preparation', async () => {
  const expired = policy();
  expired.grants[0].expiresAt = '2000-01-01T00:00:00Z';
  for (const active of [
    null, policy(['project:wallet']), policy(['workspace']), policy(['project:*']),
    policy(['project:crm'], ['project.admin'], 'ecosystem.wallet'),
    policy(['project:crm'], ['project.admin', 'site.write', 'roles.manage']),
    policy(['project:crm'], ['tld.proposal.prepare'], 'ecosystem.crm'),
    {...policy(), suspensions: [{scope: 'tld', principal: actor}]}, expired,
    {...policy(), expiresAt: '2000-01-01T00:00:00Z'},
  ]) {
    await assert.rejects(prepareProjectPackage(database(active), input, actor, state, {prepare: assert.fail}), denied);
  }
  await assert.rejects(prepareProjectPackage(database(policy()), input, ROOT, state), denied);
});

test('exact-project preparation reaches only the unsigned builder and rechecks authority after workspace load', async () => {
  const active = policy(), sql = database(active);
  const options = await preparationOptions(sql, actor, {manage: true}, registeredSafes(state.document));
  assert.deepEqual(options, {projects: ['crm'], workspace: false, policy: false, safes: []});
  let calls = 0;
  const prepare = async (db, config, principal, workspace) => {
    calls++;
    assert.equal(db, sql);
    assert.deepEqual(config, input);
    assert.equal(principal, actor);
    assert.equal(workspace, state);
    return {id: 'unsigned'};
  };
  assert.deepEqual(await prepareProjectPackage(sql, input, actor, state, {prepare}), {id: 'unsigned'});
  await assert.rejects(prepareProjectPackage(sql, {...input, document: active}, actor, state, {prepare}), denied);
  active.grants = [];
  await assert.rejects(prepareProjectPackage(sql, input, actor, state, {prepare}), denied);
  assert.equal(calls, 1);
});

test('a project grant allows an unsigned controller draft for that project only', async () => {
  const read = database(policy());
  const inserts = [];
  const sql = async (strings, ...values) => {
    if (!strings[0].includes('INSERT INTO tld_proposals')) return read(strings);
    inserts.push(values);
  };
  const action = {type: 'project.update', project: 'crm', label: 'CRM', ens: input.ens, website: null};
  const result = await prepareController(sql, {kind: 'workspace-action', action}, actor, state, {
    verify: async () => {},
    transaction: async () => ({safe: ROOT, safeTxHash: 'unsigned', transaction: {nonce: 1}}),
  });
  assert.equal(inserts.length, 1);
  assert.equal(inserts[0][1], actor);
  assert.deepEqual(JSON.parse(inserts[0][2]).action, action);
  assert.equal(result.signature, undefined);
  assert.deepEqual(state.document, initial());
});

test('policy read failure leaves review available and preparation closed', async () => {
  const unavailable = async () => { throw Error('unavailable'); };
  const options = await preparationOptions(unavailable, actor, {manage: true}, registeredSafes(state.document));
  assert.deepEqual(options, {projects: [], workspace: false, policy: false, safes: []});
  await assert.rejects(prepareProjectPackage(unavailable, input, actor, state, {prepare: assert.fail}), /unavailable/);
});

test('controller checks every registration and separates workspace and policy from project grants', async () => {
  const sql = database(policy());
  const workspace = action => prepareController(sql, {kind: 'workspace-action', action}, actor, state, {verify: assert.fail});
  for (const type of ['safe.register', 'safe.update', 'project.update'])
    await assert.rejects(workspace({type, project: 'wallet'}), denied);
  await assert.rejects(workspace({type: 'safe.register-batch', safes: [input, {...input, project: 'wallet'}]}), denied);
  await assert.rejects(workspace({type: 'role.create', project: 'crm'}), denied);
  await assert.rejects(prepareController(sql, {kind: 'shared-policy', document: policy()}, actor, state), denied);
});

test('Safe preparation uses the registered network and address, including protected controller addresses', async () => {
  const safes = registeredSafes({projectSafes: [input, {...input, chainId: 8453, project: 'wallet'}]});
  const check = (chain, safe) => requirePreparation(database(policy()), actor, [safeResource(safes, chain, safe)]);
  await check(1, address);
  await assert.rejects(check(8453, address), denied);
  await assert.rejects(check(1, ROOT), denied);
  assert.equal(safeResource(safes, 1, SOURCES[0].address), 'project:gov');
  assert.throws(() => safeResource(safes, 1, actor), denied);
  assert.throws(() => safeResource([...safes, input], 1, address), denied);
});

test('preparation authority cannot substitute for exact Safe owners or threshold', async () => {
  await requirePreparation(database(policy()), actor, ['project:crm']);
  const payload = {
    kind: 'project-package', version: 1, chainId: 1, audience: 'https://tld.bittrees.org',
    plan: {config: input, owners: [ROOT, actor], threshold: 2},
  };
  for (const [owners, threshold] of [[[ROOT, address], 2n], [[ROOT, actor], 1n]]) {
    const client = {readContract: async ({functionName}) => functionName === 'getOwners' ? owners : threshold};
    await assert.rejects(verifyPackageState(payload, 10n, {client}), /owners or threshold/);
  }
});
