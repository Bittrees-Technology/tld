import {createHash} from 'node:crypto';
import {keccak256, parseAbi, toBytes} from 'viem';
import {z} from 'zod';
import {canonical} from '../shared/signed-action.mjs';
import {fail} from './policy.mjs';

const uint64 = z.string().regex(/^[1-9][0-9]{0,19}$/).refine(value => BigInt(value) < 2n ** 64n);
const hash = z.string().regex(/^0x[a-f0-9]{64}$/);
const address = z.string().regex(/^0x[a-f0-9]{40}$/);
const project = z.string().regex(/^[a-z][a-z0-9-]{0,47}$/);
const definition = z.object({
  role: z.enum(['editor', 'reviewer']),
  capabilities: hash,
  version: uint64,
  adminAssignable: z.literal(true),
  enabled: z.literal(true),
}).strict();
const operational = z.object({
  project,
  subject: hash,
  role: hash,
  issuer: address,
  authority: z.number().int().min(1).max(3),
  expiresAt: uint64,
  definitionVersion: uint64,
}).strict();

export function definitionTransitionSchema(v1) {
  return v1.extend({
    version: z.literal(2),
    previousEpoch: uint64,
    projects: v1.shape.projects.element.extend({epoch: uint64}).array().min(1).max(64),
    definitions: definition.array().length(2),
    operationalAppointments: operational.array().max(128),
  });
}

export function validateDefinitionTransition(r, projects) {
  const keys = new Set(r.operationalAppointments.map(a => [a.project, a.subject, a.role].join(':')));
  if (!projects.has('crypto-directory') || new Set(r.definitions.map(d => d.role)).size !== 2 ||
      keys.size !== r.operationalAppointments.length ||
      r.operationalAppointments.some(a => !projects.has(a.project))) {
    throw fail('Invalid registry definition or operational appointment requirements', 400);
  }
}

export function definitionTransitionCommitment(r) {
  return createHash('sha256').update('Bittrees registry transition v2\n' + canonical(r)).digest('hex');
}

// Only an independently reviewed, complete continuity package may enable v2.
// An empty operational list is acceptable only if complete history proves it.
export function requireReviewedContinuity(r) {
  if (process.env.TLD_REVIEWED_REGISTRY_TRANSITION_V2 !== definitionTransitionCommitment(r)) {
    throw fail('Definition-aware activation requires a reviewed complete registry roster', 409);
  }
}

export const definitionAbi = parseAbi([
  'function policyEpoch() view returns (uint64)',
  'function definitions(bytes32,bytes32) view returns (bytes32,uint64,bool,bool)',
  'function assignments(bytes32,bytes32,bytes32) view returns (address,uint8,uint64,uint64,uint64,uint64,uint64)',
  'function hasRole(bytes32,bytes32,bytes32) view returns (bool)',
]);

export function definitionChecks(r, projectKey, read, check) {
  const epoch = BigInt(r.previousEpoch) + 1n;
  const projects = new Map(r.projects.map(p => [p.id, BigInt(p.epoch)]));
  return [
    async () => check(await read('policyEpoch') === epoch),
    ...r.definitions.map(d => async () => {
      const role = keccak256(toBytes('bittrees.project.crypto-directory.role.' + d.role + '.v1'));
      const [capabilities, version, adminAssignable, enabled] =
        await read('definitions', [projectKey('crypto-directory'), role]);
      check(capabilities === d.capabilities && version === BigInt(d.version) &&
        adminAssignable === d.adminAssignable && enabled === d.enabled);
    }),
    ...r.operationalAppointments.map(a => async () => {
      const args = [projectKey(a.project), a.subject, a.role];
      const [active, raw] = await Promise.all([read('hasRole', args), read('assignments', args)]);
      const [issuer, authority, , expiry, policyEpoch, projectEpoch, version] = raw;
      check(active && issuer.toLowerCase() === a.issuer && authority === a.authority &&
        expiry === BigInt(a.expiresAt) && policyEpoch === epoch &&
        projectEpoch === projects.get(a.project) && version === BigInt(a.definitionVersion));
    }),
  ];
}
