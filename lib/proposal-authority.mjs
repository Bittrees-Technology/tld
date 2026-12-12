import { ROOT, SOURCES, fail } from './policy.mjs';
import { projectDirectory } from './project-directory.mjs';
import { currentPolicy, decide } from './shared-authority.mjs';
import { policyDeadline } from '../shared/policy-expiry.mjs';

const action = 'tld.proposal.prepare';
const projectId = /^[a-z][a-z0-9-]{1,47}$/;
const denied = () => fail('Explicit TLD proposal preparation access required for this target', 403);

export function projectResource(project) {
  if (typeof project !== 'string' || !projectId.test(project)) throw denied();
  return 'project:' + project;
}

// Derive targets from the operation being prepared, never a caller's scope or access flags.
export function controllerResources(input) {
  if (input.kind === 'shared-policy') return ['shared-policy'];
  if (input.kind !== 'workspace-action') throw denied();
  const a = input.action;
  switch (a?.type) {
    case 'safe.register':
    case 'safe.update':
    case 'project.update':
      return [projectResource(a.project)];
    case 'safe.register-batch':
      if (!Array.isArray(a.safes) || !a.safes.length || a.safes.length > 20) throw denied();
      return a.safes.map(s => projectResource(s?.project));
    case 'role.create':
    case 'permission.create':
    case 'grant.create':
    case 'status':
    case 'access':
    case 'entry.create':
      return ['workspace'];
    default:
      throw denied();
  }
}

export function safeResource(safes, chainId, address) {
  if (typeof address !== 'string') throw denied();
  const matches = safes.filter(s => (s.chainId ?? 1) === chainId && s.address === address.toLowerCase());
  if (matches.length !== 1) throw denied();
  const [safe] = matches;
  if (chainId === 1 && safe.address === ROOT) return 'root-safe';
  const source = chainId === 1 && SOURCES.find(s => s.address === safe.address);
  return projectResource(source ? source.name.split('.')[0] : safe.project);
}

function allowed(policy, principal, resource) {
  return decide(policy, { principal, scope: 'tld', action, resource }).allowed;
}

// The first role anywhere in the active policy to name the action ends the transition for everyone.
function allowsLegacyPreparation(policy, principal, legacyAccess) {
  return legacyAccess === true && policy != null &&
    policy.roles.every(role => Array.isArray(role.actions) && !role.actions.includes(action)) &&
    policyDeadline(policy.expiresAt) > Date.now() &&
    !policy.suspensions.some(s => s.scope === 'tld' && s.principal === principal);
}

export async function requirePreparation(sql, principal, resources, {legacyAccess = false} = {}) {
  const policy = await currentPolicy(sql);
  if (!resources.length) throw denied();
  if (allowsLegacyPreparation(policy, principal, legacyAccess)) return;
  if (!resources.every(resource => allowed(policy, principal, resource))) throw denied();
}

// Hints for the workspace only. Every preparation reads the active head again.
export async function preparationOptions(sql, principal, access, safes) {
  // An unavailable policy must not prevent a verified reader from reviewing existing proposals.
  const policy = await currentPolicy(sql).catch(() => null);
  if (!policy) return {projects: [], policy: false, workspace: false, safes: []};
  const legacy = allowsLegacyPreparation(policy, principal, Boolean(access.write || access.manage));
  const canPrepare = resource => legacy || allowed(policy, principal, resource);
  const projects = new Set();
  if (legacy) {
    for (const {id} of projectDirectory) projects.add(id);
    for (const {project} of safes) if (project && projectId.test(project)) projects.add(project);
  } else if (access.write || access.manage) {
    for (const grant of policy.grants) {
      if (grant.principal !== principal) continue;
      for (const resource of grant.resources) {
        if (resource.startsWith('project:') && projectId.test(resource.slice(8)) && canPrepare(resource))
          projects.add(resource.slice(8));
      }
    }
  }
  return {
    projects: [...projects].sort(),
    policy: (access.write || access.manage) && canPrepare('shared-policy'),
    workspace: access.manage && canPrepare('workspace'),
    safes: safes.filter(s => canPrepare(safeResource(safes, s.chainId ?? 1, s.address)))
      .map(s => ({chainId: s.chainId ?? 1, address: s.address})),
  };
}
