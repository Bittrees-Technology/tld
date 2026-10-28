import {canonical} from '../shared/signed-action.mjs';
import {roleCatalog,boundaryKey} from './role-catalog.mjs';
// Review helpers only: never activate a policy or carry authority automatically.
export {renewGrants} from './policy-renewal.mjs';
export function policyImpact(current, next, administration = {}, now = Date.now()) {
  const previous = new Map((current?.grants || []).map(g => [g.id, g]));
  const grants = next.grants.map(g => ({id:g.id, principal:g.principal, role:g.role, expiresAt:g.expiresAt,
    change:!previous.has(g.id)?'added':canonical(previous.get(g.id))===canonical(g)?'unchanged':'changed',
    expiresBeforePolicy:Date.parse(g.expiresAt)<Date.parse(next.expiresAt), expired:Date.parse(g.expiresAt)<=now}));
  const active = rows => (rows || []).filter(r => !r.revokedAt && Date.parse(r.expiresAt)>now).map(r=>({id:r.id, principal:r.principal, expiresAt:r.expiresAt}));
  const approvedResources=new Set(next.grants.filter(g=>next.roles?.find(r=>r.id===g.role)?.scope==='role-admin').flatMap(g=>g.resources));
  const missingSourceScopes=[...new Set(roleCatalog.roles.filter(r=>approvedResources.has(boundaryKey({roleId:r.id,scope:r.scope,resource:r.permissions.length?r.permissions[0].resource:'membership'}))).flatMap(r=>r.permissions.map(p=>p.source)))].filter(id=>!(next.scopes||[]).some(s=>s.id===id&&s.mode==='roles-authoritative'));
  const previousLeases=new Map((current?.mcpLeases||[]).map(x=>[x.id,x]));
  const mcpLeases=(next.mcpLeases||[]).map(x=>({...x,change:!previousLeases.has(x.id)?'added':canonical(previousLeases.get(x.id))===canonical(x)?'unchanged':'changed'}));
  const beforePersonal=current?.personalWorkflows??null,afterPersonal=next.personalWorkflows??null;
  const personalWorkflows={previous:beforePersonal,next:afterPersonal,change:canonical(beforePersonal)===canonical(afterPersonal)?'unchanged':!beforePersonal?'added':!afterPersonal?'removed':'changed'};
  return {grants, mcpLeases, personalWorkflows, removedLeaseIds:[...previousLeases.keys()].filter(id=>!mcpLeases.some(x=>x.id===id)), missingSourceScopes, removedGrantIds:[...previous.keys()].filter(id=>!next.grants.some(g=>g.id===id)),
    removedScopes:(current?.scopes||[]).filter(s=>!(next.scopes||[]).some(n=>n.id===s.id&&n.mode===s.mode)).map(s=>s.id),
    delegationsRequiringReview:active(administration.delegations), assignmentsRequiringReview:active(administration.assignments),
    safeApprovalRequired:true, notice:'A replacement policy invalidates digest-bound delegations, assignments and active MCP leases. Lease IDs are single-use; carrying an old ID cannot restart its clock. Reissue them under the new approved policy after review. Grant renewal is an explicit draft edit; nothing is activated here.'};
}
