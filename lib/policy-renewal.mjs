export function renewGrants(document, grantIds, now = Date.now()) {
  if (!Array.isArray(grantIds) || new Set(grantIds).size !== grantIds.length || grantIds.some(id => !document.grants.some(g => g.id === id))) throw Error('Select existing grants once each');
  if (!Number.isFinite(Date.parse(document.expiresAt)) || Date.parse(document.expiresAt) <= now) throw Error('Choose a future policy expiry');
  return {...document, grants: document.grants.map(g => grantIds.includes(g.id) ? {...g, expiresAt: document.expiresAt} : {...g})};
}
