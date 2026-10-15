import {roleCatalog,boundaryKey} from './role-catalog.mjs';
export const administrationBoundaries=roleCatalog.roles.map(r=>({name:r.name,roleId:r.id,scope:r.scope,resource:r.permissions.length?r.permissions[0].resource:'membership'}));
export function administrationTemplate(document,{principal,roleIds,depth}) {
 if(typeof principal!=='string'||!/^0x[a-f0-9]{40}$/.test(principal)||!Number.isInteger(depth)||depth<0||depth>3||!Array.isArray(roleIds)||!roleIds.length||new Set(roleIds).size!==roleIds.length||roleIds.some(id=>!administrationBoundaries.some(b=>b.roleId===id)))throw Object.assign(Error('Choose an exact wallet, catalog roles and delegation depth from zero to three.'),{status:400});
 const next=structuredClone(document),id='role-admin.operator.'+principal.slice(2);
 next.scopes=next.scopes.filter(s=>s.id!=='role-admin').concat({id:'role-admin',domain:'bittrees.eth',mode:'roles-authoritative'});
 next.roles=next.roles.filter(r=>r.id!==id).concat({id,scope:'role-admin',actions:['roles.assign','roles.delegate.'+depth],authentication:'wallet'});
 next.grants=next.grants.filter(g=>g.id!==id).concat({id,role:id,principal,expiresAt:next.expiresAt,resources:roleIds.map(roleId=>{const {name,...b}=administrationBoundaries.find(b=>b.roleId===roleId);return boundaryKey(b);})});
 return next;
}
