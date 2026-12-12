import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { boundaryKey, catalogDigest, catalogSupportsBoundary, roleCatalog } from '../lib/role-catalog.mjs';
import v5 from '../shared/role-catalog-policy-v5.json' with { type: 'json' };
import v6 from '../shared/role-catalog-policy-v6.json' with { type: 'json' };
import v7 from '../shared/role-catalog-policy-v7.json' with { type: 'json' };
import { canonical } from '../shared/signed-action.mjs';

for (const [version, catalog] of Object.entries({ v5, v6, v7 })) {
  test(`${version} digest supports its unchanged roles and excludes later additions`, () => {
    const digest = createHash('sha256').update(canonical(catalog)).digest('hex');
    const historicalIds = new Set(catalog.roles.map(role => role.id));
    for (const id of historicalIds) {
      assert.equal(catalogSupportsBoundary(digest, id), true, id);
    }
    for (const { id } of roleCatalog.roles) {
      if (!historicalIds.has(id)) assert.equal(catalogSupportsBoundary(digest, id), false, id);
    }
  });
}

test('TLD and Roles produce the same boundary key for every role', async t => {
  const repo = process.env.ROLES_REPO || resolve(import.meta.dirname, '../../roles-integration');
  const modulePath = resolve(repo, 'lib/role-catalog.mjs');
  if (!existsSync(modulePath)) {
    return t.skip(`Roles catalog unavailable at ${modulePath}. Set ROLES_REPO to the Roles checkout.`);
  }

  const roles = await import(pathToFileURL(modulePath));
  const ids = catalog => catalog.roles.map(role => role.id).sort();
  assert.deepEqual(ids(roleCatalog), ids(roles.roleCatalog));
  for (const { id, scope, permissions } of roles.roleCatalog.roles) {
    const boundary = { roleId: id, scope, resource: permissions[0]?.resource ?? 'membership' };
    assert.equal(boundaryKey(boundary), roles.boundaryKey(boundary), id);
  }
  assert.equal(catalogDigest, roles.catalogDigest);
});
