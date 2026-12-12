import {registryFixture} from './helpers/controller-registry-fixture.mjs';
import test from "node:test";
import assert from "node:assert/strict";
import { PGlite } from "@electric-sql/pglite";
import { readFile } from "node:fs/promises";
import {
  prepareController,
  validatePreparedPolicy,
} from "../lib/controller.mjs";
import { policyDigest } from "../lib/shared-authority.mjs";
import { ROOT, initial } from "../lib/policy.mjs";
test("Actual controller preparation saves only an unsigned proposal; shared authority and workspace do not change", async () => {
  const pg = new PGlite();
  await pg.exec(
    await readFile(new URL("../schema.sql", import.meta.url), "utf8"),
  );
  await pg.exec(
    "CREATE TABLE roles_administration(singleton boolean,document jsonb); CREATE TABLE roles_authority_head(singleton boolean,revision integer,digest text); CREATE TABLE roles_authority_policies(digest text,document jsonb); INSERT INTO roles_authority_head VALUES(true,0,NULL)",
  );
  const sql = (ss, ...vv) =>
    pg
      .query(
        ss.reduce((s, x, i) => s + (i ? "$" + i : "") + x, ""),
        vv,
      )
      .then((r) => r.rows);
  try {
    const state = { revision: 0, document: initial() };
    await sql`INSERT INTO tld_state(singleton,revision,document) VALUES(true,0,${JSON.stringify(state.document)}::jsonb)`;
    const now = Date.now(),
      document = {
        version: 1,
        audience: "https://roles.bittrees.org",
        chainId: 1,
        revision: 1,
        previousDigest: null,
        issuedAt: new Date(now).toISOString(),
        expiresAt: new Date(now + 600000).toISOString(),
        nonce: "a".repeat(64),
        scopes: [],
        roles: [],
        grants: [],
        suspensions: [],
      };
    // A proposed document cannot authorize its own preparation, even for the controller.
    await assert.rejects(
      prepareController(sql, { kind: "shared-policy", document }, ROOT, state),
      { status: 403 },
    );
    const active = {
      ...document,
      scopes: [{ id: "tld", domain: "bittrees.eth", mode: "roles-authoritative" }],
      roles: [{ id: "preparer", scope: "tld", actions: ["tld.proposal.prepare"], authentication: "wallet" }],
      grants: [{ id: "test", principal: ROOT, role: "preparer", resources: ["shared-policy"], expiresAt: document.expiresAt }],
    };
    const digest = policyDigest(active);
    await sql`INSERT INTO roles_authority_policies VALUES(${digest},${JSON.stringify(active)}::jsonb)`;
    await sql`UPDATE roles_authority_head SET revision=1,digest=${digest}`;
    const next = { ...document, revision: 2, previousDigest: digest, nonce: "b".repeat(64) };
    let rootChecked = false;
    const proposal = await prepareController(
      sql,
      { kind: "shared-policy", document: next },
      ROOT,
      state,
      {
        ...registryFixture,
        verify: async () => {
          rootChecked = true;
        },
        transaction: async (message) => {
          assert.ok(rootChecked);
          assert.match(message, /Bittrees Roles policy approval v1/);
          return {
            safe: ROOT,
            safeTxHash: "0x" + "1".repeat(64),
            transaction: { nonce: 0, value: "0" },
          };
        },
      },
    );
    const deps = {
      ...registryFixture,
      verify: async () => {},
      transaction: async () => ({
        safeTxHash: proposal.safeTxHash,
        transaction: proposal.transaction,
      }),
      currentNonce: async () => 0,
    };
    assert.equal(
      (await validatePreparedPolicy(sql, proposal.id, deps))
        .safeApprovalRequired,
      true,
    );
    await assert.rejects(
      () =>
        validatePreparedPolicy(sql, proposal.id, {
          ...deps,
          currentNonce: async () => 1,
        }),
      /consumed/,
    );
    await assert.rejects(
      () =>
        validatePreparedPolicy(sql, proposal.id, {
          ...deps,
          transaction: async () => ({
            safeTxHash: proposal.safeTxHash,
            transaction: { nonce: 0, value: "1" },
          }),
        }),
      /differs/,
    );
    const [stored] =
      await sql`SELECT actor,status,proof FROM tld_proposals WHERE id=${proposal.id}`;
    assert.equal(stored.actor, ROOT);
    assert.equal(stored.status, "prepared");
    assert.equal(stored.proof, null);
    assert.deepEqual(await sql`SELECT revision,digest FROM roles_authority_head`, [{ revision: 1, digest }]);
    assert.deepEqual(await sql`SELECT digest,document FROM roles_authority_policies`, [{ digest, document: active }]);
    assert.deepEqual(
      (await sql`SELECT revision,document FROM tld_state`)[0],
      state,
    );
  } finally {
    await pg.close();
  }
});
