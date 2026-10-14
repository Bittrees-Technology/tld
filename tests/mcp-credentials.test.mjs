import test from "node:test";
import assert from "node:assert/strict";
import { PGlite } from "@electric-sql/pglite";
import { readFile } from "node:fs/promises";
import {
  issueMcpCredential,
  authenticateMcp,
  revokeMcpCredential,
  listMcpCredentials,
  credentialHash,
} from "../lib/mcp-credentials.mjs";
const principal = "0x" + "1".repeat(40),
  other = "0x" + "2".repeat(40);
test("MCP credentials require fresh wallet access, are scoped and hashed, and stop on revoke, logout or access removal", async () => {
  const pg = new PGlite();
  await pg.exec(
    await readFile(new URL("../schema.sql", import.meta.url), "utf8"),
  );
  const sql = (ss, ...vv) =>
    pg
      .query(
        ss.reduce((s, x, i) => s + (i ? "$" + i : "") + x, ""),
        vv,
      )
      .then((r) => r.rows);
  let allowed = true,
    write = true;
  const evaluate = async () => {
    if (!allowed) throw Object.assign(Error("revoked"), { status: 403 });
    return {
      state: { revision: 0, document: {} },
      access: { read: true, write, manage: false },
    };
  };
  try {
    await sql`INSERT INTO tld_sessions(hash,principal,expires_at,authenticated_at) VALUES('session',${principal},now()+interval '1 hour',now()),('old',${principal},now()+interval '1 hour',now()-interval '10 minutes')`;
    await assert.rejects(
      () =>
        issueMcpCredential(
          sql,
          "old",
          { label: "test", prepare: false, minutes: 15 },
          { evaluate },
        ),
      (e) => e.status === 401,
    );
    write = false;
    await assert.rejects(
      () =>
        issueMcpCredential(
          sql,
          "session",
          { label: "test", prepare: true, minutes: 15 },
          { evaluate },
        ),
      (e) => e.status === 403,
    );
    const read = await issueMcpCredential(
      sql,
      "session",
      { label: "test", prepare: false, minutes: 15 },
      { evaluate },
    );
    assert.deepEqual(
      (await authenticateMcp(sql, "Bearer " + read.token, { evaluate })).scopes,
      ["controller:read"],
    );
    const [stored] =
      await sql`SELECT hash FROM tld_mcp_credentials WHERE id=${read.id}`;
    assert.equal(stored.hash, credentialHash(read.token));
    assert.notEqual(stored.hash, read.token);
    assert.ok(
      !JSON.stringify(await listMcpCredentials(sql, principal)).includes(
        read.token,
      ),
    );
    assert.equal((await listMcpCredentials(sql, other)).length, 0);
    await assert.rejects(
      () => authenticateMcp(sql, "Bearer other-site-token", { evaluate }),
      (e) => e.status === 401,
    );
    await assert.rejects(
      () => revokeMcpCredential(sql, other, read.id),
      (e) => e.status === 404,
    );
    allowed = false;
    await assert.rejects(
      () => authenticateMcp(sql, "Bearer " + read.token, { evaluate }),
      (e) => e.status === 403,
    );
    allowed = true;
    await revokeMcpCredential(sql, principal, read.id);
    await assert.rejects(
      () => authenticateMcp(sql, "Bearer " + read.token, { evaluate }),
      (e) => e.status === 401,
    );
    write = true;
    const full = await issueMcpCredential(
      sql,
      "session",
      { label: "prep", prepare: true, minutes: 60 },
      { evaluate },
    );
    assert.ok(
      (
        await authenticateMcp(sql, "Bearer " + full.token, { evaluate })
      ).scopes.includes("controller:prepare"),
    );
    await sql`UPDATE tld_mcp_credentials SET audience='https://other.test' WHERE id=${full.id}`;
    await assert.rejects(
      () => authenticateMcp(sql, "Bearer " + full.token, { evaluate }),
      (e) => e.status === 401,
    );
    const last = await issueMcpCredential(
      sql,
      "session",
      { label: "logout", prepare: false, minutes: 5 },
      { evaluate },
    );
    await sql`DELETE FROM tld_sessions WHERE hash='session'`;
    await assert.rejects(
      () => authenticateMcp(sql, "Bearer " + last.token, { evaluate }),
      (e) => e.status === 401,
    );
  } finally {
    await pg.close();
  }
});
