import { randomBytes, randomUUID, createHash } from "node:crypto";
import { z } from "zod";
import { fail, ROOT } from "./policy.mjs";
import { accessFor } from "./controller.mjs";
import { membershipSources, memberships, verifyRoot } from "./membership.mjs";
export const MCP_RESOURCE = "https://tld.bittrees.org/api/mcp";
export const credentialHash = (v) =>
  createHash("sha256").update(v).digest("hex");
export async function currentMcpAccess(sql, principal) {
  const [state] =
    await sql`SELECT revision,document FROM tld_state WHERE singleton=true`;
  if (!state) throw fail("Workspace unavailable", 503);
  if (principal === ROOT) await verifyRoot();
  const sources = principal === ROOT ? [] : await membershipSources();
  const access = await accessFor(
    sql,
    state.document,
    principal,
    memberships(principal, sources),
  );
  if (!access.read) throw fail("Wallet access is no longer active", 403);
  return { state, access };
}
export async function issueMcpCredential(
  sql,
  sessionHash,
  input,
  { evaluate = currentMcpAccess, now = Date.now() } = {},
) {
  const v = z
    .object({
      label: z.string().trim().min(1).max(80),
      prepare: z.boolean(),
      minutes: z.int().min(5).max(60),
    })
    .strict()
    .parse(input);
  const [session] =
    await sql`SELECT principal,authenticated_at,expires_at FROM tld_sessions WHERE hash=${sessionHash} AND expires_at>now()`;
  if (
    !session ||
    !session.authenticated_at ||
    Date.parse(session.authenticated_at) < now - 300000
  )
    throw fail(
      "Sign out and sign in again before creating an MCP connection",
      401,
    );
  const { access } = await evaluate(sql, session.principal);
  if (v.prepare && !access.write && !access.manage)
    throw fail("Current write access required for proposal preparation", 403);
  const id = randomUUID(),
    secret = "tld_mcp_" + randomBytes(32).toString("hex"),
    expiresAt = new Date(
      Math.min(now + v.minutes * 60000, Date.parse(session.expires_at)),
    ).toISOString();
  const scopes = v.prepare
    ? ["controller:read", "controller:prepare"]
    : ["controller:read"];
  await sql`INSERT INTO tld_mcp_credentials(id,hash,session_hash,principal,label,scopes,audience,expires_at) VALUES(${id},${credentialHash(secret)},${sessionHash},${session.principal},${v.label},${scopes},${MCP_RESOURCE},${expiresAt})`;
  return { id, token: secret, expiresAt, scopes, endpoint: MCP_RESOURCE };
}
export async function authenticateMcp(
  sql,
  authorization,
  { evaluate = currentMcpAccess } = {},
) {
  if (
    typeof authorization !== "string" ||
    !/^Bearer tld_mcp_[a-f0-9]{64}$/.test(authorization)
  )
    throw fail("MCP bearer credential required", 401);
  const [credential] =
    await sql`SELECT c.id,c.principal,c.scopes,c.expires_at FROM tld_mcp_credentials c JOIN tld_sessions s ON s.hash=c.session_hash AND s.principal=c.principal WHERE c.hash=${credentialHash(authorization.slice(7))} AND c.audience=${MCP_RESOURCE} AND c.revoked_at IS NULL AND c.expires_at>now() AND s.expires_at>now()`;
  if (!credential) throw fail("MCP credential expired or revoked", 401);
  if (!credential.scopes.includes("controller:read"))
    throw fail("MCP scope unavailable", 403);
  const verified = await evaluate(sql, credential.principal);
  return { ...credential, ...verified };
}
export async function listMcpCredentials(sql, principal) {
  return sql`SELECT id,label,scopes,expires_at,revoked_at,created_at FROM tld_mcp_credentials WHERE principal=${principal} ORDER BY created_at DESC LIMIT 50`;
}
export async function revokeMcpCredential(sql, principal, id) {
  z.uuid().parse(id);
  const rows =
    await sql`UPDATE tld_mcp_credentials SET revoked_at=COALESCE(revoked_at,now()) WHERE id=${id} AND principal=${principal} RETURNING id`;
  if (!rows.length) throw fail("Connection not found", 404);
  return { revoked: true, id };
}
