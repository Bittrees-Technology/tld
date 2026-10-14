import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { authenticateMcp } from "./mcp-credentials.mjs";
import { createMcpServer } from "./mcp-server.mjs";
export async function mcpHttp(
  req,
  res,
  {
    sql,
    origin = "https://tld.bittrees.org",
    authenticate = authenticateMcp,
    makeServer = createMcpServer,
  } = {},
) {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  const error = (status, message) => {
    res.statusCode = status;
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ error: message }));
  };
  if (req.headers.origin && req.headers.origin !== origin)
    return error(403, "Origin rejected");
  if (new URL(req.url, origin).search)
    return error(400, "Query parameters are not supported");
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return error(405, "Use MCP Streamable HTTP POST");
  }
  if (
    !String(req.headers["content-type"] || "")
      .toLowerCase()
      .startsWith("application/json")
  )
    return error(415, "JSON required");
  let server;
  try {
    if (!sql) return error(503, "Storage unavailable");
    const identity = await authenticate(sql, req.headers.authorization);
    const key = "mcp:" + identity.id + ":" + Math.floor(Date.now() / 300000);
    const [limit] =
      await sql`INSERT INTO tld_limits(key,count,expires_at) VALUES(${key},1,now()+interval '5 minutes') ON CONFLICT(key) DO UPDATE SET count=tld_limits.count+1 RETURNING count`;
    if (limit.count > 60) return error(429, "Too many MCP requests");
    let body = req.body;
    if (body === undefined) {
      let raw = "";
      for await (const chunk of req) {
        raw += chunk;
        if (Buffer.byteLength(raw) > 64000)
          return error(413, "Request too large");
      }
      body = raw;
    }
    if (
      Buffer.byteLength(
        typeof body === "string" ? body : JSON.stringify(body),
      ) > 64000
    )
      return error(413, "Request too large");
    if (typeof body === "string") {
      try {
        body = JSON.parse(body);
      } catch {
        return error(400, "Invalid JSON");
      }
    }
    if (!body || typeof body !== "object" || Array.isArray(body))
      return error(400, "One JSON-RPC message required");
    server = makeServer(sql, identity);
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    await server.connect(transport);
    await transport.handleRequest(req, res, body);
  } catch (e) {
    if (!res.headersSent) {
      if (e.status === 401)
        res.setHeader("WWW-Authenticate", 'Bearer realm="tld-mcp"');
      error(
        e.status || 503,
        e.status && e.status !== 503 ? e.message : "MCP unavailable",
      );
    }
  } finally {
    if (server) await server.close();
  }
}
