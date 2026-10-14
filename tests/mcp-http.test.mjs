import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { mcpHttp } from "../lib/mcp-http.mjs";
import { createMcpServer } from "../lib/mcp-server.mjs";
test("Real MCP HTTP client initializes and calls tools; origin, bearer, method and body protections hold", async () => {
  const identity = {
    id: "fixture",
    principal: "0x" + "1".repeat(40),
    scopes: ["controller:read"],
    access: { read: true, write: false },
    state: {},
  };
  const sql = async () => [{ count: 1 }];
  const authenticate = async (_sql, header) => {
    if (header !== "Bearer fixture")
      throw Object.assign(Error("Credential required"), { status: 401 });
    return identity;
  };
  const http = createServer((req, res) =>
    mcpHttp(req, res, {
      sql,
      authenticate,
      makeServer: (s, i) =>
        createMcpServer(s, i, {
          read: async () => ({ revision: 0, document: null }),
        }),
    }),
  );
  await new Promise((r) => http.listen(0, "127.0.0.1", r));
  const url = new URL(`http://127.0.0.1:${http.address().port}/api/mcp`);
  const client = new Client({ name: "http-acceptance", version: "1" }),
    transport = new StreamableHTTPClientTransport(url, {
      requestInit: { headers: { Authorization: "Bearer fixture" } },
    });
  try {
    await client.connect(transport);
    assert.equal((await client.listTools()).tools.length, 4);
    const state = await client.callTool({
      name: "controller_state",
      arguments: {},
    });
    assert.equal(JSON.parse(state.content[0].text).safeApprovalRequired, true);
    const post = (body, headers = {}, target = url) =>
      fetch(target, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer fixture",
          ...headers,
        },
        body,
      });
    assert.equal(
      (await post("{}", { origin: "https://evil.test" })).status,
      403,
    );
    const denied = await post("{}", { authorization: "" });
    assert.equal(denied.status, 401);
    assert.match(denied.headers.get("www-authenticate"), /Bearer/);
    assert.equal((await fetch(url)).status, 405);
    assert.equal((await post("[]")).status, 400);
    assert.equal((await post("{")).status, 400);
    assert.equal((await post("x".repeat(64001))).status, 413);
    assert.equal(
      (await post("{}", {}, new URL("?token=bad", url))).status,
      400,
    );
    const noCookie = await post("{}", {
      authorization: "",
      cookie: "__Host-tld=fixture",
    });
    assert.equal(noCookie.status, 401);
    assert.equal(noCookie.headers.get("cache-control"), "no-store");
  } finally {
    await client.close();
    http.closeAllConnections();
    await new Promise((r) => http.close(r));
  }
});
