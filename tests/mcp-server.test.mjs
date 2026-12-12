import {registryFixture} from './helpers/controller-registry-fixture.mjs';
import test from "node:test";
import assert from "node:assert/strict";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createMcpServer } from "../lib/mcp-server.mjs";
import { validateSharedPolicy } from "../lib/controller.mjs";
const identity = {
  principal: "0x" + "1".repeat(40),
  scopes: ["controller:read", "controller:prepare"],
  state: { revision: 0, document: {} },
  access: { read: true, write: true },
};
async function connected(id, deps = {}) {
  const server = createMcpServer(async () => [], id, deps),
    client = new Client({ name: "test", version: "1" }),
    [c, s] = InMemoryTransport.createLinkedPair();
  await server.connect(s);
  await client.connect(c);
  return {
    client,
    close: async () => {
      await client.close();
      await server.close();
    },
  };
}
test("MCP advertises only bounded tools and cannot sign, publish, execute or activate", async () => {
  let saved = 0;
  const { client, close } = await connected(identity, {
    read: async () => ({ revision: 0 }),
    validate: async () => ({ approvalRequired: true }),
    prepare: async (_sql, input, actor) => {
      assert.equal(input.kind, "shared-policy");
      assert.equal(actor, identity.principal);
      assert.equal(input.signature, undefined);
      saved++;
      return { id: "draft", safeTxHash: "unsigned" };
    },
  });
  try {
    const names = (await client.listTools()).tools.map((t) => t.name);
    assert.deepEqual(
      names.sort(),
      [
        "controller_state",
        "controller_proposals",
        "controller_validate_policy",
        "controller_prepare_policy",
        "controller_prepare_project_package",
        "controller_validate_proposal",
      ].sort(),
    );
    for (const name of [
      "controller_activate",
      "safe_execute",
      "safe_propose",
      "safe_confirm",
    ])
      assert.equal(
        (await client.callTool({ name, arguments: {} })).isError,
        true,
      );
    const value = await client.callTool({
      name: "controller_prepare_policy",
      arguments: { document: { version: 1 }, nonce: 3 },
    });
    const result = JSON.parse(value.content[0].text);
    assert.equal(saved, 1);
    assert.equal(result.signed, false);
    assert.equal(result.submitted, false);
    assert.equal(result.activated, false);
    const bad = await client.callTool({
      name: "controller_prepare_policy",
      arguments: { document: {}, signature: "0x1234" },
    });
    assert.equal(bad.isError, true);
    assert.equal(saved, 1);
  } finally {
    await close();
  }
});
test("Read credentials and loss of write permission remove preparation even when a client remembers the tool", async () => {
  for (const id of [
    { ...identity, scopes: ["controller:read"] },
    { ...identity, access: { read: true, write: false, manage: false } },
  ]) {
    const { client, close } = await connected(id);
    try {
      assert.equal(
        (await client.listTools()).tools.some(
          (t) => t.name === "controller_prepare_policy",
        ),
        false,
      );
      assert.equal(
        (
          await client.callTool({
            name: "controller_prepare_policy",
            arguments: { document: {} },
          })
        ).isError,
        true,
      );
    } finally {
      await close();
    }
  }
});
test("Policy validation checks current revision, schema and expiry without writing or activating", async () => {
  const now = Date.now(),
    p = {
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
  const queries = [];
  const sql = async (ss) => {
    const q = ss.join("");
    queries.push(q);
    return q.includes("SELECT revision,digest")
      ? [{ revision: 0, digest: null }]
      : [];
  };
  const result = await validateSharedPolicy(sql, p, undefined, registryFixture);
  assert.equal(result.approvalRequired, true);
  assert.ok(queries.every((q) => q.trim().startsWith("SELECT")));
  for (const bad of [
    { revision: 2 },
    { audience: "https://evil.test" },
    { expiresAt: new Date(now - 1).toISOString() },
    { signature: "anything" },
  ])
    await assert.rejects(() => validateSharedPolicy(sql, { ...p, ...bad }));
});

test('project package preparation has the same scope and current access gates and cannot execute',async()=>{
 let called=0;
 const deps={prepareProject:async(_sql,input,actor)=>{called++;assert.equal(actor,identity.principal);assert.equal(input.project,'autonote');return {id:'draft'};}};
 for(const allowed of [false,true]){
  const {client,close}=await connected(allowed?identity:{...identity,scopes:['controller:read']},deps);
  try{const response=await client.callTool({name:'controller_prepare_project_package',arguments:{project:'autonote',label:'AutoNote',ens:'autonote.bittrees.eth',createSafe:true}});
   if(!allowed)assert.equal(response.isError,true);
   else{const data=JSON.parse(response.content[0].text);assert.equal(data.signed,false);assert.equal(data.submitted,false);assert.equal(data.activated,false);}
  }finally{await close();}
 }
 assert.equal(called,1);
});

test('MCP prepare scope and generic manage access alone cannot prepare a package or policy', async () => {
  const {client, close} = await connected({...identity, access: {read: true, manage: true}});
  try {
    for (const [name, args] of [
      ['controller_prepare_project_package', {project: 'crm', label: 'CRM', ens: 'crm.bittrees.eth', createSafe: true}],
      ['controller_prepare_policy', {document: {}}],
    ]) {
      const result = await client.callTool({name, arguments: args});
      assert.equal(result.isError, true);
      assert.match(result.content[0].text, /Explicit TLD proposal preparation access required/);
    }
  } finally {
    await close();
  }
});
