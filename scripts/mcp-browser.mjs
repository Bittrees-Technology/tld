import { chromium, expect } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { resolve, extname } from "node:path";
import assert from "node:assert/strict";
import { initial, ROOT } from "../lib/policy.mjs";
const origin = "https://tld.test",
  root = resolve("dist"),
  token = "tld_mcp_" + "a".repeat(64),
  browser = await chromium.launch();
try {
  const context = await browser.newContext({
      viewport: { width: 1280, height: 950 },
    }),
    errors = [];
  let issued = 0,
    items = [];
  await context.route("**/*", async (route) => {
    const req = route.request(),
      url = new URL(req.url());
    if (url.origin !== origin) return route.abort();
    let data;
    if (url.pathname === "/api/workspace")
      data = {
        revision: 0,
        document: initial(),
        principal: ROOT,
        access: {
          read: true,
          write: true,
          manage: true,
          reason: "Synthetic fixture",
        },
        sources: [],
        memberships: [],
        audit: [],
        safes: [{ address: ROOT, name: "bittrees.eth" }],
      };
  else if(url.pathname==='/api/safe/project-status')data={items:req.postDataJSON().projects.map(project=>({project,ens:project==='nftfactory'?'nftfactory.eth':project+'.bittrees.eth',status:project==='nftfactory'?'safe-found':'no-address',address:project==='nftfactory'?'0x'+'3'.repeat(40):null,checkedAt:new Date().toISOString()}))};
    else if (url.pathname === "/api/sso/profile") data={status:"not-shared",fields:null};
    else if (url.pathname === "/api/sso/status") data={configured:true,action:null};
    else if (url.pathname === "/api/safe/dashboard")
      return route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({ error: "Fixture does not query live Safes" }),
      });
    else if (url.pathname === "/api/mcp/connections") {
      if (req.method() === "POST") {
        const input = req.postDataJSON();
        assert.equal(input.prepare, true);
        assert.equal(input.minutes, 15);
        assert.equal(input.label, "Acceptance client");
        issued++;
        items = [
          {
            id: "fixture",
            label: input.label,
            scopes: ["controller:read", "controller:prepare"],
            expires_at: new Date(Date.now() + 900000).toISOString(),
          },
        ];
        data = { id: "fixture", token, expiresAt: items[0].expires_at };
      } else data = { items, canPrepare: true };
    } else if (url.pathname === "/api/mcp/revoke") {
      assert.equal(req.postDataJSON().id, "fixture");
      items[0].revoked_at = new Date().toISOString();
      data = { revoked: true };
    } else if (url.pathname.startsWith("/api/"))
      throw Error("Unexpected API operation " + url.pathname);
    if (data)
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(data),
      });
    const path = resolve(
      root,
      (url.pathname.startsWith("/assets/")||url.pathname==="/favicon.svg") ? "." + url.pathname : "index.html",
    );
    assert.ok(path.startsWith(root + "/"));
    return route.fulfill({
      status: 200,
      contentType:
        { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg":"image/svg+xml" }[
          extname(path)
        ] || "application/octet-stream",
      body: await readFile(path),
    });
  });
  const page = await context.newPage();
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto(origin);
  await page
    .getByRole("button", { name: "MCP connections", exact: true })
    .click();
  await expect(
    page.getByRole("heading", {
      name: "MCP connections",
      exact: true,
      level: 2,
    }),
  ).toBeVisible();
  const create = page.getByRole("button", {
    name: "Create connection",
    exact: true,
  });
  await expect(create).toBeDisabled();
  assert.equal(issued, 0);
  await page
    .getByLabel("Connection name", { exact: true })
    .fill("Acceptance client");
  await page
    .getByLabel("I approve this client’s selected access and expiry.")
    .check();
  await page.getByLabel("Allow unsigned proposal preparation").check();
  await expect(create).toBeDisabled();
  await page
    .getByLabel("I approve this client’s selected access and expiry.")
    .check();
  await create.click();
  await expect(page.getByLabel("Bearer token", { exact: true })).toHaveValue(
    token,
  );
  assert.equal(issued, 1);
  assert.ok(
    !(await page
      .evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }))
      .then((x) => x.includes("tld_mcp_"))),
  );
  await page.evaluate(() => window.dispatchEvent(new Event("blur")));
  await expect(page.getByLabel("Bearer token", { exact: true })).toHaveCount(0);
  await expect(create).toBeDisabled();
  await page
    .getByRole("button", { name: "Revoke Acceptance client", exact: true })
    .click();
  await expect(
    page.getByText("Read, validate and prepare · Revoked", { exact: true }),
  ).toBeVisible();
  for (const width of [390, 1280]) {
    await page.setViewportSize({ width, height: 950 });
    assert.equal(
      await page.evaluate(
        () => document.documentElement.scrollWidth > innerWidth + 1,
      ),
      false,
    );
  }
  await page.evaluate(() => scrollTo(0, 0));
  await page.screenshot({
    path: "/tmp/tld-mcp-connections.png",
    fullPage: true,
  });
  assert.deepEqual(errors, []);
  console.log(
    "MCP connection browser checks passed: explicit consent, scope change resets consent, token clearing, no persistent secret, revocation and responsive layout. Synthetic fixtures only.",
  );
} finally {
  await browser.close();
}
