import {NO_POLICY_EXPIRY} from '../shared/policy-expiry.mjs';
import { chromium, expect } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { resolve, extname } from "node:path";
import assert from "node:assert/strict";
import {buildBootstrapPolicy} from '../lib/bootstrap-policy.mjs';
import {policyImpact} from '../lib/policy-lifecycle.mjs';
import {administrationBoundaries} from '../lib/administration-template.mjs';
import { initial, ROOT } from "../lib/policy.mjs";
const origin = "https://tld.test",
  root = resolve("dist"),
  token = "tld_mcp_" + "a".repeat(64),
  browser = await chromium.launch();
const current=buildBootstrapPolicy({revision:0,digest:null});current.grants[0].expiresAt=new Date(Date.now()+86400000).toISOString();const template={...current,revision:2,expiresAt:NO_POLICY_EXPIRY};
try {
  const context = await browser.newContext({
      viewport: { width: 1280, height: 950 },
    }),
    errors = [];
  const executionHash="0x"+"9".repeat(64),activeId="10000000-0000-4000-8000-000000000001",pendingId="10000000-0000-4000-8000-000000000002";
  let rechecks=0,pendingChecks=0,activated=false;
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
        preparation: {projects: [], policy: true, workspace: false, safes: []},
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
    else if(url.pathname==='/api/controller')data={projectRolePackage:{version:1,configured:false,mode:'read-only-finality-verification'},current:activated?{document:template,revision:2,digest:'pending-digest'}:{document:current,revision:1,digest:'active-digest'},template,proposals:[{id:activeId,digest:'active-digest',payload:{kind:'shared-policy',document:current},created_at:new Date().toISOString(),status:'activated',message:'Approved policy',proof:{transactionHash:executionHash}},{id:pendingId,digest:'pending-digest',payload:{kind:'shared-policy',document:template},created_at:new Date().toISOString(),status:activated?'activated':'prepared',message:'Pending approval',proof:activated?{transactionHash:executionHash}:null},{id:'stale',payload:{kind:'shared-policy',document:{revision:0}},created_at:new Date().toISOString(),status:'superseded',statusReason:'The shared policy has advanced.',message:'Historical approval',safe_tx_hash:'0x123'},{id:'expired',payload:{kind:'shared-policy',document:{revision:2}},created_at:new Date().toISOString(),status:'expired',statusReason:'This policy has expired.',message:'Expired approval',safe_tx_hash:'0x456'}],administrationBoundaries};
    else if(url.pathname==='/api/controller/activate'){
      const input=req.postDataJSON();assert.equal(input.transactionHash,executionHash);
      if(input.recheck){assert.equal(input.id,activeId);assert.equal(input.recheck,true);rechecks++;data={status:'activated',verified:true};}
      else{assert.equal(input.id,pendingId);pendingChecks++;if(pendingChecks===1)return route.fulfill({status:409,contentType:'application/json',body:JSON.stringify({error:'Execution is not finalized yet.'})});activated=true;data={status:'activated',revision:2};}
    }
    else if(url.pathname==='/api/controller/validate'){const document=req.postDataJSON().document;await new Promise(resolve=>setTimeout(resolve,150));data={impact:policyImpact(current,document),document};}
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
  await page.getByRole('button',{name:'Controller policies',exact:true}).click();
  await expect(page.locator('#policy-stale')).toContainText('Superseded');
  await expect(page.locator('#policy-expired')).toContainText('Expired');
  for(const id of ['stale','expired']){await expect(page.locator('#policy-'+id).getByRole('button')).toHaveCount(0);await expect(page.locator('#policy-'+id).getByRole('textbox')).toHaveCount(0);}
  await page.getByRole('button',{name:'Recheck active policy',exact:true}).click();
  await expect(page.getByText('Active policy approval verified. No policy or permissions were changed.',{exact:true})).toBeVisible();
  assert.equal(rechecks,1);assert.equal(activated,false);
  const projectRolePackage=page.getByRole('region',{name:'CryptoDirectory project role package'});
  await expect(projectRolePackage.getByText('Awaiting a reviewed baseline.')).toBeVisible();
  await expect(projectRolePackage.getByRole('button')).toHaveCount(0);
  const expiryMode=page.getByRole('checkbox',{name:'No expiry',exact:true});
  await expect(expiryMode).toBeChecked();
  const originalGrants=JSON.parse(await page.getByLabel('Policy document',{exact:true}).inputValue()).grants;
  await expiryMode.uncheck();
  await page.getByLabel('Expiry date (end of day UTC)',{exact:true}).fill('2030-12-31');
  assert.equal(JSON.parse(await page.getByLabel('Policy document',{exact:true}).inputValue()).expiresAt,'2030-12-31T23:59:59.999Z');
  await expiryMode.check();
  const noExpiryDraft=JSON.parse(await page.getByLabel('Policy document',{exact:true}).inputValue());
  assert.equal(noExpiryDraft.expiresAt,NO_POLICY_EXPIRY);assert.deepEqual(noExpiryDraft.grants,originalGrants);
  const prepare=page.getByRole('button',{name:'Prepare controller transaction',exact:true});
  await expect(prepare).toBeDisabled();
  await page.getByText('Review and renew individual grants',{exact:true}).click();
  await page.getByRole('checkbox',{name:/workflow-raging-admin/}).check();
  await page.getByRole('button',{name:'Extend selected grants in draft'}).click();
  const document=JSON.parse(await page.getByLabel('Policy document',{exact:true}).inputValue());
  assert.equal(document.grants[0].expiresAt,document.expiresAt);
  document.personalWorkflows={version:1,enabled:true,source:'workflow.bittrees.org',projects:['news'],actions:['create','manage','execute'],adapters:['human','roles-health'],ownerOnly:true,grantsSourceAuthority:false,schedulesAllowed:false};
  document.scopes.push({id:'ecosystem.news',domain:'news.bittrees.eth',mode:'roles-authoritative'});
  await page.getByLabel('Policy document',{exact:true}).fill(JSON.stringify(document,null,2));
  await page.getByRole('button',{name:'Validate and preview impact'}).click();
  await expect(page.getByRole('heading',{name:'Policy change impact'})).toBeVisible();
  await expect(page.getByRole('region',{name:'Personal workflow policy'})).toContainText('Personal workflows · added');
  await expect(page.getByRole('region',{name:'Personal workflow policy'})).toContainText('roles-health');
  await expect(prepare).toBeEnabled();
  await page.getByLabel('Policy document',{exact:true}).fill(JSON.stringify({...document,nonce:'b'.repeat(64)},null,2));
  await expect(prepare).toBeDisabled();
  await page.getByRole('button',{name:'Validate and preview impact'}).click();
  await page.getByLabel('Policy document',{exact:true}).fill(JSON.stringify({...document,nonce:'c'.repeat(64)},null,2));
  await expect(page.getByRole('button',{name:'Validate and preview impact'})).toBeEnabled();
  await expect(prepare).toBeDisabled();
  await expect(page.getByRole('heading',{name:'Policy change impact'})).toHaveCount(0);
  await page.getByLabel('Import reviewed policy draft',{exact:true}).setInputFiles({name:'draft.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify({document,registryTransition:{version:1}}))});
  await expect.poll(async()=>JSON.parse(await page.getByLabel('Policy document',{exact:true}).inputValue())).toEqual(document);
  await page.getByText('Linked registry activation checks',{exact:true}).click();
  await expect.poll(async()=>JSON.parse(await page.getByLabel('Registry activation requirements',{exact:true}).inputValue())).toEqual({version:1});
  await expect(prepare).toBeDisabled();
  await page.getByLabel('Import reviewed policy draft',{exact:true}).setInputFiles({name:'invalid.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify({document,unexpected:true}))});
  await expect(page.getByRole('alert')).toContainText('Expected a policy draft');
  const pending=page.locator('#policy-'+pendingId);
  await pending.getByLabel('Ethereum execution transaction hash').fill(executionHash);
  await pending.getByRole('button',{name:'Verify finality & enforce'}).click();
  await expect(page.getByText('Execution is not finalized yet.',{exact:true}).first()).toBeVisible();
  assert.equal(activated,false);
  await pending.getByRole('button',{name:'Verify finality & enforce'}).click();
  await expect(pending).toContainText('Applied · registry recheck required');assert.equal(pendingChecks,2);assert.equal(activated,true);
  await page.setViewportSize({width:390,height:844});
  await expect(page.getByLabel('Policy document',{exact:true})).toBeVisible();
  assert.deepEqual(errors,[]);
  await page.screenshot({path:'/tmp/tld-policy-lifecycle.png',fullPage:true});
  console.log('Policy renewal selection, impact review, edit invalidation and mobile browser acceptance passed.');
} finally {await browser.close();}
