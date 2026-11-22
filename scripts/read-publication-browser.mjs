// Synthetic browser acceptance only. No live wallet, Safe or database access.
import {chromium,expect} from '@playwright/test';
import {readFile} from 'node:fs/promises';
import {resolve,extname} from 'node:path';
import assert from 'node:assert/strict';
import {initial,ROOT} from '../lib/policy.mjs';
import {buildBootstrapPolicy} from '../lib/bootstrap-policy.mjs';
const origin='https://tld.test',dist=resolve('dist'),browser=await chromium.launch();
try{
 const context=await browser.newContext({viewport:{width:1280,height:950}}),errors=[];
 const policy=buildBootstrapPolicy({revision:0,digest:null}),id='10000000-0000-4000-8000-000000000001',hash='0x'+'9'.repeat(64);
 let frozen=false,applied=false,enabled=true,attempts=0,stateReads=0;
 await context.addInitScript(()=>{window.__publicationWalletCalls=[];window.ethereum={request:async input=>{window.__publicationWalletCalls.push(input.method);if(input.method==='eth_accounts')return [];throw Error('Fixture forbids wallet operations');}};});
 await context.route('**/*',async route=>{
  const req=route.request(),url=new URL(req.url());if(url.origin!==origin)return route.abort();let data;
  if(url.pathname==='/api/workspace')data={revision:0,document:initial(),principal:ROOT,access:{read:true,write:true,manage:true,reason:'Synthetic fixture'},sources:[],memberships:[],audit:[],safes:[{address:ROOT,name:'bittrees.eth'}]};
  else if(url.pathname==='/api/safe/project-status')data={items:req.postDataJSON().projects.map(project=>({project,status:'no-address',ens:project+'.bittrees.eth',checkedAt:new Date().toISOString()}))};
  else if(url.pathname==='/api/controller')data={current:{document:policy,revision:1,digest:'a'.repeat(64)},template:policy,proposals:[],administrationBoundaries:[],readAssuranceEnabled:enabled};
  else if(url.pathname==='/api/controller/read-assurance/state'){
   stateReads++;data={read:{revision:0,status:'empty'},email:{revision:applied?1:0,status:applied?'active':'empty'},stagingAvailable:false,
    proposals:[{id,payload:{kind:'legacy-email-delivery-policy',document:{revision:1}},message:'Exact reviewed approval',digest:'a'.repeat(64),safe_tx_hash:'0x'+'8'.repeat(64),status:applied?'activated':'prepared',proof:applied?{transactionHash:hash}:null,
     publication_state:applied?'applied':frozen?'frozen':null,original_execution_hash:frozen?hash:null,created_at:new Date().toISOString()}]};
  }else if(url.pathname==='/api/controller/read-assurance/activate'){
   assert.deepEqual(req.postDataJSON(),{id,transactionHash:hash});attempts++;
   if(attempts===1){frozen=true;return route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({error:'Outcome uncertain. Reconcile the saved review.'})});}
   applied=true;data={status:'active',reconciled:true,operationId:id};
  }else if(url.pathname==='/api/sso/profile')data={status:'not-shared',fields:null};
  else if(url.pathname==='/api/sso/status')data={configured:true,action:null};
  else if(url.pathname==='/api/safe/dashboard')return route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({error:'No live Safe in browser fixture'})});
  else if(url.pathname.startsWith('/api/'))throw Error('Unexpected publication browser operation '+url.pathname);
  if(data)return route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(data)});
  const path=resolve(dist,url.pathname.startsWith('/assets/')||url.pathname==='/favicon.svg'?'.'+url.pathname:'index.html');assert(path.startsWith(dist+'/'));
  return route.fulfill({status:200,contentType:{'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'}[extname(path)]||'application/octet-stream',body:await readFile(path)});
 });
 const page=await context.newPage();page.on('pageerror',e=>errors.push(e.message));await page.goto(origin);
 await page.getByRole('button',{name:'Controller policies',exact:true}).click();
 const panel=page.getByRole('heading',{name:'Read access approvals',exact:true}).locator('..');
 await expect(panel).toBeVisible();await panel.getByLabel('Ethereum execution transaction hash',{exact:true}).fill(hash);
 await panel.getByRole('button',{name:'Verify executed approval',exact:true}).click();
 await expect(panel.getByText('Publication outcome pending · reconcile the saved execution',{exact:true})).toBeVisible();
 const input=panel.getByLabel('Ethereum execution transaction hash',{exact:true});await expect(input).toHaveValue(hash);await expect(input).toHaveAttribute('readonly','');
 assert(stateReads>=2);await panel.getByRole('button',{name:'Reconcile saved execution',exact:true}).click();
 await expect(panel.getByText('Saved execution receipt confirmed.',{exact:true})).toBeVisible();
 await expect(panel.getByText('Execution verified',{exact:true})).toBeVisible();assert.equal(attempts,2);
 await page.setViewportSize({width:390,height:844});assert.equal(await page.evaluate(()=>document.body.scrollWidth<=innerWidth+1),true);
 assert.deepEqual(await page.evaluate(()=>window.__publicationWalletCalls),['eth_accounts']);
 enabled=false;await page.reload();await page.getByRole('button',{name:'Controller policies',exact:true}).click();
 await expect(page.getByRole('heading',{name:'Read access approvals',exact:true})).toHaveCount(0);
 assert.deepEqual(errors,[]);await context.close();
 console.log('Read publication browser fixture passed: lost reply refresh, immutable original hash, explicit reconciliation, disabled feature, mobile layout, no wallet signing or Safe submission.');
}finally{await browser.close();}
