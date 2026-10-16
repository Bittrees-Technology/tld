import {chromium,expect} from '@playwright/test';import assert from 'node:assert/strict';import {readFile} from 'node:fs/promises';import {resolve,extname} from 'node:path';
import {ROOT,initial} from '../lib/policy.mjs';
const browser=await chromium.launch(),origin='https://tld.test',root=resolve('dist'),actor='0x'+'2'.repeat(40),projectAddress='0x'+'3'.repeat(40),hash='0x'+'4'.repeat(64);const calls=[];
try{
 const context=await browser.newContext({viewport:{width:1280,height:1000}});
 await context.addInitScript(actor=>{window.walletRequests=[];window.ethereum={request:async x=>{window.walletRequests.push(x.method);if(x.method==='eth_accounts')return [actor];throw Error('Unexpected signing')}}},actor);
 await context.route('**/*',async route=>{
  const req=route.request(),url=new URL(req.url());if(url.origin!==origin)return route.abort();let data;
  const prepared={safe:ROOT,transaction:{to:ROOT,value:'0',nonce:7},typedData:{}};
  if(url.pathname==='/api/workspace')data={principal:actor,revision:0,document:initial(),access:{read:true,write:true,manage:false},sources:[],memberships:[],audit:[],safes:[{address:ROOT,name:'bittrees.eth'}]};
  else if(url.pathname==='/api/sso/profile')data={status:'not-shared',fields:null};
  else if(url.pathname==='/api/sso/status')data={configured:true,action:null};
  else if(url.pathname==='/api/safe/dashboard')data={state:{address:ROOT,owners:[actor],threshold:1,nonce:7,proposers:{status:'complete',delegates:[]}},balance:'0',modules:[],list:{ok:true,results:[{safeTxHash:hash,nonce:7,to:ROOT,value:'0',confirmations:[],isExecuted:false}],count:1,next:null}};
  else if(url.pathname==='/api/safe/prepare'){const body=req.postDataJSON();assert.deepEqual(body,{safe:ROOT,kind:'reject',hash,nonce:7});calls.push('reject');data={...prepared,kind:'reject'};}
  else if(url.pathname==='/api/safe/inspect'){const body=req.postDataJSON();assert.equal(body.address,projectAddress);calls.push('inspect');data={config:body,owners:[actor],threshold:1,version:'1.4.1'};}
  else if(url.pathname==='/api/controller/prepare'){const body=req.postDataJSON();assert.equal(body.action.type,'safe.register');assert.equal(body.action.project,'wallet');calls.push('register');data={...prepared,kind:'policy'};}
  else if(url.pathname==='/api/safe/create'){const body=req.postDataJSON();assert.deepEqual(body.owners,[actor]);assert.equal(body.threshold,1);calls.push('create');data={...prepared,kind:'project-safe-deployment',projectSafe:{...body,address:projectAddress}};}
  else if(url.pathname.startsWith('/api/'))throw Error('Unexpected API '+url.pathname);
  if(data)return route.fulfill({contentType:'application/json',body:JSON.stringify(data)});
  const path=resolve(root,(url.pathname.startsWith('/assets/')||url.pathname==='/favicon.svg')?'.'+url.pathname:'index.html');assert.ok(path.startsWith(root+'/'));return route.fulfill({contentType:{'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'}[extname(path)]||'application/octet-stream',body:await readFile(path)});
 });
 const page=await context.newPage(),errors=[];page.on('pageerror',e=>errors.push(e.message));await page.goto(origin);
 await expect(page.getByRole('button',{name:'Prepare contributor deployment',exact:true})).toHaveCount(0);
 await page.getByRole('button',{name:'Reject',exact:true}).click();await expect(page.getByRole('heading',{name:'Review rejection'})).toBeVisible();await expect(page.getByText(/cancels all competing proposals/)).toBeVisible();await page.getByRole('dialog').getByRole('button',{name:'×',exact:true}).click();
 await expect(page.getByRole('heading',{name:'Projects & subDAOs'})).toBeVisible();
 for(const name of ['Technology','Business','Community'])await expect(page.getByRole('row').filter({has:page.getByText(name,{exact:true})})).toBeVisible();
 await page.getByRole('row').filter({has:page.getByText('Wallet',{exact:true})}).getByRole('button',{name:'Register existing Safe',exact:true}).click();
 await expect(page.getByLabel('Project identifier')).toHaveValue('wallet');await page.getByLabel('Safe display name').fill('Wallet treasury');await page.getByLabel('Deployed Safe address').fill(projectAddress);
 await page.getByRole('button',{name:'Verify Safe',exact:true}).click();await page.getByRole('button',{name:'Prepare controller registration',exact:true}).click();await expect(page.getByRole('dialog')).toBeVisible();await page.getByRole('dialog').getByRole('button',{name:'×',exact:true}).click();
 await page.getByRole('row').filter({has:page.getByText('Wallet',{exact:true})}).getByRole('button',{name:'Prepare new Safe',exact:true}).click();
 await expect(page.getByLabel('Project identifier')).toHaveValue('wallet');await page.getByLabel('Safe display name').fill('Wallet treasury');await page.getByLabel('Signer addresses').fill(actor);
 await page.getByRole('button',{name:'Review deployment proposal',exact:true}).click();await expect(page.getByText('Predicted Safe: '+projectAddress)).toBeVisible();
 assert.deepEqual(calls,['reject','inspect','register','create']);assert.deepEqual(await page.evaluate(()=>window.walletRequests),['eth_accounts']);
 await page.getByRole('dialog').getByRole('button',{name:'×',exact:true}).click();
 for(const width of [390,1280]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth+1),false);}
 assert.deepEqual(errors,[]);console.log('Safe rejection, registration, creation review, no automatic signing and responsive layout passed.');
}finally{await browser.close();}
