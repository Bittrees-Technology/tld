import {chromium,expect} from '@playwright/test';import assert from 'node:assert/strict';import {readFile} from 'node:fs/promises';import {resolve,extname} from 'node:path';
import {ROOT,initial} from '../lib/policy.mjs';
const browser=await chromium.launch(),origin='https://tld.test',root=resolve('dist'),actor='0x'+'2'.repeat(40),projectAddress='0x'+'3'.repeat(40),hash='0x'+'4'.repeat(64);const calls=[];let includeBase=false;const dashboardReads=[];
try{
 const context=await browser.newContext({viewport:{width:1280,height:1000}});
 await context.addInitScript(actor=>{window.walletRequests=[];window.ethereum={request:async x=>{window.walletRequests.push(x.method);if(x.method==='eth_accounts')return [actor];throw Error('Unexpected signing')}}},actor);
 await context.route('**/*',async route=>{
  const req=route.request(),url=new URL(req.url());if(url.origin!==origin)return route.abort();let data;
  const prepared={safe:ROOT,transaction:{to:ROOT,value:'0',nonce:7},typedData:{}};
  if(url.pathname==='/api/workspace')data={principal:actor,revision:0,document:initial(),access:{read:true,write:true,manage:false},preparation:{projects:['crypto-directory','nftfactory','technology','wallet'],policy:false,workspace:false,safes:[{chainId:1,address:ROOT}]},sources:[],memberships:[],audit:[],safes:[{address:ROOT,name:'bittrees.eth'},{address:projectAddress,name:'CryptoDirectory governing Safe',label:'CryptoDirectory governing Safe',project:'crypto-directory',projectSafe:true,ens:null,chainId:1},...(includeBase?[{address:ROOT,name:'Base Wallet',project:'wallet',projectSafe:true,chainId:8453}]:[])]};
  else if(url.pathname==='/api/sso/profile')data={status:'not-shared',fields:null};
  else if(url.pathname==='/api/sso/status')data={configured:true,action:null};
  else if(url.pathname==='/api/safe/ens')data={status:'matching',name:'bittrees.eth',resolvedAddress:ROOT};
  else if(url.pathname==='/api/safe/dashboard'){dashboardReads.push(Number(url.searchParams.get('chainId')));data={state:{chainId:Number(url.searchParams.get('chainId')),address:ROOT,owners:[actor],threshold:1,nonce:7,proposers:{status:'complete',delegates:[]}},balance:url.searchParams.get('chainId')==='8453'?'2':'0',modules:[],list:{ok:true,results:[{safeTxHash:hash,nonce:7,to:ROOT,value:'0',confirmations:[],isExecuted:false}],count:1,next:null}};}
  else if(url.pathname==='/api/safe/project-status')data={items:req.postDataJSON().projects.map(project=>({project,ens:({'nftfactory':'nftfactory.eth','crypto-directory':'cryptodirectory.eth','bittrees-org':'bittrees.eth','id-agent-control-center':'idacc.bittrees.eth'})[project]||project+'.bittrees.eth',status:project==='nftfactory'?'safe-found':'no-address',address:project==='nftfactory'?'0x'+'3'.repeat(40):null,checkedAt:new Date().toISOString()}))};
  else if(url.pathname==='/api/safe/prepare'){const body=req.postDataJSON();if(body.kind==='batch'){assert.equal(body.chainId,1);assert.equal(body.safe,ROOT);assert.equal(body.nonce,7);assert.equal(body.calls.length,2);calls.push('batch');data={...prepared,kind:'batch',calls:body.calls,simulation:{passed:true,readOnly:true}};}else{assert.deepEqual(body,{chainId:1,safe:ROOT,kind:'reject',hash,nonce:7});calls.push('reject');data={...prepared,kind:'reject'};}}
  else if(url.pathname==='/api/safe/inspect'){const body=req.postDataJSON();assert.equal(body.address,projectAddress);calls.push('inspect');data={config:body,owners:[actor],threshold:1,version:'1.4.1'};}
  else if(url.pathname==='/api/controller/prepare'){const body=req.postDataJSON();if(body.action.type==='project.update'){assert.equal(body.action.project,'nftfactory');assert.equal(body.action.ens,'nftfactory.eth');calls.push('project-update')}else if(body.action.type==='safe.update'){assert.equal(body.action.previousAddress,projectAddress);assert.equal(body.action.project,'crypto-directory');calls.push('safe-update')}else{assert.equal(body.action.type,'safe.register');assert.equal(body.action.project,'wallet');calls.push('register')}data={...prepared,kind:'policy'};}
  else if(url.pathname==='/api/safe/create'){const body=req.postDataJSON();assert.deepEqual(body.owners,[actor]);assert.equal(body.threshold,1);calls.push('create');data=body.chainId===1?{...prepared,chainId:1,kind:'project-safe-deployment',projectSafe:{...body,address:projectAddress}}:{chainId:body.chainId,kind:'project-safe-deployment',deploymentTransaction:{to:projectAddress,data:'0x1234',value:'0x0',chainId:'0x'+body.chainId.toString(16)},projectSafe:{...body,address:projectAddress}};}
  else if(url.pathname.startsWith('/api/'))throw Error('Unexpected API '+url.pathname);
  if(data)return route.fulfill({contentType:'application/json',body:JSON.stringify(data)});
  const path=resolve(root,(url.pathname.startsWith('/assets/')||url.pathname==='/favicon.svg')?'.'+url.pathname:'index.html');assert.ok(path.startsWith(root+'/'));return route.fulfill({contentType:{'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'}[extname(path)]||'application/octet-stream',body:await readFile(path)});
 });
 const page=await context.newPage(),errors=[];page.on('pageerror',e=>errors.push(e.message));await page.goto(origin);
 await expect(page.getByRole('button',{name:'Prepare contributor deployment',exact:true})).toHaveCount(0);
 await expect(page.getByText('Resolves to a Safe',{exact:true}).first()).toBeVisible();
 await expect(page.getByRole('row').filter({has:page.getByText('Operations',{exact:true})})).toContainText('Not registered');
 await expect(page.getByRole('row').filter({has:page.getByText('Operations',{exact:true})})).toContainText('Preparation access required');
 const packagePanel=page.locator('details').filter({hasText:'Prepare a combined project approval'});
 await packagePanel.locator('summary').first().click();
 await expect(packagePanel.locator('select option')).toHaveText(['Choose an authorized project','crypto-directory','nftfactory','technology','wallet']);
 await expect(packagePanel.locator('textarea[name=policy]')).toHaveCount(0);
 await packagePanel.locator('summary').first().click();
 await page.getByRole('button',{name:'Combine transactions',exact:true}).click();
 const batchCalls=[{name:'First reviewed call',to:ROOT,value:'0',data:'0x1234'},{name:'Second reviewed call',to:projectAddress,value:'0',data:'0xabcd'}];
 await page.getByLabel('Load reviewed calls').setInputFiles({name:'calls.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(batchCalls))});
 await page.getByRole('button',{name:'Review before signing',exact:true}).click();
 await expect(page.getByRole('heading',{name:'2 contract calls · one Safe approval'})).toBeVisible();
 await expect(page.getByText('1. First reviewed call', {exact:false})).toBeVisible();
 assert.deepEqual(await page.evaluate(()=>window.walletRequests),['eth_accounts']);
 await page.getByRole('dialog').getByRole('button',{name:'×',exact:true}).click();

 await page.getByRole('button',{name:'Reject',exact:true}).click();await expect(page.getByRole('heading',{name:'Review rejection'})).toBeVisible();await expect(page.getByText(/cancels all competing proposals/)).toBeVisible();await page.getByRole('dialog').getByRole('button',{name:'×',exact:true}).click();
 await expect(page.getByRole('heading',{name:'Projects & subDAOs'})).toBeVisible();
 for(const name of ['Technology','Business','Community'])await expect(page.getByRole('row').filter({has:page.getByText(name,{exact:true})})).toBeVisible();
 await page.getByRole('row').filter({has:page.getByText('Wallet',{exact:true})}).getByRole('button',{name:'Register existing Safe',exact:true}).click();
 await expect(page.getByRole('combobox',{name:'Project identifier',exact:true})).toHaveValue('wallet');await page.getByRole('textbox',{name:'Safe display name',exact:true}).fill('Wallet treasury');await page.getByLabel('Deployed Safe address').fill(projectAddress);
 await page.getByRole('button',{name:'Verify Safe',exact:true}).click();await page.getByRole('button',{name:'Prepare controller registration',exact:true}).click();await expect(page.getByRole('dialog')).toBeVisible();await page.getByRole('dialog').getByRole('button',{name:'×',exact:true}).click();
 await page.getByRole('row').filter({has:page.getByText('Wallet',{exact:true})}).getByRole('button',{name:'Prepare new Safe',exact:true}).click();
 await expect(page.getByRole('combobox',{name:'Project identifier',exact:true})).toHaveValue('wallet');await page.getByRole('textbox',{name:'Safe display name',exact:true}).fill('Wallet treasury');await page.getByLabel('Signer addresses').fill(actor);
 await page.getByRole('button',{name:'Review deployment proposal',exact:true}).click();await expect(page.getByText('Predicted Safe: '+projectAddress)).toBeVisible();
 assert.deepEqual(calls,['batch','reject','inspect','register','create']);assert.deepEqual(await page.evaluate(()=>window.walletRequests),['eth_accounts']);
 await page.getByRole('dialog').getByRole('button',{name:'×',exact:true}).click();
 for(const [id,name] of [[8453,'Base'],[4663,'Robinhood'],[11155111,'Ethereum Sepolia'],[84532,'Base Sepolia'],[46630,'Robinhood Testnet']]){
  await page.getByRole('combobox',{name:'Network',exact:true}).selectOption(String(id));
  await expect(page.getByRole('combobox',{name:'Safe account',exact:true})).toBeDisabled();
  await expect(page.getByText('No Safe registered on '+name+'. Choose a project above to register or prepare one.')).toBeVisible();
  await expect(page.getByRole('row').filter({has:page.getByText('Governance',{exact:true})})).toContainText('Not registered');
  await page.getByRole('row').filter({has:page.getByText('Technology',{exact:true})}).getByRole('button',{name:'Prepare new Safe',exact:true}).click();
  await expect(page.getByRole('combobox',{name:'Project identifier',exact:true})).toHaveValue('technology');
  await page.getByLabel('Signer addresses').fill(actor);
  await page.getByRole('button',{name:'Review deployment proposal',exact:true}).click();
  await expect(page.getByRole('dialog').getByText('Network: '+name,{exact:true})).toBeVisible();
  await expect(page.getByRole('button',{name:'Deploy with wallet',exact:true})).toBeVisible();
  await page.getByRole('dialog').getByRole('button',{name:'×',exact:true}).click();
 }
 assert.deepEqual(await page.evaluate(()=>window.walletRequests),['eth_accounts']);
 for(const width of [390,1280]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth+1),false);}
 await page.getByRole('combobox',{name:'Network',exact:true}).selectOption('1');
 const nft=page.getByRole('row').filter({has:page.getByText('NFTFactory',{exact:true})});
 await expect(nft).toContainText('Safe detected · controller approval required');
 await expect(nft.getByRole('link',{name:'NFTFactory',exact:true})).toHaveAttribute('href','https://nftfactory.org');
 await nft.getByRole('button',{name:'Edit project',exact:true}).click();
 await expect(page.getByLabel('ENS name (optional)')).toHaveValue('nftfactory.eth');
 await page.getByLabel('Project label').fill('NFTFactory directory');
 await page.getByRole('button',{name:'Review project changes',exact:true}).click();
 await expect(page.getByRole('dialog')).toBeVisible();await page.getByRole('dialog').getByRole('button',{name:'×',exact:true}).click();
 const crypto=page.getByRole('row').filter({has:page.getByText('CryptoDirectory',{exact:true})});
 await expect(crypto).toContainText('Registered');await crypto.getByRole('button',{name:'Edit Safe assignment',exact:true}).click();
 await expect(page.getByLabel('Deployed Safe address')).toHaveValue(projectAddress);
 await page.getByRole('textbox',{name:'Safe display name',exact:true}).fill('Updated directory Safe');
 await page.getByRole('button',{name:'Verify Safe',exact:true}).click();await page.getByRole('button',{name:'Prepare controller registration',exact:true}).click();
 await expect(page.getByRole('dialog')).toBeVisible();await page.getByRole('dialog').getByRole('button',{name:'×',exact:true}).click();
 assert.ok(calls.includes('project-update')&&calls.includes('safe-update'));
 await page.getByRole('combobox',{name:'View',exact:true}).selectOption('missing');await expect(crypto).toHaveCount(0);
 await page.getByRole('combobox',{name:'View',exact:true}).selectOption('all');
 includeBase=true;await page.reload();
 await expect(page.getByText('0 ETH',{exact:true})).toBeVisible();
 await page.getByRole('combobox',{name:'Network',exact:true}).selectOption('8453');
 await expect(page.getByText('2 ETH',{exact:true})).toBeVisible();
 await expect(page.getByRole('link',{name:'Open in Safe'})).toHaveAttribute('href','https://app.safe.global/home?safe=base:'+ROOT);
 await page.getByRole('combobox',{name:'Network',exact:true}).selectOption('1');
 await expect(page.getByText('0 ETH',{exact:true})).toBeVisible();
 assert.ok(dashboardReads.includes(1)&&dashboardReads.includes(8453));
 await page.getByLabel('Find a project').fill('CryptoDirectory');await expect(page.getByRole('row').filter({has:page.getByText('CryptoDirectory',{exact:true})})).toContainText('Registered');
 await page.screenshot({path:'/tmp/tld-project-identity-directory.png',fullPage:true});
 assert.deepEqual(errors,[]);console.log('All six networks, subDAO preparation, Safe rejection, registration, creation review, no automatic signing and responsive layout passed.');
}finally{await browser.close();}
