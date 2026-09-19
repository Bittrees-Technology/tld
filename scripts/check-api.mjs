import assert from 'node:assert/strict';
import {generatePrivateKey,privateKeyToAccount} from 'viem/accounts';
const base=process.env.TEST_ORIGIN||'http://127.0.0.1:4473',origin='https://tld.bittrees.org';
async function request(path,body,headers={}){return fetch(base+'/api/'+path,{method:body?'POST':'GET',headers:{...(body?{'Content-Type':'application/json',Origin:origin}:{}),...headers},body:body?JSON.stringify(body):undefined});}
assert.equal((await request('workspace')).status,401);
assert.equal((await request('action',{revision:0,action:{type:'entry.create',text:'Denied'}})).status,401);
assert.equal((await request('auth/challenge',{address:'0x'+'a'.repeat(40)},{Origin:'https://evil.example'})).status,403);
const account=privateKeyToAccount(generatePrivateKey());
const c=await request('auth/challenge',{address:account.address});assert.equal(c.status,200);
const {message}=await c.json(),cookie=c.headers.get('set-cookie').split(';')[0];
const signature=await account.signMessage({message});
assert.equal((await request('auth/verify',{signature},{Cookie:cookie})).status,403);
assert.equal((await request('auth/verify',{signature},{Cookie:cookie})).status,401);
console.log('PASS: private reads, private writes, origin protection, valid outsider signature rejection, nonce replay rejection.');
