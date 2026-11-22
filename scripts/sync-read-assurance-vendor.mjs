// Local source packaging only. Never fetches, installs, provisions or publishes.
import {build} from 'esbuild';
import {readFile,writeFile,stat} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {resolve,relative,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
const root=resolve(process.argv[2]||'');
if(!process.argv[2])throw Error('Pass the existing authorized Roles checkout');
const remote=execFileSync('git',['remote','get-url','origin'],{cwd:root,encoding:'utf8'}).trim();
if(!/github\.com[:/]Bittrees-Technology\/roles(?:\.git)?$/i.test(remote))throw Error('Authorized Roles source required');
const exports=[
 ['lib/read-publication-intents.mjs',['parseReadPublicationCommand','readPublicationCommandDigest','readPublicationProposal','registerReadPublicationIntent','readPublicationIntent','parseReadPublicationReceipt','READ_PUBLICATION_FINALIZER_BODY_DIGEST','READ_PUBLICATION_INTENT_GUARD_BODY_DIGEST','READ_PUBLICATION_CONTROLLER_LOCK_BODY_DIGEST']],
 ['lib/read-admission-dependencies.mjs',['collectReadAdmissionDependencies','collectReadAdmissionRootDependencies','collectLegacyEmailDeliveryDependencies']],
 ['lib/read-admission-bootstrap.mjs',['collectReadAdmissionBootstrap','initializeReadAdmissionBootstrap']],
 ['lib/read-admission-transport.mjs',['createReadAdmissionTransport']],
 ['lib/read-admission-root.mjs',['readRootClosure','RECORDED_ROOT_MODE','RECORDED_ROOT_PINS']],
 ['lib/read-admission-watch.mjs',['READ_WATCH_DIGEST','readWatchDescriptor']],
];
const entry=exports.map(([path,names])=>`export {${names.join(',')}} from './${path}';`).join('\n');
const out=await build({absWorkingDir:root,stdin:{contents:entry,resolveDir:root,sourcefile:'roles-read-assurance.entry.mjs'},
 bundle:true,platform:'node',format:'esm',packages:'external',treeShaking:true,write:false,metafile:true,legalComments:'inline'});
const sha=b=>createHash('sha256').update(b).digest('hex'),inputs=[];
for(const key of Object.keys(out.metafile.inputs).sort()){
 if(key.includes('roles-read-assurance.entry.mjs')||key==='<stdin>')continue;
 const path=resolve(root,key),name=relative(root,path).split(sep).join('/');
 if(name.startsWith('../')||!['lib/','shared/','adapters/'].some(p=>name.startsWith(p))||/private|\.env|operations|\.db$/i.test(name))throw Error('Source closure contains an unreviewed resource');
 const bytes=await readFile(path);if(bytes.length>1024*1024)throw Error('Source resource too large');
 inputs.push({path:name,sha256:sha(bytes),bytes:bytes.length});
}
let code=out.outputFiles[0].text;
// Generated source comments must use canonical repository paths, not local paths.
code=code.replaceAll(root,'roles');
if(code.includes(root)||/Users\//.test(code))throw Error('Local path in generated source');
const metadata={repository:'Bittrees-Technology/roles',commit:execFileSync('git',['rev-parse','HEAD'],{cwd:root,encoding:'utf8'}).trim(),
 dirty:!!execFileSync('git',['status','--porcelain'],{cwd:root,encoding:'utf8'}).trim(),
 sourceTreeDigest:sha(JSON.stringify(inputs)),bundleSha256:sha(code),inputs,
 exports:exports.flatMap(([,names])=>names),externalImports:out.metafile.outputs[Object.keys(out.metafile.outputs)[0]].imports.filter(i=>i.external).map(i=>i.path).sort()};
const dir=resolve(fileURLToPath(new URL('..',import.meta.url)),'lib');
await writeFile(resolve(dir,'roles-read-assurance-vendor.mjs'),code);
await writeFile(resolve(dir,'roles-read-assurance-vendor.source.json'),JSON.stringify(metadata,null,2)+'\n');
console.log(JSON.stringify({files:inputs.length,bytes:Buffer.byteLength(code),sourceTreeDigest:metadata.sourceTreeDigest,dirty:metadata.dirty}));
