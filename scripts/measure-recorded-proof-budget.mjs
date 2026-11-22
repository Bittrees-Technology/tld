// Fixture-only multi-repository compatibility measurement. No live fetch path.
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {wholeOperationFixture} from '../tests/recorded-operation-fixture.mjs';
export async function recordedFixtureApi(rolesRepo) {
 const load=path=>import(pathToFileURL(resolve(rolesRepo,path)).href);
 const [fixture,transport,dependencies,reader,manifest,bgov,model,shared,root,prepare]=await Promise.all([
  load('tests/read-admission-fixture.mjs'),load('lib/read-admission-transport.mjs'),load('lib/read-admission-dependencies.mjs'),
  load('lib/site-authority/reader.mjs'),load('lib/site-authority/manifest.mjs'),load('lib/bgov.mjs'),load('lib/read-admission-model.mjs'),
  load('shared/read-admission.mjs'),load('lib/read-admission-root.mjs'),load('scripts/prepare-legacy-email-delivery.mjs')]);
 const api={readFixture:fixture.readFixture,createTransport:transport.createReadAdmissionTransport,collect:dependencies.collectLegacyEmailDeliveryDependencies,
  readRegistry:reader.readSiteAuthority,registryAbi:reader.abi,deployment:reader.deployment,siteManifest:manifest.siteManifest,manifestDigest:manifest.manifestDigest,
  bgovImplementation:bgov.IMPLEMENTATION,digest:model.readAdmissionDigest,capsuleMessage:shared.readAdmissionCapsuleMessage,readRootClosure:root.readRootClosure,
  prepareReview:prepare.prepareLegacyEmailDeliveryReview};
 const bootstrap=await load('lib/read-admission-bootstrap.mjs');
 const {readFile}=await import('node:fs/promises');
 api.collectBootstrap=bootstrap.collectReadAdmissionBootstrap;api.initializeBootstrap=bootstrap.initializeReadAdmissionBootstrap;
 api.collectCapsule=dependencies.collectReadAdmissionDependencies;api.collectRoot=dependencies.collectReadAdmissionRootDependencies;
 api.rootReview={version:root.RECORDED_ROOT_MODE,...root.RECORDED_ROOT_PINS};
 api.contributorArtifact=JSON.parse(await readFile(resolve(rolesRepo,'tests/fixtures/read-admission-contributor-code.json'),'utf8'));
 return api;
}
export async function measureRecordedProofBudget(rolesRepo) {
 const api=await recordedFixtureApi(rolesRepo);
 const results=[];
 for(const cache of [false,true]) {
  const f=await wholeOperationFixture(api,{cache,wrapped:true}),started=Date.now();
  try{const r=await f.run();results.push({cache,ok:true,elapsedMs:Date.now()-started,stage:r.stage,usage:r.usage,methods:r.counts,cacheUsage:r.cache});}
  catch(e){results.push({cache,ok:false,elapsedMs:Date.now()-started,error:e.shortMessage??e.message,details:e.details,stage:f.stage,usage:f.base.usage(),methods:f.counts});}
  finally{f.transport.close();}
 }
 return results;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
 if(process.argv[2]!=='--roles-repo'||!process.argv[3])throw Error('An existing authorized local Roles checkout is required');
 console.log(JSON.stringify(await measureRecordedProofBudget(process.argv[3]),null,2));
}
