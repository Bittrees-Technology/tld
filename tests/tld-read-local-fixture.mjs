import {TLD_PUBLICATION_QUERY_CONFIG} from '../lib/tld-publication-database.mjs';
import {PGlite} from '@electric-sql/pglite';
import {readFile} from 'node:fs/promises';
import {ROOT} from '../lib/policy.mjs';
export async function tldReadLocalFixture({db=new PGlite(),proposal,publicDefaults=false}={}) {
 if(publicDefaults)await db.exec('ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO PUBLIC;ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON FUNCTIONS TO PUBLIC');
 await db.exec(`CREATE TABLE public.tld_sessions(hash text PRIMARY KEY,principal text NOT NULL,authenticated_at timestamptz NOT NULL,expires_at timestamptz NOT NULL);
 CREATE TABLE public.tld_proposals(id uuid PRIMARY KEY,actor text NOT NULL,payload jsonb NOT NULL,message text NOT NULL,digest text NOT NULL,safe_tx_hash text NOT NULL,transaction_data jsonb NOT NULL,status text NOT NULL DEFAULT 'prepared',proof jsonb,created_at timestamptz NOT NULL DEFAULT clock_timestamp(),checked_at timestamptz);`);
 await db.exec(await readFile(new URL('../read-assurance-tld.sql',import.meta.url),'utf8'));
 const sessionHash='e'.repeat(64),authenticatedAt=new Date().toISOString();
 await db.query("INSERT INTO public.tld_sessions VALUES($1,$2,$3,clock_timestamp()+interval '1 hour')",[sessionHash,ROOT,authenticatedAt]);
 await db.query("INSERT INTO public.tld_read_native_sessions SELECT hash,principal,authenticated_at,expires_at,'tld-native-root-safe-v1',$2 FROM public.tld_sessions WHERE hash=$1",[sessionHash,'a'.repeat(64)]);
 if(proposal)await db.query('INSERT INTO public.tld_proposals(id,actor,payload,message,digest,safe_tx_hash,transaction_data) VALUES($1,$2,$3,$4,$5,$6,$7)',
  [proposal.id,ROOT,JSON.stringify(proposal.payload),proposal.message,proposal.digest,proposal.safe_tx_hash,JSON.stringify(proposal.transaction_data)]);
 const nativeDb=typeof db.transaction==='function'?{query:(text,params=[],{signal}={})=>db.transaction(async tx=>{
  if(signal?.aborted)throw signal.reason;
  await tx.query(TLD_PUBLICATION_QUERY_CONFIG);
  return tx.query(text,params);
 })}:db;
 return {db,nativeDb,sessionHash,authenticatedAt};
}
