import {ROOT,fail} from './policy.mjs';
// Existing TLD native session is checked locally; no session secret crosses DBs.
const millis=value=>value instanceof Date?value.getTime():Date.parse(value);
export async function readTldNativeEntry(db,{sessionHash,authenticatedAt,now=Date.now}={}) {
 const r=(await db.query(`SELECT s.principal,s.authenticated_at,s.expires_at,n.method,n.proof_digest
 FROM public.tld_sessions s JOIN public.tld_read_native_sessions n ON n.session_hash=s.hash
 WHERE s.hash=$1 AND s.principal=$2 AND n.principal=s.principal AND n.authenticated_at=s.authenticated_at
 AND s.expires_at>pg_catalog.clock_timestamp() AND n.expires_at>pg_catalog.clock_timestamp()
 AND s.authenticated_at>pg_catalog.clock_timestamp()-interval '5 minutes'`,[sessionHash,ROOT])).rows[0];
 const checkedAt=now(),auth=millis(r?.authenticated_at),expiresAt=Math.min(millis(r?.expires_at),auth+300000);
 if(!r||r.method!=='tld-native-root-safe-v1'||!/^[a-f0-9]{64}$/.test(r.proof_digest??'')||auth!==millis(authenticatedAt)||auth>checkedAt||auth<checkedAt-300000||expiresAt<=checkedAt)throw fail('Fresh native controller sign-in required',403);
 return {principal:ROOT,checkedAt,expiresAt,proofDigest:r.proof_digest};
}
