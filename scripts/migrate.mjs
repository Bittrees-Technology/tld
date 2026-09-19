import {neon} from '@neondatabase/serverless';
import {readFileSync} from 'node:fs';
import {initial} from '../lib/policy.mjs';
const sql=neon(process.env.DATABASE_URL);
await sql.transaction(readFileSync(new URL('../schema.sql',import.meta.url),'utf8').split(';').map(v=>v.trim()).filter(Boolean).map(v=>sql.query(v)));
await sql`INSERT INTO tld_state(singleton,document) VALUES(true,${JSON.stringify(initial())}::jsonb) ON CONFLICT DO NOTHING`;
console.log('TLD tables ready');
