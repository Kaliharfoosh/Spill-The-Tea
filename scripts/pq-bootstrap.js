#!/usr/bin/env node
// npm run pq-bootstrap - give the current Moderators and Admin their first signed role grant
// (PQ-ACIL Milestone B, docs/pq-signatures-plan.md section 5).
//
// Run it once before switching PQ_ENFORCE to "enforce". It signs a first grant for every Moderator and
// Admin who has none yet (role_version + 1 and the grant, one transaction per user).
// Users who HAVE grants that fail the check are only listed ("SKIPPED"): that is what tampering looks
// like, and signing them would make it permanent. After rotating the signing keys, when every old grant
// fails because its key is gone, add --resign to re-sign them too. Always --dry-run first and compare
// the list with the people who really are Moderators and the Admin.
//
//   npm run pq-bootstrap -- --env local --dry-run        list who would be signed, change nothing
//   npm run pq-bootstrap -- --env local --yes            local PGlite (./.pglite; stop the dev server)
//   npm run pq-bootstrap -- --env preview --yes          the database in DATABASE_URL, preview keys
//   npm run pq-bootstrap -- --env production --resign --yes   after a key rotation only
//
// Needs in the environment (.env): PQ_ENFORCE=monitor or enforce, PQ_MLDSA_PRIVATE_KEY and
// PQ_SLHDSA_PRIVATE_KEY for THAT environment, and keys/pq-public.<env>.json. --env must name the
// environment the server runs as (VERCEL_ENV), or the server would refuse every grant (PQ-13).
// Prints user ids, handles and roles only (staff accounts), never keys or the connection string.
import { ENVIRONMENTS, PqError } from '../backend/pq/dualSign.js';
import { bootstrapGrants } from '../backend/roleGrants.js';

const args = process.argv.slice(2);
const env = args[args.indexOf('--env') + 1];
const dryRun = args.includes('--dry-run');
const resign = args.includes('--resign');

if (!ENVIRONMENTS.includes(env) || args.indexOf('--env') === -1 || (!dryRun && !args.includes('--yes'))) {
  console.error('Usage: npm run pq-bootstrap -- --env <local|preview|production> (--dry-run | --yes)');
  process.exit(2);
}
// currentEnv() reads VERCEL_ENV: make this process sign for the environment named on the command line.
if (env === 'local') delete process.env.VERCEL_ENV;
else process.env.VERCEL_ENV = env;

// A transaction needs ONE connection: a pg client on Postgres, or the single local PGlite.
let db;
let close = async () => {};
if (process.env.DATABASE_URL) {
  const { default: pg } = await import('pg');
  const { poolOptions } = await import('../backend/db/connection.js');
  const client = new pg.Client(poolOptions(process.env.DATABASE_URL));
  await client.connect();
  db = {
    query: (sql, params) => client.query(sql, params),
    async transaction(work) {
      await client.query('BEGIN');
      try {
        const result = await work(client);
        await client.query('COMMIT');
        return result;
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      }
    },
  };
  close = () => client.end();
} else {
  const { getDb } = await import('../backend/db/connection.js');
  db = await getDb();
}

try {
  const { signed, skipped } = await bootstrapGrants(db, { dryRun, resign });
  for (const s of signed) console.log(`${dryRun ? 'would sign' : 'signed    '}  user:${s.id}  ${s.handle}  ${s.role}${s.version ? `  v${s.version}` : ''}`);
  for (const s of skipped) console.log(`SKIPPED     user:${s.id}  ${s.handle}  ${s.role}  (${s.reason})`);
  console.log(`${signed.length} grant(s) ${dryRun ? 'to sign' : 'signed'} for ${env}.`);
  // The fake Admin (backend/honeytokens.js) is skipped on purpose: not a problem.
  const failing = skipped.filter((s) => s.reason !== 'honeytoken');
  if (failing.length) {
    console.log(`${failing.length} account(s) have grants that fail the check: possible tampering (docs/runbook.md scenario F).`);
    console.log('Check them. Only after a key rotation, re-run with --resign.');
    process.exitCode = 3;
  }
} catch (err) {
  console.error(err instanceof PqError ? err.message : `Failed: ${err.code ?? err.message}`);
  process.exitCode = 1;
} finally {
  await close();
}
