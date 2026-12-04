// Database layer.
// - On Vercel (and whenever DATABASE_URL is set) we talk to Neon Postgres over TLS.
// - Locally without DATABASE_URL we use PGlite: real Postgres compiled to WASM,
//   stored in ./.pglite, so teammates can run the app with zero setup.
// Both expose the same query(sql, params) -> { rows } shape.

import { readFileSync } from 'node:fs';
import { logSafe } from '../log.js';
import { databaseTlsOptions, MIN_TLS_VERSION, PQ_GROUP } from '../tlsPolicy.js';
import { SCHEMA, checkSchemaVersion } from './schema.js';
import { seed, seedAdmin } from './seed.js';

let dbPromise;

// Timeouts (WP 1.7, ASVS-API-01). A slow or stuck query must not hold a serverless function
// (and a database connection) until Vercel kills it at maxDuration (10 s, see vercel.json).
// statement_timeout is enforced by Postgres itself, so it cancels the query on the server too.
// Note: PGlite (local) ignores statement_timeout; it is proven against real Postgres in CI.
export const STATEMENT_TIMEOUT_MS = 5000;
export const CONNECT_TIMEOUT_MS = 5000;
export const IDLE_TIMEOUT_MS = 60_000;

export function poolOptions(connectionString) {
  let url;
  try {
    url = new URL(connectionString);
  } catch {
    throw new Error('DATABASE_URL must be a valid PostgreSQL URL');
  }

  const ssl = databaseTlsOptions();

  // pg replaces the entire ssl object when the URL carries SSL options.
  // Keep any configured certificate files while enforcing the app's TLS policy.
  for (const [parameter, option] of [['sslcert', 'cert'], ['sslkey', 'key'], ['sslrootcert', 'ca']]) {
    const path = url.searchParams.getAll(parameter).at(-1);
    if (path) ssl[option] = readFileSync(path);
    url.searchParams.delete(parameter);
  }
  url.searchParams.delete('ssl');
  url.searchParams.delete('sslmode');
  const sslnegotiation = url.searchParams.getAll('sslnegotiation').at(-1);
  url.searchParams.delete('sslnegotiation');

  return {
    connectionString: url.toString(),
    ssl,
    sslnegotiation,
    max: 3,
    // Keep idle connections for 60 s (pg-pool default: 10 s). Opening one costs ~6 round trips
    // (TCP, SSLRequest, TLS 1.3 hybrid handshake, SCRAM login); reusing one costs none, so warm
    // requests skip the handshake. max stays 3, and Neon's pooler endpoint accepts many clients.
    idleTimeoutMillis: IDLE_TIMEOUT_MS,
    statement_timeout: STATEMENT_TIMEOUT_MS, // Postgres cancels any query running longer
    connectionTimeoutMillis: CONNECT_TIMEOUT_MS, // give up if the database can't be reached
  };
}

async function connect() {
  if (process.env.DATABASE_URL) {
    const { default: pg } = await import('pg');
    const pool = new pg.Pool(poolOptions(process.env.DATABASE_URL));
    // Create tables + demo data on first start. The advisory lock stops two
    // serverless instances starting at once from seeding twice.
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(7331)');
      // Build tables only in an empty database. After that the app never runs CREATE, so it can
      // connect as the restricted spill_app role (WP 1.10, docs/db-roles.md).
      if (await checkSchemaVersion(client)) await client.query(SCHEMA); // refuses an older schema
      await seed(client);
      await seedAdmin(client);
      await client.query('COMMIT');
      // The client offers exactly one group, so a successful connection used it.
      logSafe('db.tls.hybrid-verified', { protocol: MIN_TLS_VERSION, group: PQ_GROUP });
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
    return {
      kind: 'neon',
      query: (sql, params) => pool.query(sql, params),
      async transaction(work) {
        const connection = await pool.connect();
        try {
          await connection.query('BEGIN');
          const result = await work(connection);
          await connection.query('COMMIT');
          return result;
        } catch (error) {
          await connection.query('ROLLBACK');
          throw error;
        } finally {
          connection.release();
        }
      },
    };
  }

  const { PGlite } = await import('@electric-sql/pglite');
  const lite = new PGlite('./.pglite');
  const db = {
    kind: 'pglite',
    query: (sql, params) => lite.query(sql, params),
    exec: (sql) => lite.exec(sql),
    transaction: (work) => lite.transaction(work),
  };
  if (await checkSchemaVersion(db)) await db.exec(SCHEMA);
  await seed(db);
  await seedAdmin(db);
  return db;
}

// Tests only: run the whole app against an in-memory PGlite they built, so no test ever opens
// ./.pglite or DATABASE_URL (Neon). Refused in production so it can't be misused there.
export function useTestDb(db) {
  if (process.env.NODE_ENV === 'production') throw new Error('useTestDb() is for tests only');
  dbPromise = Promise.resolve({
    kind: 'test',
    query: (sql, params) => db.query(sql, params),
    transaction: (work) => db.transaction(work),
  });
}

// The first request on a server instance connects and checks the schema; later requests reuse it.
// A FAILED start is not kept: the next request tries again. Otherwise one bad moment (the database
// still on the old schema while a deploy goes live, or Neon briefly unreachable) would break that
// Vercel instance until Vercel happened to replace it. That is what kept the site down for ~90 s
// after the v8 migration on 3 Dec 2026 had already finished.
export function getDb() {
  dbPromise ??= connect().catch((error) => {
    dbPromise = undefined; // forget the failure, so the next call runs connect() again
    throw error;
  });
  return dbPromise;
}

export async function query(sql, params = []) {
  const db = await getDb();
  return db.query(sql, params);
}

export async function transaction(work) {
  const db = await getDb();
  return db.transaction(work);
}
