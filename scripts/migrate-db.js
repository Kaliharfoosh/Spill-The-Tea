import { migrateToV5 } from '../backend/db/migrate-v5.js';
import { MIGRATE_V6 } from '../backend/db/migrate-v6.js';
import { MIGRATE_V7 } from '../backend/db/migrate-v7.js';
import { MIGRATE_V9 } from '../backend/db/migrate-v9.js';
import { MIGRATE_V8 } from '../backend/db/migrate-v8.js';
import { MIGRATE_V10 } from '../backend/db/migrate-v10.js';
import { MIGRATE_V11 } from '../backend/db/migrate-v11.js';
import { MIGRATE_V12 } from '../backend/db/migrate-v12.js';
import { migrateToV13 } from '../backend/db/migrate-v13.js';
import { poolOptions } from '../backend/db/connection.js';
import { logSafe } from '../backend/log.js';

async function openDatabase() {
  if (process.env.DATABASE_URL) {
    const { default: pg } = await import('pg');
    const client = new pg.Client(poolOptions(process.env.DATABASE_URL));
    await client.connect();
    return { db: client, close: () => client.end() };
  }

  const { PGlite } = await import('@electric-sql/pglite');
  const db = new PGlite('./.pglite');
  return { db, close: () => db.close() };
}

if (!process.argv.includes('--yes')) {
  logSafe('db.migrate.refused', { reason: 'Confirm the database target and rerun with --yes' }, 'warn');
  process.exitCode = 1;
} else {
  try {
    const { db, close } = await openDatabase();
    try {
      const { rows: [{ version }] } = await db.query('SELECT max(version) AS version FROM schema_version');
      if (version === 4) await migrateToV5(db);
      if (version === 4 || version === 5) await db.query(MIGRATE_V6);
      // Each step only on a database that hasn't had it yet: MIGRATE_V7 refuses anything newer than v7.
      if (version < 8) await db.query(MIGRATE_V7);
      if (version <= 8) await db.query(MIGRATE_V8);
      if (version <= 9) await db.query(MIGRATE_V9);
      if (version <= 10) await db.query(MIGRATE_V10);
      if (version <= 11) await db.query(MIGRATE_V11);
      if (version <= 12) await db.query(MIGRATE_V12);
      // v13 seals the account fields with the account PUBLIC key of the environment named here (never
      // guessed: run from a laptop against Neon, the process would otherwise say "local").
      if (version <= 12) {
        const at = process.argv.indexOf('--env');
        const env = at === -1 ? undefined : process.argv[at + 1];
        const result = await migrateToV13(db, { env });
        logSafe('db.migrate.v13', { env, sealedValues: result.sealed, alreadyDone: !result.migrated });
      }
      logSafe('db.migrate.done', { version: 13, database: process.env.DATABASE_URL ? 'postgres' : 'pglite' });
    } finally {
      await close();
    }
  } catch (err) {
    // Database errors can include row values: for those, log only their code. Our own errors (no
    // --env, no public key, wrong schema version, a value DATA_KEY can't read) carry no data, so their
    // message is shown to say what to fix.
    logSafe('db.migrate.failed', err.code ? { code: err.code } : { code: 'migration-error', reason: err.message }, 'error');
    process.exitCode = 1;
  }
}
