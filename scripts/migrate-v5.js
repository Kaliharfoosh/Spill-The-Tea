import { migrateToV5 } from '../backend/db/migrate-v5.js';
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
      const changed = await migrateToV5(db);
      logSafe('db.migrate.done', { changed, version: 5 });
    } finally {
      await close();
    }
  } catch (err) {
    // Database errors can include row values. Log only a safe error category.
    logSafe('db.migrate.failed', { code: err.code ?? 'migration-error' }, 'error');
    process.exitCode = 1;
  }
}
