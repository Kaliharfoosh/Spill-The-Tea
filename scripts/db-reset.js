// Drops every table and rebuilds them from backend/db/schema.js with the demo cups (WP 1.3, 1.10).
// We reset instead of writing migrations because the database holds DEMO DATA ONLY.
// Once real students sign up (WP 2.1 onwards), never run this against Neon.
//
//   npm run db:reset -- --yes
//
// Which database: Neon if DATABASE_URL is set (in .env or the shell), otherwise the local PGlite
// in ./.pglite. The connection string is never printed: it contains the database password.
// On Neon, run it with the OWNER connection string, not the restricted spill_app one: only the owner
// may drop and create tables, and the rebuild re-applies spill_app's grants (docs/db-roles.md).

import { RESET, SCHEMA } from '../backend/db/schema.js';
import { seed } from '../backend/db/seed.js';
import { encrypt } from '../backend/crypto.js';
import { poolOptions } from '../backend/db/connection.js';
import { logSafe } from '../backend/log.js';

if (!process.argv.includes('--yes')) {
  logSafe('db.reset.refused', { reason: 'This deletes every table and row. Run again with --yes: npm run db:reset -- --yes' }, 'warn');
  process.exit(1);
}

// Check the seed's encryption configuration before dropping any tables.
encrypt('');

if (process.env.DATABASE_URL) {
  const { default: pg } = await import('pg');
  const pool = new pg.Pool(poolOptions(process.env.DATABASE_URL));
  try {
    await pool.query(RESET);
    await pool.query(SCHEMA);
    await seed(pool);
  } finally {
    await pool.end();
  }
  logSafe('db.reset.done', { database: 'neon', rebuilt: true });
} else {
  const { PGlite } = await import('@electric-sql/pglite');
  const lite = new PGlite('./.pglite');
  await lite.exec(RESET);
  await lite.exec(SCHEMA);
  await seed(lite);
  await lite.close();
  logSafe('db.reset.done', { database: 'pglite', rebuilt: true });
}
