// Drops every table so the next app start rebuilds them from backend/db/schema.js (WP 1.3).
// We reset instead of writing migrations because the database holds DEMO DATA ONLY.
// Once real students sign up (WP 2.1 onwards), never run this against Neon.
//
//   npm run db:reset -- --yes
//
// Which database: Neon if DATABASE_URL is set (in .env or the shell), otherwise the local PGlite
// in ./.pglite. The connection string is never printed: it contains the database password.

import { RESET } from '../backend/db/schema.js';
import { poolOptions } from '../backend/db/connection.js';
import { logSafe } from '../backend/log.js';

if (!process.argv.includes('--yes')) {
  logSafe('db.reset.refused', { reason: 'This deletes every table and row. Run again with --yes: npm run db:reset -- --yes' }, 'warn');
  process.exit(1);
}

if (process.env.DATABASE_URL) {
  const { default: pg } = await import('pg');
  const pool = new pg.Pool(poolOptions(process.env.DATABASE_URL));
  try {
    await pool.query(RESET);
  } finally {
    await pool.end();
  }
  logSafe('db.reset.done', { database: 'neon', next: 'tables are rebuilt on the next app start or deploy' });
} else {
  const { PGlite } = await import('@electric-sql/pglite');
  const lite = new PGlite('./.pglite');
  await lite.exec(RESET);
  await lite.close();
  logSafe('db.reset.done', { database: 'pglite', next: 'tables are rebuilt on the next npm run dev' });
}
