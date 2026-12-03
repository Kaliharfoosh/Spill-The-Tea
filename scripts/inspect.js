#!/usr/bin/env node
// Spill Inspection console, terminal half (WP 3.4). Connects straight to the database and prints the
// newest rows of users, posts, reports and sessions as they are stored.
//
//   npm run inspect                 # local PGlite (./.pglite), or Neon if DATABASE_URL is set
//   npm run inspect -- --json       # the same view as JSON (what GET /api/admin/inspect returns)
//
// What it shows and hides is decided in backend/inspect.js, shared with the Admin Inspect tab:
// encrypted fields as ciphertext (never decrypted), tags and hashes shortened, no password hashes,
// no session times. The connection string is never printed.
// Local PGlite: stop the dev server first, only one process can open ./.pglite at a time.

import { getDb } from '../backend/db/connection.js';
import { inspectRows } from '../backend/inspect.js';

const db = await getDb();
const view = await inspectRows();

if (process.argv.includes('--json')) {
  console.log(JSON.stringify(view, null, 2));
  process.exit(0);
}

console.log(`\nSpill Inspection console: ${db.kind === 'neon' ? 'Neon' : 'local PGlite'}, newest ${view.limit} rows per table`);
console.log('Encrypted fields are shown as stored (v1:iv:tag:ciphertext). Nothing here is decrypted.\n');

for (const table of ['users', 'posts', 'reports', 'sessions']) {
  console.log(`== ${table} ==`);
  if (view[table].length === 0) console.log('(no rows)\n');
  else console.table(view[table]);
}

const { encryptedFields, notEncrypted } = view.check;
console.log(`Check: ${encryptedFields} encrypted fields stored, ${notEncrypted} not in ciphertext form -> ${notEncrypted === 0 ? 'PASS' : 'FAIL'}`);
process.exit(notEncrypted === 0 ? 0 : 1);
