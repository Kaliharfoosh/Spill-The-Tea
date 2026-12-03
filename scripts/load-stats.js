#!/usr/bin/env node
// Load the anonymised campus stats into the app (WP 4.2).
//
//   python analytics/k_anonymity.py export.csv --k 5 --out stats_anonymised.csv
//   npm run load-stats                                   # reads ./stats_anonymised.csv, k = 5
//   npm run load-stats -- other.csv --k 5
//
// Checks the file again (backend/stats.js) and refuses ALL of it if anything is wrong: wrong columns,
// values that aren't generalised, or any group smaller than k. Then replaces campus_stats in one
// transaction. Local PGlite, or Neon if DATABASE_URL is set; the connection string is never printed.
// Local PGlite: stop the dev server first, only one process can open ./.pglite at a time.
//
// Afterwards: DELETE the raw export (export*.csv). It holds real student data and is never loaded.

import { readFileSync } from 'node:fs';
import { loadStats, StatsFileError, DEFAULT_K } from '../backend/stats.js';

const args = process.argv.slice(2);
const kAt = args.indexOf('--k');
const k = kAt === -1 ? DEFAULT_K : Number(args[kAt + 1]);
const file = args.find((a, i) => !a.startsWith('--') && i !== kAt + 1) ?? 'stats_anonymised.csv';

if (/^export/i.test(file.split(/[\\/]/).pop())) {
  console.error('Refusing: this looks like the RAW export. Run analytics/k_anonymity.py first and load its output.');
  process.exit(2);
}

let text;
try {
  text = readFileSync(file, 'utf8');
} catch {
  console.error(`Cannot read ${file}.`);
  process.exit(2);
}

// A transaction needs ONE connection: a pg client on Neon, or the single local PGlite.
let db;
let close = async () => {};
if (process.env.DATABASE_URL) {
  const { default: pg } = await import('pg');
  const { poolOptions } = await import('../backend/db/connection.js');
  const pool = new pg.Pool(poolOptions(process.env.DATABASE_URL));
  const client = await pool.connect();
  db = client;
  close = async () => { client.release(); await pool.end(); };
} else {
  const { getDb } = await import('../backend/db/connection.js');
  db = await getDb();
}

try {
  const r = await loadStats(text, { k, db });
  console.log(`Rows in file:          ${r.rows}`);
  console.log(`Groups:                ${r.groups}`);
  console.log(`k (smallest group):    ${r.k} (target ${r.kTarget}) OK`);
  console.log(`Rows in campus_stats:  ${r.rowsLoaded}`);
  if (r.homogeneous > 0) {
    console.log(`Warning: ${r.homogeneous} group(s) have only one role, so their role is known (homogeneity; see l-diversity in the report).`);
  }
  console.log('Loaded. Now delete the raw export (export*.csv): it is real student data.');
  await close();
  process.exit(0);
} catch (err) {
  await close();
  if (err instanceof StatsFileError) {
    console.error(`Refusing ${file}: ${err.message}. Nothing was loaded.`);
    process.exit(1);
  }
  throw err;
}
