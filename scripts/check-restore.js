#!/usr/bin/env node
// Read-only check of a database, for the restore drill (WP 5.3, docs/continuity.md).
// Run it on the live database and on a restored branch, and compare: "is the data really there?"
//
//   CHECK_DATABASE_URL=<connection string> node --env-file=.env scripts/check-restore.js
//   CHECK_DATABASE_URL=<...> node --env-file=.env scripts/check-restore.js --find "Drill marker 4 Dec"
//
// It prints, per table, how many rows there are; the schema version; the newest audit log entry; and,
// for every encrypted column, how many values there are and how many decrypt with this .env's DATA_KEY
// (so a restore that came back with data our keys can't read is caught). --find says whether a cup
// with exactly that text exists, which shows which side of the restore point the copy is on.
//
// Safety and privacy:
// - READ ONLY. Only SELECT queries, inside a READ ONLY transaction, so even a mistake can't write.
// - The connection string goes in an env var, never on the command line (it holds a password and
//   would land in the shell history). It is never printed.
// - Nothing decrypted is printed or kept: values are decrypted only to count which ones work, and
//   --find answers yes/no (CLAUDE.md rule 6).

import { pathToFileURL } from 'node:url';
import { decrypt } from '../backend/crypto.js';

// Tables worth counting after a restore. All of them, so a missing one shows up as an error.
export const TABLES = Object.freeze([
  'users', 'posts', 'reactions', 'reaction_marks', 'reports', 'sessions',
  'recovery_codes', 'rate_limits', 'audit_log', 'campus_stats',
]);
const NAME = /^[a-z_][a-z0-9_]*$/;
const ident = (name) => {
  if (!NAME.test(name)) throw new Error(`unexpected name: ${name}`);
  return `"${name}"`;
};

// `db.query(sql, params)` as in backend/db/connection.js. Returns a plain summary object.
export async function checkDatabase(db, { find = null } = {}) {
  const summary = { schemaVersion: null, tables: {}, encrypted: {}, newestAudit: null, found: null };

  const { rows: [v] } = await db.query('SELECT max(version) AS version FROM schema_version');
  summary.schemaVersion = v?.version ?? null;

  for (const table of TABLES) {
    const { rows: [r] } = await db.query(`SELECT count(*)::int AS n FROM ${ident(table)}`);
    summary.tables[table] = r.n;
  }

  // The newest audit entry: its id and time, and the action name only (no actor, no target).
  const { rows: [a] } = await db.query('SELECT id, at, action FROM audit_log ORDER BY id DESC LIMIT 1');
  summary.newestAudit = a ? { id: Number(a.id), at: a.at, action: a.action } : null;

  // Every *_enc column: how many values, and how many decrypt with our key.
  const { rows: cols } = await db.query(
    `SELECT table_name, column_name FROM information_schema.columns
      WHERE table_schema = 'public' AND column_name LIKE '%\\_enc' ESCAPE '\\' ORDER BY 1, 2`,
  );
  for (const { table_name: table, column_name: column } of cols) {
    const { rows } = await db.query(`SELECT ${ident(column)} AS v FROM ${ident(table)} WHERE ${ident(column)} IS NOT NULL`);
    let readable = 0;
    for (const { v: value } of rows) {
      try {
        decrypt(value);
        readable += 1;
      } catch {
        // counted as unreadable; the value itself is never shown
      }
    }
    summary.encrypted[`${table}.${column}`] = { values: rows.length, readable };
  }

  // Is there a cup with exactly this text? Yes/no only.
  if (find !== null) {
    const { rows } = await db.query('SELECT content_enc FROM posts');
    summary.found = rows.some(({ content_enc: value }) => {
      try {
        return decrypt(value) === find;
      } catch {
        return false;
      }
    });
  }
  return summary;
}

// Everything readable? Used for the exit code and the "OK" line.
export function allReadable(summary) {
  return Object.values(summary.encrypted).every((c) => c.values === c.readable);
}

// Command line. Imported by tests, it does nothing on its own.
if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const url = process.env.CHECK_DATABASE_URL;
  if (!url) {
    console.error('Set CHECK_DATABASE_URL to the connection string of the database to check (see docs/continuity.md).');
    process.exit(1);
  }
  const at = process.argv.indexOf('--find');
  const find = at > 0 ? process.argv[at + 1] ?? '' : null;

  const { default: pg } = await import('pg');
  const { poolOptions } = await import('../backend/db/connection.js');
  const pool = new pg.Pool({ ...poolOptions(url), max: 1 });
  const client = await pool.connect();
  try {
    // A READ ONLY transaction: Postgres itself refuses any write, whatever this script did by mistake.
    await client.query('BEGIN READ ONLY');
    const summary = await checkDatabase(client, { find });
    await client.query('ROLLBACK');

    console.log(`Schema version: ${summary.schemaVersion}`);
    console.log('Rows per table:');
    for (const [table, n] of Object.entries(summary.tables)) console.log(`  ${table.padEnd(16)} ${n}`);
    console.log(`Newest audit entry: ${summary.newestAudit ? `#${summary.newestAudit.id} ${summary.newestAudit.action} at ${new Date(summary.newestAudit.at).toISOString()}` : 'none'}`);
    console.log('Encrypted values readable with this DATA_KEY:');
    for (const [col, c] of Object.entries(summary.encrypted)) console.log(`  ${col.padEnd(26)} ${c.readable}/${c.values}`);
    if (find !== null) console.log(`Cup with that exact text: ${summary.found ? 'YES, present' : 'no, not present'}`);
    console.log(allReadable(summary) ? 'OK: every encrypted value is readable.' : 'PROBLEM: some encrypted values are not readable with this DATA_KEY.');
    process.exitCode = allReadable(summary) ? 0 : 2;
  } catch (err) {
    console.error(`Check failed: ${err.message}`);
    process.exitCode = 1;
  } finally {
    client.release();
    await pool.end();
  }
}
