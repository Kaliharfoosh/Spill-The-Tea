#!/usr/bin/env node
// Re-encrypts every encrypted field under a new DATA_KEY (WP 5.2). Runbook scenario C: a data key
// may have been exposed. Full steps, including the Vercel settings, in docs/key-rotation.md.
//
//   node --env-file=.env scripts/rotate-data-key.js --dry-run   # check only: counts, changes nothing
//   node --env-file=.env scripts/rotate-data-key.js             # re-encrypt
//
// Which database: Neon if DATABASE_URL is set, otherwise the local PGlite in ./.pglite.
// Env vars it needs (the same ones the app uses during a rotation):
//   DATA_KEY           the NEW key            DATA_KEY_VERSION   the new version number, e.g. 2
//   DATA_KEY_PREVIOUS  the OLD key            PEPPER             unchanged
//
// How it works:
// 1. Finds every column whose name ends in _enc (today: seven on users, plus posts.content_enc), so a
//    column added later is rotated too.
// 2. CHECK: decrypts every value not yet on the new version. If even one can't be read (wrong old key,
//    damaged value), it stops before changing anything.
// 3. WRITE: re-encrypts each of those values with the new key, one row at a time. Each update only
//    applies if the value is still the one that was read, so a change made by the app meanwhile is
//    never overwritten. Safe to run again: values already on the new version are skipped.
// 4. VERIFY: counts what is left on an old version (should be 0).
//
// PEPPER is NOT rotated here: the author, report and reaction tags and the email blind index are
// HMACs with PEPPER, and a new PEPPER would orphan every one of them (nobody could edit their own cup).
//
// Privacy: no plaintext is ever printed or kept; output is counts per column only (CLAUDE.md rule 6).

import { pathToFileURL } from 'node:url';
import { currentKeyVersion, decrypt, encrypt } from '../backend/crypto.js';
import { logSafe } from '../backend/log.js';
import { ACCOUNT_COLUMNS } from '../backend/pq/accountSeal.js';

// Not on DATA_KEY since schema v13: ML-KEM account envelopes, rotated with the account key instead.
const ACCOUNT = new Set(Object.values(ACCOUNT_COLUMNS).map((c) => `users.${c}`));

// Column and table names go into the SQL text (Postgres can't take them as $1 parameters), so they
// are checked against a strict pattern and quoted, even though they come from our own schema.
const NAME = /^[a-z_][a-z0-9_]*$/;
const ident = (name) => {
  if (!NAME.test(name)) throw new Error(`unexpected column or table name: ${name}`);
  return `"${name}"`;
};

// Every *_enc column on DATA_KEY, in tables that have an id to update rows by (not the account
// envelopes: see ACCOUNT above).
export async function encryptedColumns(db) {
  const { rows } = await db.query(
    `SELECT c.table_name, c.column_name
       FROM information_schema.columns c
      WHERE c.table_schema = 'public' AND c.column_name LIKE '%\\_enc' ESCAPE '\\'
        AND EXISTS (SELECT 1 FROM information_schema.columns i
                     WHERE i.table_schema = 'public' AND i.table_name = c.table_name AND i.column_name = 'id')
      ORDER BY c.table_name, c.column_name`,
  );
  return rows
    .map((r) => ({ table: r.table_name, column: r.column_name }))
    .filter(({ table, column }) => !ACCOUNT.has(`${table}.${column}`));
}

// Rows of one column whose value isn't on the current key version yet.
async function oldValues(db, { table, column }, prefix) {
  const { rows } = await db.query(
    `SELECT id, ${ident(column)} AS value FROM ${ident(table)}
      WHERE ${ident(column)} IS NOT NULL AND ${ident(column)} NOT LIKE $1 ORDER BY id`,
    [`${prefix}%`],
  );
  return rows;
}

export async function rotateDataKey(db, { dryRun = false } = {}) {
  const version = currentKeyVersion();
  const prefix = `${version}:`;
  const columns = await encryptedColumns(db);

  // 2. CHECK: everything old must be readable before anything is written.
  const unreadable = [];
  const plan = [];
  for (const col of columns) {
    const rows = await oldValues(db, col, prefix);
    for (const row of rows) {
      try {
        decrypt(row.value);
      } catch {
        unreadable.push(`${col.table}.${col.column} id ${row.id}`);
      }
    }
    plan.push({ ...col, toRotate: rows.length });
  }
  if (unreadable.length > 0) {
    const sample = unreadable.slice(0, 5).join(', ');
    throw new Error(
      `Stopped before changing anything: ${unreadable.length} value(s) can't be read with DATA_KEY or ` +
        `DATA_KEY_PREVIOUS (e.g. ${sample}). Check DATA_KEY_PREVIOUS is the old key and DATA_KEY_VERSION is one higher.`,
    );
  }
  if (dryRun) return { version, dryRun: true, columns: plan, rotated: 0, remaining: plan.reduce((n, c) => n + c.toRotate, 0) };

  // 3. WRITE: one row at a time, only if the value hasn't changed since it was read.
  let rotated = 0;
  for (const col of plan) {
    col.rotated = 0;
    for (const row of await oldValues(db, col, prefix)) {
      const { rows } = await db.query(
        `UPDATE ${ident(col.table)} SET ${ident(col.column)} = $1 WHERE id = $2 AND ${ident(col.column)} = $3 RETURNING id`,
        [encrypt(decrypt(row.value)), row.id, row.value],
      );
      col.rotated += rows.length;
      rotated += rows.length;
    }
  }

  // 4. VERIFY.
  let remaining = 0;
  for (const col of columns) remaining += (await oldValues(db, col, prefix)).length;
  return { version, dryRun: false, columns: plan, rotated, remaining };
}

// Command line. Imported by tests, it does nothing on its own.
if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const dryRun = process.argv.includes('--dry-run');
  try {
    const { query } = await import('../backend/db/connection.js');
    const result = await rotateDataKey({ query }, { dryRun });
    logSafe('key-rotation', {
      dryRun,
      version: result.version,
      rotated: result.rotated,
      remaining: result.remaining,
      columns: result.columns.map((c) => `${c.table}.${c.column}: ${dryRun ? c.toRotate + ' to rotate' : c.rotated + ' rotated'}`),
    });
    if (!dryRun && result.remaining > 0) {
      logSafe('key-rotation.incomplete', { remaining: result.remaining, hint: 'run it again' }, 'warn');
      process.exit(1);
    }
    process.exit(0);
  } catch (err) {
    logSafe('key-rotation.failed', { error: err.message }, 'error');
    process.exit(1);
  }
}
