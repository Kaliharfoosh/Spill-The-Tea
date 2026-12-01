// WP 1.7: prove that Postgres cancels a slow query after STATEMENT_TIMEOUT_MS.
//
// PGlite (our local database) ignores statement_timeout, so this needs real Postgres.
// CI starts a throwaway Postgres container and sets TEST_DATABASE_URL (see .github/workflows/ci.yml).
// Locally the test is skipped unless you point TEST_DATABASE_URL at a throwaway database.
// It never uses DATABASE_URL, so it can't touch the real Neon database.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import pg from 'pg';
import { poolOptions, STATEMENT_TIMEOUT_MS } from './connection.js';

const url = process.env.TEST_DATABASE_URL;
const skip = !url && 'set TEST_DATABASE_URL to a throwaway Postgres to run this (CI does)';

test('Postgres cancels a query that runs longer than the statement timeout', { skip }, async () => {
  assert.doesNotMatch(url, /neon\.tech/, 'refusing to run against Neon: use a throwaway database');

  // Same options the app uses, except TLS: the CI container has no certificate.
  const pool = new pg.Pool({ ...poolOptions(url), ssl: false });
  try {
    const { rows } = await pool.query('SHOW statement_timeout');
    assert.equal(rows[0].statement_timeout, `${STATEMENT_TIMEOUT_MS / 1000}s`);

    const started = Date.now();
    await assert.rejects(
      pool.query('SELECT pg_sleep($1)', [STATEMENT_TIMEOUT_MS / 1000 + 3]),
      (err) => err.code === '57014', // 57014 = query_canceled
    );
    const took = Date.now() - started;
    assert.ok(took >= STATEMENT_TIMEOUT_MS - 200 && took < STATEMENT_TIMEOUT_MS + 2000, `cancelled after ${took} ms`);
  } finally {
    await pool.end();
  }
});
