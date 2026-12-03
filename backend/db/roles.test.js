// WP 1.10 on real Postgres: the triggers and the restricted spill_app role behave the same as on PGlite.
//
// Like timeout.test.js, this runs only when TEST_DATABASE_URL points at a throwaway Postgres (CI starts
// one). It never uses DATABASE_URL, so it can't touch Neon. It works in its own temporary database, so
// it can't disturb the timeout test running at the same time.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import pg from 'pg';
import { randomBytes } from 'node:crypto';
import { SCHEMA, checkSchemaVersion } from './schema.js';
import { seed } from './seed.js';

const url = process.env.TEST_DATABASE_URL;
const skip = !url && 'set TEST_DATABASE_URL to a throwaway Postgres to run this (CI does)';

test('on real Postgres, spill_app cannot change the audit log, the rules or the schema', { skip }, async () => {
  assert.doesNotMatch(url, /neon\.tech/, 'refusing to run against Neon: use a throwaway database');
  const dbName = `spill_roles_${process.pid}`;

  const admin = new pg.Client({ connectionString: url });
  await admin.connect();
  await admin.query(`DROP DATABASE IF EXISTS ${dbName}`);
  await admin.query(`CREATE DATABASE ${dbName}`);
  // Roles belong to the whole server, so create it only if an earlier run hasn't.
  await admin.query(`DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'spill_app') THEN CREATE ROLE spill_app; END IF;
  END $$`);

  const target = new URL(url);
  target.pathname = `/${dbName}`;
  const db = new pg.Client({ connectionString: target.toString() });
  await db.connect();
  try {
    assert.equal(await checkSchemaVersion(db), true);
    await db.query(SCHEMA); // as the owner, like npm run db:reset
    process.env.DATA_KEY = randomBytes(32).toString('base64');
    process.env.PEPPER = randomBytes(32).toString('base64');
    await seed(db);

    await db.query('SET ROLE spill_app');
    assert.equal(await checkSchemaVersion(db), false);
    const { rows } = await db.query(`SELECT count(*)::int AS n FROM posts WHERE status = 'served'`);
    assert.equal(rows[0].n, 5, 'the app role reads the feed');
    await db.query(`INSERT INTO audit_log (action) VALUES ('cup.served')`);

    const DENIED = (err) => err.code === '42501';
    await assert.rejects(db.query(`UPDATE audit_log SET action = 'x'`), DENIED);
    await assert.rejects(db.query('DELETE FROM audit_log'), DENIED);
    await assert.rejects(db.query('ALTER TABLE posts DISABLE TRIGGER posts_guard'), DENIED);
    await assert.rejects(db.query('CREATE TABLE evil (id int)'), DENIED);
    await assert.rejects(
      db.query(`UPDATE posts SET status = 'served' WHERE status = 'brewing' RETURNING id`).then(() =>
        db.query(`UPDATE posts SET status = 'brewing' WHERE status = 'served'`)),
      (err) => err.code === '23514' && /served to brewing/.test(err.message),
      'the status trigger holds for the app role too',
    );
  } finally {
    await db.end();
    await admin.query(`DROP DATABASE IF EXISTS ${dbName}`);
    await admin.end();
  }
});
