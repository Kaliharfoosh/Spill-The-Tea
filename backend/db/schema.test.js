// Tests for schema v2 (WP 1.3). Each test gets a fresh in-memory PGlite: real Postgres, no files,
// never DATABASE_URL, so nothing here can touch Neon.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PGlite } from '@electric-sql/pglite';
import { SCHEMA, SCHEMA_VERSION, RESET, checkSchemaVersion } from './schema.js';
import { seed } from './seed.js';

async function freshDb() {
  const db = new PGlite(); // in memory
  await checkSchemaVersion(db);
  await db.exec(SCHEMA);
  return db;
}

// Postgres error code 23514 = a CHECK constraint refused the row; 23505 = a UNIQUE one did.
const CHECK_FAILED = (err) => err.code === '23514';
const DUPLICATE = (err) => err.code === '23505';

const student = (extra = '') =>
  `INSERT INTO users (handle, role, google_sub_hash${extra ? ', ' + extra : ''})`;

test('a fresh database builds, records version 2, and building again changes nothing', async () => {
  const db = await freshDb();
  await checkSchemaVersion(db);
  await db.exec(SCHEMA); // second start, like every cold start on Vercel
  const { rows } = await db.query('SELECT version FROM schema_version');
  assert.deepEqual(rows, [{ version: SCHEMA_VERSION }]);
  await db.close();
});

test('RULE 1: no column anywhere can link a cup to a user', async () => {
  const db = await freshDb();
  const { rows } = await db.query(
    `SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'posts'`,
  );
  const columns = rows.map((r) => r.column_name).sort();
  assert.deepEqual(columns, ['author_tag', 'content', 'created_at', 'id', 'status', 'verdict']);

  // And no foreign key from posts, reports or reaction marks points at users.
  const { rows: fks } = await db.query(`
    SELECT tc.table_name FROM information_schema.table_constraints tc
    JOIN information_schema.constraint_column_usage ccu ON ccu.constraint_name = tc.constraint_name
    WHERE tc.constraint_type = 'FOREIGN KEY' AND ccu.table_name = 'users'`);
  const linked = fks.map((r) => r.table_name).sort();
  assert.deepEqual(linked, ['recovery_codes', 'sessions'], 'only login data points at users');
  await db.close();
});

test('a database from the old schema is refused with reset instructions', async () => {
  const db = new PGlite();
  await db.exec(`CREATE TABLE users (id SERIAL PRIMARY KEY, handle TEXT, role TEXT)`); // v1 had no schema_version
  await assert.rejects(checkSchemaVersion(db), /schema v1 .* needs v2.*npm run db:reset/);
  await db.close();
});

test('the reset drops everything, and the next start rebuilds it', async () => {
  const db = await freshDb();
  await seed(db);
  await db.exec(RESET);
  const { rows } = await db.query(`SELECT count(*)::int AS n FROM information_schema.tables WHERE table_schema = 'public'`);
  assert.equal(rows[0].n, 0);
  await checkSchemaVersion(db);
  await db.exec(SCHEMA);
  await db.close();
});

test('seed adds demo cups but no users, and the feed query still works', async () => {
  const db = await freshDb();
  assert.equal(await seed(db), true);
  assert.equal(await seed(db), false, 'seeds only once');
  const users = await db.query('SELECT count(*)::int AS n FROM users');
  assert.equal(users.rows[0].n, 0);

  // The same query as GET /api/posts in backend/app.js.
  const { rows } = await db.query(`
    SELECT p.id, p.content, p.verdict, p.created_at,
           COALESCE(json_object_agg(r.kind, r.count) FILTER (WHERE r.kind IS NOT NULL), '{}') AS reactions
    FROM posts p LEFT JOIN reactions r ON r.post_id = p.id
    WHERE p.status = 'served' GROUP BY p.id ORDER BY p.created_at DESC LIMIT 50`);
  assert.equal(rows.length, 5, 'only the five served cups');
  assert.ok(rows.every((r) => !r.content.includes('should NOT appear')));
  await db.close();
});

test('students sign in with Google only; Admins with a password only', async () => {
  const db = await freshDb();
  await db.query(`${student()} VALUES ('sipper_1', 'sipper', 'g-hash-1')`);
  await db.query(`INSERT INTO users (handle, role, password_hash) VALUES ('admin_1', 'admin', '$2b$12$hash')`);

  await assert.rejects(db.query(`INSERT INTO users (handle, role, google_sub_hash, password_hash) VALUES ('mixed', 'spiller', 'g2', 'pw')`), CHECK_FAILED, 'student with a password');
  await assert.rejects(db.query(`INSERT INTO users (handle, role, password_hash) VALUES ('pw_student', 'moderator', 'pw')`), CHECK_FAILED, 'student without Google');
  await assert.rejects(db.query(`INSERT INTO users (handle, role, google_sub_hash) VALUES ('g_admin', 'admin', 'g3')`), CHECK_FAILED, 'Admin through Google');
  await assert.rejects(db.query(`UPDATE users SET role = 'admin' WHERE handle = 'sipper_1'`), CHECK_FAILED, 'a Google account cannot become Admin');
  await assert.rejects(db.query(`INSERT INTO users (handle, role) VALUES ('nobody', 'sipper')`), CHECK_FAILED, 'no way to sign in');
  await db.close();
});

test('blind indexes keep emails and Google accounts unique', async () => {
  const db = await freshDb();
  await db.query(`${student('email_hash')} VALUES ('one', 'sipper', 'g1', 'e1')`);
  await assert.rejects(db.query(`${student('email_hash')} VALUES ('two', 'sipper', 'g2', 'e1')`), DUPLICATE, 'same email');
  await assert.rejects(db.query(`${student()} VALUES ('three', 'sipper', 'g1')`), DUPLICATE, 'same Google account');
  await db.close();
});

test('handles are short, lower-case and plain', async () => {
  const db = await freshDb();
  for (const handle of ['ab', 'Has_Caps', 'with space', 'x'.repeat(33), "o'brien"]) {
    await assert.rejects(db.query(`${student()} VALUES ($1, 'sipper', $2)`, [handle, `g-${handle}`]), CHECK_FAILED, handle);
  }
  await db.close();
});

test('stats attributes exist only with consent, and consent always has a date', async () => {
  const db = await freshDb();
  await assert.rejects(db.query(`${student('faculty_enc')} VALUES ('no_consent', 'sipper', 'g1', 'v1:x')`), CHECK_FAILED);
  await assert.rejects(db.query(`${student('stats_consent')} VALUES ('no_date', 'sipper', 'g2', true)`), CHECK_FAILED);
  await db.query(
    `${student('stats_consent, stats_consent_at, faculty_enc, study_year_enc, gender_enc')}
     VALUES ('opted_in', 'sipper', 'g3', true, now(), 'v1:f', 'v1:y', 'v1:g')`,
  );
  // Withdrawing without erasing the three fields is refused; erasing them in the same update works.
  await assert.rejects(db.query(`UPDATE users SET stats_consent = false, stats_consent_at = NULL WHERE handle = 'opted_in'`), CHECK_FAILED);
  await db.query(`UPDATE users SET stats_consent = false, stats_consent_at = NULL, faculty_enc = NULL, study_year_enc = NULL, gender_enc = NULL WHERE handle = 'opted_in'`);
  await db.close();
});

test('MFA cannot be switched on without a secret', async () => {
  const db = await freshDb();
  await assert.rejects(db.query(`${student('mfa_enabled')} VALUES ('mfa', 'verifier', 'g1', true)`), CHECK_FAILED);
  await db.query(`${student('mfa_enabled, totp_secret_enc')} VALUES ('mfa_ok', 'verifier', 'g2', true, 'v1:s')`);
  await db.close();
});

test('cups: no verdict while brewing, one author tag per cup', async () => {
  const db = await freshDb();
  await assert.rejects(db.query(`INSERT INTO posts (content, verdict) VALUES ('tea', 'steeped')`), CHECK_FAILED);
  await assert.rejects(db.query(`INSERT INTO posts (content, status) VALUES ('tea', 'flagged')`), CHECK_FAILED, 'flagged is not a status yet');
  await db.query(`INSERT INTO posts (content, author_tag) VALUES ('a', 'tag-1')`);
  await assert.rejects(db.query(`INSERT INTO posts (content, author_tag) VALUES ('b', 'tag-1')`), DUPLICATE);
  await db.close();
});

test('one report and one reaction per user per cup, stored as tags', async () => {
  const db = await freshDb();
  const { rows: [cup] } = await db.query(`INSERT INTO posts (content, status) VALUES ('tea', 'served') RETURNING id`);
  await db.query(`INSERT INTO reports (post_id, reporter_tag) VALUES ($1, 'r1')`, [cup.id]);
  await assert.rejects(db.query(`INSERT INTO reports (post_id, reporter_tag) VALUES ($1, 'r1')`, [cup.id]), DUPLICATE);
  await db.query(`INSERT INTO reaction_marks (reaction_tag, post_id, kind) VALUES ('t1', $1, 'hot')`, [cup.id]);
  await assert.rejects(db.query(`INSERT INTO reaction_marks (reaction_tag, post_id, kind) VALUES ('t1', $1, 'cold')`, [cup.id]), DUPLICATE);
  await assert.rejects(db.query(`INSERT INTO reactions (post_id, kind, count) VALUES ($1, 'hot', -1)`, [cup.id]), CHECK_FAILED);
  await db.close();
});

test('removing a user removes their sessions and recovery codes', async () => {
  const db = await freshDb();
  const { rows: [user] } = await db.query(`${student()} VALUES ('leaver', 'sipper', 'g1') RETURNING id`);
  await db.query(`INSERT INTO sessions (token_hash, user_id, session_version) VALUES ('h', $1, 0)`, [user.id]);
  await db.query(`INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, 'c')`, [user.id]);
  await db.query('DELETE FROM users WHERE id = $1', [user.id]);
  const left = await db.query('SELECT (SELECT count(*) FROM sessions)::int AS s, (SELECT count(*) FROM recovery_codes)::int AS r');
  assert.deepEqual(left.rows[0], { s: 0, r: 0 });
  await db.close();
});
