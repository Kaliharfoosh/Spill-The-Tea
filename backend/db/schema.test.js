// Tests for schema v5 (WP 1.3, 1.10, 2.2). Each test gets a fresh in-memory PGlite: real Postgres, no files,
// never DATABASE_URL, so nothing here can touch Neon.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PGlite } from '@electric-sql/pglite';
import { SCHEMA, SCHEMA_VERSION, RESET, checkSchemaVersion } from './schema.js';
import { seed } from './seed.js';
import { decrypt, encrypt as encryptV1 } from '../crypto.js';
import { randomBytes } from 'node:crypto';
import { migrateToV5 } from './migrate-v5.js';
import { MIGRATE_V6 } from './migrate-v6.js';
import { MIGRATE_V7 } from './migrate-v7.js';
import { MIGRATE_V9 } from './migrate-v9.js';
import { MIGRATE_V8 } from './migrate-v8.js';
import { MIGRATE_V10 } from './migrate-v10.js';
import { MIGRATE_V11 } from './migrate-v11.js';
import { MIGRATE_V12 } from './migrate-v12.js';
import { migrateToV13 } from './migrate-v13.js';
import { openAccount, testAccountKey } from '../testApp.js';
import { sealAccountField } from '../pq/accountSeal.js';

process.env.DATA_KEY = randomBytes(32).toString('base64');
process.env.PEPPER = randomBytes(32).toString('base64');
delete process.env.VERCEL_ENV;
testAccountKey(); // a throw-away account key pair (schema v13 account envelopes), in a temp folder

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

test('a fresh database builds, records its version, and building again changes nothing', async () => {
  const db = await freshDb();
  await checkSchemaVersion(db);
  await db.exec(SCHEMA); // second start, like every cold start on Vercel
  const { rows } = await db.query('SELECT version FROM schema_version');
  assert.deepEqual(rows, [{ version: SCHEMA_VERSION }]);
  await db.close();
});

test('cups store a public pseudonym without storing an account ID or user foreign key', async () => {
  const db = await freshDb();
  const { rows } = await db.query(
    `SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'posts'`,
  );
  const columns = rows.map((r) => r.column_name).sort();
  assert.deepEqual(columns, ['author_handle', 'author_tag', 'content_enc', 'created_at', 'id', 'status', 'verdict']);

  // And no foreign key from posts, reports or reaction marks points at users.
  const { rows: fks } = await db.query(`
    SELECT tc.table_name FROM information_schema.table_constraints tc
    JOIN information_schema.constraint_column_usage ccu ON ccu.constraint_name = tc.constraint_name
    WHERE tc.constraint_type = 'FOREIGN KEY' AND ccu.table_name = 'users'`);
  const linked = fks.map((r) => r.table_name).sort();
  // role_grants (v11) holds signed staff role records, never anything about cups.
  assert.deepEqual(linked, ['recovery_codes', 'role_grants', 'sessions'], 'only login and role data point at users');
  await db.close();
});

test('a database from the old schema is refused with reset instructions', async () => {
  const db = new PGlite();
  await db.exec(`CREATE TABLE users (id SERIAL PRIMARY KEY, handle TEXT, role TEXT)`); // v1 had no schema_version
  await assert.rejects(checkSchemaVersion(db), new RegExp(`schema v1 .* needs v${SCHEMA_VERSION}.*npm run db:reset`));
  await db.close();
});

// Regression (2026-12-05 production outage): the advice was a hand-written list [4..11], so a v12
// database was told to reset (wipe everything) when v13 shipped. Every migratable version, including
// the one just before the current one, must be told to MIGRATE, never to reset.
async function adviceFor(version) {
  const db = new PGlite();
  try {
    await db.exec(`CREATE TABLE users (id SERIAL PRIMARY KEY);
      CREATE TABLE schema_version (version INT PRIMARY KEY);
      INSERT INTO schema_version (version) VALUES (${version});`);
    return await checkSchemaVersion(db).then(() => 'no error', (err) => err.message);
  } finally {
    await db.close();
  }
}

test('every older migratable schema is told to migrate in place, never to reset', async () => {
  for (let version = 4; version < SCHEMA_VERSION; version++) {
    const advice = await adviceFor(version);
    assert.match(advice, /scripts\/migrate-db\.js --env <local\|preview\|production> --yes/, `v${version}`);
    assert.doesNotMatch(advice, /db:reset/, `v${version} must not be told to reset`);
  }
});

test('a database newer than the code is told to deploy, not to reset', async () => {
  const advice = await adviceFor(SCHEMA_VERSION + 1);
  assert.match(advice, /newer than this code/);
  assert.doesNotMatch(advice, /db:reset/);
});

test('the reset drops everything, and the next start rebuilds it', async () => {
  const db = await freshDb();
  await seed(db);
  await db.exec(RESET);
  const { rows } = await db.query(`SELECT count(*)::int AS n FROM information_schema.tables WHERE table_schema = 'public'`);
  assert.equal(rows[0].n, 0);
  const fns = await db.query(`SELECT count(*)::int AS n FROM pg_proc WHERE proname IN ('posts_guard', 'audit_log_append_only')`);
  assert.equal(fns.rows[0].n, 0, 'trigger functions are dropped too');
  assert.equal(await checkSchemaVersion(db), true, 'an empty database asks to be built');
  await db.exec(SCHEMA);
  await db.close();
});

test('the v4 upgrade preserves existing cups and reactions, and can be retried', async () => {
  const db = new PGlite();
  try {
    await db.exec(SCHEMA.replace('content_enc TEXT', 'content TEXT').replace(`VALUES (${SCHEMA_VERSION}) ON CONFLICT`, 'VALUES (4) ON CONFLICT'));
    const { rows: [cup] } = await db.query(
      "INSERT INTO posts (content, author_tag) VALUES ('existing cup', 'original-tag') RETURNING id",
    );
    await db.query("UPDATE posts SET status = 'served' WHERE id = $1", [cup.id]);
    await db.query("INSERT INTO reactions (post_id, kind, count) VALUES ($1, 'hot', 2)", [cup.id]);

    const key = process.env.DATA_KEY;
    delete process.env.DATA_KEY;
    try {
      await assert.rejects(migrateToV5(db), /DATA_KEY is not set/);
    } finally {
      process.env.DATA_KEY = key;
    }
    assert.equal((await db.query('SELECT content FROM posts')).rows[0].content, 'existing cup');

    assert.equal(await migrateToV5(db), true);
    assert.equal(await migrateToV5(db), false);
    await db.query(MIGRATE_V6);
    await db.query('ALTER TABLE posts DROP COLUMN author_handle');
    await db.query(MIGRATE_V7);
    await db.query(MIGRATE_V7);
    await db.query(MIGRATE_V8); // v8: witness marks
    await db.query(MIGRATE_V9);
    await db.query(MIGRATE_V10);
    await db.query(MIGRATE_V11);
    await db.query(MIGRATE_V12);
    await migrateToV13(db, { env: 'local' });
    assert.equal(await checkSchemaVersion(db), false);
    const { rows: [stored] } = await db.query(
      'SELECT p.*, r.count FROM posts p JOIN reactions r ON r.post_id = p.id',
    );
    assert.equal(stored.id, cup.id);
    assert.equal(stored.author_tag, 'original-tag');
    assert.equal(stored.status, 'served');
    assert.equal(stored.count, 2);
    assert.equal(stored.content, undefined);
    assert.equal(stored.author_handle, null, 'old cups keep their pre-existing anonymity');
    assert.equal(decrypt(stored.content_enc), 'existing cup');
  } finally {
    await db.close();
  }
});

test('v6 grants legacy students posting access while preserving restrictions and staff roles', async () => {
  const db = new PGlite();
  try {
    await db.exec(SCHEMA.replace("DEFAULT 'spiller'", "DEFAULT 'sipper'").replace(`VALUES (${SCHEMA_VERSION}) ON CONFLICT`, 'VALUES (5) ON CONFLICT'));
    await db.query(`
      INSERT INTO users (handle, google_sub_hash, role, disabled) VALUES
        ('legacy', 'g1', 'sipper', false), ('restricted', 'g2', 'sipper', false),
        ('disabled', 'g3', 'sipper', true), ('staff', 'g4', 'moderator', false)
    `);
    await db.query(`
      INSERT INTO audit_log (action, target)
      SELECT 'role.changed.sipper', 'user:' || id FROM users WHERE handle = 'restricted'
    `);
    await db.query(MIGRATE_V6);
    await db.query(MIGRATE_V6);
    await db.query('ALTER TABLE posts DROP COLUMN author_handle');
    await db.query(MIGRATE_V7);
    await db.query(MIGRATE_V8); // v8: witness marks
    await db.query(MIGRATE_V9);
    await db.query(MIGRATE_V10);
    await db.query(MIGRATE_V11);
    await db.query(MIGRATE_V12);
    await migrateToV13(db, { env: 'local' });
    assert.equal(await checkSchemaVersion(db), false);
    const { rows } = await db.query('SELECT handle, role, session_version FROM users ORDER BY handle');
    assert.deepEqual(rows, [
      { handle: 'disabled', role: 'sipper', session_version: 0 },
      { handle: 'legacy', role: 'spiller', session_version: 1 },
      { handle: 'restricted', role: 'sipper', session_version: 0 },
      { handle: 'staff', role: 'moderator', session_version: 0 },
    ]);
  } finally {
    await db.close();
  }
});

test('seed adds demo cups but no users, and the feed query still works', async () => {
  const db = await freshDb();
  assert.equal(await seed(db), true);
  assert.equal(await seed(db), false, 'seeds only once');
  const users = await db.query('SELECT count(*)::int AS n FROM users');
  assert.equal(users.rows[0].n, 0);

  // The same query as GET /api/posts in backend/app.js.
  const { rows } = await db.query(`
    SELECT p.id, p.content_enc, p.verdict, p.created_at,
           COALESCE(json_object_agg(r.kind, r.count) FILTER (WHERE r.kind IS NOT NULL), '{}') AS reactions
    FROM posts p LEFT JOIN reactions r ON r.post_id = p.id
    WHERE p.status = 'served' GROUP BY p.id ORDER BY p.created_at DESC LIMIT 50`);
  assert.equal(rows.length, 5, 'only the five served cups');
  assert.ok(rows.every((r) => r.content_enc.startsWith('v1:') && !decrypt(r.content_enc).includes('should NOT appear')));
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
  await assert.rejects(db.query(`${student('id, faculty_enc')} VALUES ('no_consent', 'sipper', 'g1', 51, $1)`,
    [sealAccountField(51, 'faculty', 'law')]), CHECK_FAILED);
  await assert.rejects(db.query(`${student('stats_consent')} VALUES ('no_date', 'sipper', 'g2', true)`), CHECK_FAILED);
  await db.query(
    `${student('id, stats_consent, stats_consent_at, faculty_enc, study_year_enc, gender_enc')}
     VALUES ('opted_in', 'sipper', 'g3', 50, true, now(), $1, $2, $3)`,
    [sealAccountField(50, 'faculty', 'law'), sealAccountField(50, 'study_year', 'y1'), sealAccountField(50, 'gender', 'male')],
  );
  // Withdrawing without erasing the three fields is refused; erasing them in the same update works.
  await assert.rejects(db.query(`UPDATE users SET stats_consent = false, stats_consent_at = NULL WHERE handle = 'opted_in'`), CHECK_FAILED);
  await db.query(`UPDATE users SET stats_consent = false, stats_consent_at = NULL, faculty_enc = NULL, study_year_enc = NULL, gender_enc = NULL WHERE handle = 'opted_in'`);
  await db.close();
});

test('MFA cannot be switched on without a secret', async () => {
  const db = await freshDb();
  await assert.rejects(db.query(`${student('mfa_enabled')} VALUES ('mfa', 'moderator', 'g1', true)`), CHECK_FAILED);
  await db.query(`${student('mfa_enabled, totp_secret_enc')} VALUES ('mfa_ok', 'moderator', 'g2', true, 'v1:s')`);
  await db.close();
});

test('cups: no verdict while brewing, one author tag per cup', async () => {
  const db = await freshDb();
  await assert.rejects(db.query(`INSERT INTO posts (content_enc, verdict) VALUES ('tea', 'steeped')`), CHECK_FAILED);
  await assert.rejects(db.query(`INSERT INTO posts (content_enc, status) VALUES ('tea', 'flagged')`), CHECK_FAILED, 'flagged is not a status yet');
  await db.query(`INSERT INTO posts (content_enc, author_tag) VALUES ('a', 'tag-1')`);
  await assert.rejects(db.query(`INSERT INTO posts (content_enc, author_tag) VALUES ('b', 'tag-1')`), DUPLICATE);
  await db.close();
});

test('one report and one reaction per user per cup, stored as tags', async () => {
  const db = await freshDb();
  const { rows: [cup] } = await db.query(`INSERT INTO posts (content_enc) VALUES ('tea') RETURNING id`);
  await db.query(`INSERT INTO reports (post_id, reporter_tag) VALUES ($1, 'r1')`, [cup.id]);
  await assert.rejects(db.query(`INSERT INTO reports (post_id, reporter_tag) VALUES ($1, 'r1')`, [cup.id]), DUPLICATE);
  await db.query(`INSERT INTO reaction_marks (reaction_tag, post_id, kind) VALUES ('t1', $1, 'hot')`, [cup.id]);
  await assert.rejects(db.query(`INSERT INTO reaction_marks (reaction_tag, post_id, kind) VALUES ('t1', $1, 'cold')`, [cup.id]), DUPLICATE);
  await assert.rejects(db.query(`INSERT INTO reactions (post_id, kind, count) VALUES ($1, 'hot', -1)`, [cup.id]), CHECK_FAILED);
  await db.close();
});

test('v4: a reaction mark records only whether a Witness made it, not who', async () => {
  const db = await freshDb();
  const { rows: [cup] } = await db.query(`INSERT INTO posts (content_enc) VALUES ('tea') RETURNING id`);
  await db.query(`INSERT INTO reaction_marks (reaction_tag, post_id, kind) VALUES ('t1', $1, 'hot')`, [cup.id]);
  await db.query(`INSERT INTO reaction_marks (reaction_tag, post_id, kind, witnessed) VALUES ('t2', $1, 'hot', true)`, [cup.id]);
  const { rows } = await db.query('SELECT reaction_tag, witnessed FROM reaction_marks ORDER BY reaction_tag');
  assert.deepEqual(rows, [{ reaction_tag: 't1', witnessed: false }, { reaction_tag: 't2', witnessed: true }]);
  const { rows: cols } = await db.query(
    `SELECT column_name FROM information_schema.columns WHERE table_name = 'reaction_marks' ORDER BY column_name`,
  );
  assert.deepEqual(cols.map((c) => c.column_name), ['kind', 'post_id', 'reaction_tag', 'witnessed'], 'no user column');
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

// ---------- v3: cup times and WP 1.10 database-layer rules ----------

const TRIGGER_REFUSED = (msg) => (err) => err.code === '23514' && msg.test(err.message);

test('cup times are stored rounded down to the hour, however they arrive', async () => {
  const db = await freshDb();
  await db.query(`INSERT INTO posts (content_enc, created_at) VALUES ('a', '2026-12-02 14:37:21.123+00')`);
  await db.query(`INSERT INTO posts (content_enc) VALUES ('b')`); // default now()
  const { rows } = await db.query(`SELECT created_at = date_trunc('hour', created_at) AS on_the_hour, created_at FROM posts ORDER BY id`);
  assert.ok(rows.every((r) => r.on_the_hour), 'no minutes or seconds are kept');
  assert.equal(new Date(rows[0].created_at).toISOString(), '2026-12-02T14:00:00.000Z');
  await assert.rejects(db.query(`UPDATE posts SET created_at = now() WHERE content_enc = 'a'`), TRIGGER_REFUSED(/never change/));
  await db.close();
});

test('a new cup must start brewing with no verdict, even through raw SQL', async () => {
  const db = await freshDb();
  await assert.rejects(db.query(`INSERT INTO posts (content_enc, status) VALUES ('skip', 'served')`), TRIGGER_REFUSED(/start brewing/));
  await assert.rejects(db.query(`INSERT INTO posts (content_enc, status) VALUES ('skip', 'drained')`), TRIGGER_REFUSED(/start brewing/));
  await db.close();
});

test('only legal status moves pass: a drained cup stays drained, a served cup never goes back', async () => {
  const db = await freshDb();
  const cup = async () => (await db.query(`INSERT INTO posts (content_enc) VALUES ('tea') RETURNING id`)).rows[0].id;
  const move = (id, status) => db.query('UPDATE posts SET status = $1 WHERE id = $2', [status, id]);

  const a = await cup();
  await move(a, 'served');
  await move(a, 'drained');
  await assert.rejects(move(a, 'served'), TRIGGER_REFUSED(/drained to served/), 'drained -> served');
  await assert.rejects(move(a, 'brewing'), TRIGGER_REFUSED(/drained to brewing/), 'drained -> brewing');

  const b = await cup();
  await move(b, 'served');
  await assert.rejects(move(b, 'brewing'), TRIGGER_REFUSED(/served to brewing/), 'served -> brewing');

  const c = await cup();
  await move(c, 'drained'); // a Moderator can hide a cup straight from the queue
  await db.close();
});

test('verdicts change only on served cups, and the author tag never changes', async () => {
  const db = await freshDb();
  const { rows: [{ id }] } = await db.query(`INSERT INTO posts (content_enc, author_tag) VALUES ('tea', 'tag-1') RETURNING id`);
  await assert.rejects(db.query(`UPDATE posts SET verdict = 'weak' WHERE id = $1`, [id]), CHECK_FAILED, 'verdict while brewing');
  await db.query(`UPDATE posts SET status = 'served' WHERE id = $1`, [id]);
  await db.query(`UPDATE posts SET verdict = 'steeped' WHERE id = $1`, [id]);
  await assert.rejects(db.query(`UPDATE posts SET status = 'drained', verdict = 'weak' WHERE id = $1`, [id]),
    TRIGGER_REFUSED(/only to served/), 'no verdict change while draining');
  await db.query(`UPDATE posts SET status = 'drained' WHERE id = $1`, [id]); // keeps its verdict
  await assert.rejects(db.query(`UPDATE posts SET verdict = 'weak' WHERE id = $1`, [id]), TRIGGER_REFUSED(/only to served/), 'verdict on drained');
  await assert.rejects(db.query(`UPDATE posts SET author_tag = 'someone-else' WHERE id = $1`, [id]), TRIGGER_REFUSED(/never change/));
  await db.close();
});

test('the audit log is append-only: no UPDATE, DELETE or TRUNCATE, even as the owner', async () => {
  const db = await freshDb();
  await db.query(`INSERT INTO audit_log (actor_id, action, target) VALUES (1, 'role.change', 'user:2')`);
  const NOPE = (err) => err.code === '42501' && /append-only/.test(err.message);
  await assert.rejects(db.query(`UPDATE audit_log SET action = 'nothing'`), NOPE);
  await assert.rejects(db.query('DELETE FROM audit_log'), NOPE);
  await assert.rejects(db.query('TRUNCATE audit_log'), NOPE);
  const { rows } = await db.query('SELECT count(*)::int AS n FROM audit_log');
  assert.equal(rows[0].n, 1);
  await db.close();
});

test('the restricted app role can use the app but not change the audit log or the schema', async () => {
  const db = new PGlite();
  await db.exec('CREATE ROLE spill_app'); // on Neon this role logs in; see docs/db-roles.md
  assert.equal(await checkSchemaVersion(db), true);
  await db.exec(SCHEMA); // run by the owner, which re-applies the grants
  await seed(db);
  await db.exec('SET ROLE spill_app');

  assert.equal(await checkSchemaVersion(db), false, 'the app sees a current schema and does not build');
  await db.query(`INSERT INTO posts (content_enc) VALUES ('from the app')`);
  await db.query(`INSERT INTO audit_log (action) VALUES ('cup.served')`);
  const DENIED = (err) => err.code === '42501';
  await assert.rejects(db.query(`UPDATE audit_log SET action = 'x'`), DENIED, 'no UPDATE on audit_log');
  await assert.rejects(db.query('DELETE FROM audit_log'), DENIED, 'no DELETE on audit_log');
  await assert.rejects(db.query('ALTER TABLE posts DISABLE TRIGGER posts_guard'), DENIED, 'cannot switch the rules off');
  await assert.rejects(db.query('DROP TABLE posts'), DENIED, 'no DROP');
  await assert.rejects(db.query('CREATE TABLE evil (id int)'), DENIED, 'no CREATE');
  await assert.rejects(db.query('DELETE FROM schema_version'), DENIED, 'cannot fake the schema version');
  // v11: the app may add signed role grants but never change or remove one (PQ-ACIL Milestone B).
  await assert.rejects(db.query(`UPDATE role_grants SET role = 'admin'`), DENIED, 'no UPDATE on role_grants');
  await assert.rejects(db.query('DELETE FROM role_grants'), DENIED, 'no DELETE on role_grants');
  await assert.rejects(db.query('ALTER TABLE role_grants DISABLE TRIGGER role_grants_no_change'), DENIED);
  await db.close();
});

test('v9 retires legacy roles, invalidates their sessions and keeps aggregate totals on retry', async () => {
  const db = new PGlite();
  try {
    await db.exec(SCHEMA);
    await db.exec(`UPDATE schema_version SET version = 8;
      ALTER TABLE users DROP CONSTRAINT users_role_check;
      ALTER TABLE users ADD CONSTRAINT users_role_check CHECK
        (role IN ('admin','moderator','sipper','spiller','witness','verifier'));
      INSERT INTO users (handle,google_sub_hash,role) VALUES
        ('former_w','w','witness'), ('former_v','v','verifier'), ('staff','m','moderator');
      INSERT INTO campus_stats VALUES
        ('24+','Arts','Y3-4','Other','witness',2), ('24+','Arts','Y3-4','Other','verifier',1),
        ('24+','Arts','Y3-4','Other','sipper',4);`);
    await db.query(MIGRATE_V9);
    await db.query(MIGRATE_V9);
    assert.deepEqual((await db.query('SELECT role,session_version FROM users ORDER BY handle')).rows, [
      {role:'sipper',session_version:1}, {role:'sipper',session_version:1}, {role:'moderator',session_version:0},
    ]);
    assert.deepEqual((await db.query('SELECT role,students FROM campus_stats')).rows, [{role:'sipper',students:7}]);
    await assert.rejects(db.query("UPDATE users SET role='verifier' WHERE handle='staff'"), CHECK_FAILED);
  } finally {
    await db.close();
  }
});

test('v10 adds the MFA skip counter and the per-session skip flag, keeps data, and is safe to run twice', async () => {
  const db = new PGlite();
  try {
    await db.exec(SCHEMA);
    // Make it look like a v9 database: no skip columns yet.
    await db.exec(`ALTER TABLE users DROP COLUMN mfa_skips;
      ALTER TABLE sessions DROP COLUMN mfa_setup_skipped;
      UPDATE schema_version SET version = 9;
      INSERT INTO users (handle, google_sub_hash, role) VALUES ('old_student', 's', 'spiller');`);
    await assert.rejects(checkSchemaVersion(db), /schema v9 but the code needs v13/);

    await db.query(MIGRATE_V10);
    await db.query(MIGRATE_V10);
    await db.query(MIGRATE_V11);
    await db.query(MIGRATE_V12);
    await migrateToV13(db, { env: 'local' });
    assert.equal(await checkSchemaVersion(db), false);
    assert.deepEqual((await db.query(`SELECT mfa_skips FROM users WHERE handle = 'old_student'`)).rows, [{ mfa_skips: 0 }],
      'existing accounts start with all 3 skips');
    await assert.rejects(db.query(`UPDATE users SET mfa_skips = 4 WHERE handle = 'old_student'`), CHECK_FAILED, 'never more than 3');
  } finally {
    await db.close();
  }
});

test('v11 adds role_version and the append-only role_grants table, keeps data, and is safe to run twice', async () => {
  const db = new PGlite();
  try {
    await db.exec(SCHEMA);
    // Make it look like a v10 database: no role_version, no role_grants.
    await db.exec(`DROP TABLE role_grants; DROP FUNCTION role_grants_guard();
      ALTER TABLE users DROP COLUMN role_version;
      UPDATE schema_version SET version = 10;
      INSERT INTO users (handle, google_sub_hash, role) VALUES ('old_mod', 'm', 'moderator');`);
    await assert.rejects(checkSchemaVersion(db), /schema v10 but the code needs v13/);

    await db.query(MIGRATE_V11);
    await db.query(MIGRATE_V11);
    await db.query(MIGRATE_V12); // v12 columns already exist in this test database: a no-op apart from the version
    await migrateToV13(db, { env: 'local' });
    assert.equal(await checkSchemaVersion(db), false);
    const { rows: [mod] } = await db.query(`SELECT id, role, role_version FROM users WHERE handle = 'old_mod'`);
    assert.deepEqual({ role: mod.role, role_version: mod.role_version }, { role: 'moderator', role_version: 0 },
      'existing accounts keep their role and start at version 0, with no grant (pq-bootstrap signs them)');
    await db.query(`INSERT INTO role_grants (user_id, version, role, artifact) VALUES ($1, 1, 'moderator', '{}')`, [mod.id]);
    await assert.rejects(db.query('DELETE FROM role_grants'), /append-only/, 'the guard is installed');
  } finally {
    await db.close();
  }
});

test('v12 adds the audit chain columns, keeps old audit rows unchained, and is safe to run twice', async () => {
  const db = new PGlite();
  try {
    await db.exec(SCHEMA);
    // Make it look like a v11 database: no hash columns, one audit row from before.
    await db.exec(`ALTER TABLE audit_log DROP COLUMN prev_hash; ALTER TABLE audit_log DROP COLUMN hash;
      UPDATE schema_version SET version = 11;
      INSERT INTO audit_log (actor_id, action, target) VALUES (1, 'cup.serve', 'cup:1');`);
    await assert.rejects(checkSchemaVersion(db), /schema v11 but the code needs v13/);

    await db.query(MIGRATE_V12);
    await db.query(MIGRATE_V12);
    await migrateToV13(db, { env: 'local' });
    assert.equal(await checkSchemaVersion(db), false);
    assert.deepEqual((await db.query('SELECT action, prev_hash, hash FROM audit_log')).rows,
      [{ action: 'cup.serve', prev_hash: null, hash: null }], 'the old row is kept as it was');
    await assert.rejects(db.query(`INSERT INTO audit_log (action, hash) VALUES ('cup.serve', 'not-a-hash')`), CHECK_FAILED,
      'only SHA-384 hex fits in the hash columns');
    await assert.rejects(db.query('DELETE FROM audit_log'), /append-only/, 'still append-only');
  } finally {
    await db.close();
  }
});

// ---------- v13: account fields are ML-KEM account envelopes (docs/pq-kem-audit.md section 7) ----------

// A v12 database: today's schema without the v13 function and constraint, with old DATA_KEY values.
async function v12Db() {
  const db = new PGlite();
  await db.exec(SCHEMA);
  await db.exec(`ALTER TABLE users DROP CONSTRAINT account_fields_are_envelopes;
    DROP FUNCTION account_envelope_ok(TEXT, INTEGER, TEXT);
    UPDATE schema_version SET version = 12;`);
  return db;
}
const ACCOUNT_COLS = 'email_enc, student_id_enc, birth_year_enc, faculty_enc, study_year_enc, gender_enc';

test('v13: the six account columns take only an envelope for their own row and column, or nothing', async () => {
  const db = await freshDb();
  try {
    await db.query(`${student('id')} VALUES ('ten', 'sipper', 'g10', 10)`);
    const set = (column, value) => db.query(`UPDATE users SET ${column} = $1 WHERE id = 10`, [value]);
    await assert.rejects(set('birth_year_enc', '2000'), CHECK_FAILED, 'plain text');
    await assert.rejects(set('birth_year_enc', encryptV1('2000')), CHECK_FAILED, 'old DATA_KEY ciphertext');
    await assert.rejects(set('birth_year_enc', sealAccountField(11, 'birth_year', '2000')), CHECK_FAILED, "another user's envelope");
    await assert.rejects(set('birth_year_enc', sealAccountField(10, 'email', 'a@b.c')), CHECK_FAILED, "another column's envelope");
    await assert.rejects(set('email_enc', '{"v":1'), CHECK_FAILED, 'broken JSON');
    await assert.rejects(set('email_enc', '[1,2]'), CHECK_FAILED, 'JSON that is not an envelope');
    const forged = JSON.stringify({ ...JSON.parse(sealAccountField(10, 'email', 'a@b.c')), suite: 'MLKEM512' });
    await assert.rejects(set('email_enc', forged), CHECK_FAILED, 'another suite');

    await set('birth_year_enc', sealAccountField(10, 'birth_year', '2000'));
    await set('email_enc', sealAccountField(10, 'email', 'ten@example.test'));
    const { rows: [u] } = await db.query('SELECT birth_year_enc, email_enc FROM users WHERE id = 10');
    assert.equal(openAccount(10, 'birth_year', u.birth_year_enc), '2000');
    await set('email_enc', null);
  } finally {
    await db.close();
  }
});

test('v13 migration: seals every old value with the public key, in one go, and is safe to run twice', async () => {
  const db = await v12Db();
  try {
    await db.query(`INSERT INTO users (id, handle, role, google_sub_hash, ${ACCOUNT_COLS}, stats_consent, stats_consent_at)
      VALUES (1, 'old_one', 'spiller', 'g1', $1, $2, $3, $4, $5, $6, true, now()),
             (2, 'old_two', 'sipper', 'g2', $7, NULL, $8, NULL, NULL, NULL, false, NULL),
             (3, 'no_profile', 'spiller', 'g3', NULL, NULL, NULL, NULL, NULL, NULL, false, NULL)`,
    [encryptV1('one@example.test'), encryptV1('230001'), encryptV1('2001'), encryptV1('law'), encryptV1('y3'), encryptV1('female'),
      encryptV1('two@example.test'), encryptV1('1999')]);
    await assert.rejects(checkSchemaVersion(db), /schema v12 but the code needs v13/);

    // Without --env nothing happens: production data must never be sealed to the local key by default.
    await assert.rejects(migrateToV13(db), /needs --env/);
    assert.equal((await db.query('SELECT max(version) AS v FROM schema_version')).rows[0].v, 12);

    assert.deepEqual(await migrateToV13(db, { env: 'local' }), { migrated: true, sealed: 8 });
    assert.equal(await checkSchemaVersion(db), false);
    const { rows } = await db.query(`SELECT id, ${ACCOUNT_COLS} FROM users ORDER BY id`);
    const opened = rows.map((r) => Object.fromEntries(
      ['email', 'student_id', 'birth_year', 'faculty', 'study_year', 'gender']
        .map((f) => [f, r[`${f}_enc`] === null ? null : openAccount(r.id, f, r[`${f}_enc`])]),
    ));
    assert.deepEqual(opened, [
      { email: 'one@example.test', student_id: '230001', birth_year: '2001', faculty: 'law', study_year: 'y3', gender: 'female' },
      { email: 'two@example.test', student_id: null, birth_year: '1999', faculty: null, study_year: null, gender: null },
      { email: null, student_id: null, birth_year: null, faculty: null, study_year: null, gender: null },
    ]);
    assert.ok(rows.every((r) => !JSON.stringify(r).includes('v1:')), 'no DATA_KEY ciphertext left in these columns');
    await assert.rejects(db.query("UPDATE users SET birth_year_enc = '2000' WHERE id = 3"), CHECK_FAILED, 'the rule is on');

    assert.deepEqual(await migrateToV13(db, { env: 'local' }), { migrated: false, sealed: 0 });
  } finally {
    await db.close();
  }
});

test('v13 migration: one value DATA_KEY cannot read, or no public key, and nothing changes at all', async () => {
  const db = await v12Db();
  try {
    const right = process.env.DATA_KEY;
    process.env.DATA_KEY = randomBytes(32).toString('base64');
    const foreign = encryptV1('1990'); // encrypted with a key this database's app doesn't have
    process.env.DATA_KEY = right;
    await db.query(`INSERT INTO users (id, handle, role, google_sub_hash, email_enc, birth_year_enc)
      VALUES (1, 'fine', 'spiller', 'g1', $1, $2), (2, 'broken', 'spiller', 'g2', NULL, $3)`,
    [encryptV1('fine@example.test'), encryptV1('2000'), foreign]);
    const before = (await db.query(`SELECT ${ACCOUNT_COLS} FROM users ORDER BY id`)).rows;

    // No public key for that environment: refused before anything is touched.
    await assert.rejects(migrateToV13(db, { env: 'preview' }), /no account public key for "preview"/);
    // Row 1 converts fine, row 2 can't be read: the whole transaction is rolled back, row 1 included.
    await assert.rejects(migrateToV13(db, { env: 'local' }), /Decryption failed/);

    assert.deepEqual((await db.query(`SELECT ${ACCOUNT_COLS} FROM users ORDER BY id`)).rows, before, 'row 1 was not half-converted');
    assert.equal((await db.query('SELECT max(version) AS v FROM schema_version')).rows[0].v, 12);
     await db.query("UPDATE users SET student_id_enc = 'still allowed on v12' WHERE id = 1"); // no constraint was added
  } finally {
    await db.close();
  }
});
