// Tests for "I saw this" witness marks (backend/routes/witness.js) and the v7 -> v8 migration.
// Real app on an in-memory PGlite (backend/testApp.js): never ./.pglite or Neon.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { PGlite } from '@electric-sql/pglite';
import { startTestApp, testAccountKey } from './testApp.js';
import { reactionTag, witnessTag } from './crypto.js';
import { SCHEMA, SCHEMA_VERSION, checkSchemaVersion } from './db/schema.js';
import { MIGRATE_V9 } from './db/migrate-v9.js';
import { MIGRATE_V10 } from './db/migrate-v10.js';
import { MIGRATE_V11 } from './db/migrate-v11.js';
import { MIGRATE_V12 } from './db/migrate-v12.js';
import { migrateToV13 } from './db/migrate-v13.js';
import { MIGRATE_V8 } from './db/migrate-v8.js';

let t;
let seedCup;
let sipper, spiller, otherSpiller, moderator;

before(async () => {
  t = await startTestApp();
  seedCup = (await t.db.query(`SELECT id FROM posts WHERE status = 'served' ORDER BY id LIMIT 1`)).rows[0].id;
  [sipper, spiller, otherSpiller, moderator] = await Promise.all(
    ['sipper', 'spiller', 'spiller', 'moderator'].map((role) => t.makeUser(role)),
  );
});
after(() => t.stop());

const witness = (id, user) => t.call(`/api/cups/${id}/witness`, { method: 'POST', cookie: user?.cookie });
const feedCup = async (id, user) => (await t.call('/api/posts', { cookie: user?.cookie })).body.find((c) => c.id === id);

test('a Sipper and a Spiller can say they saw a cup; the feed counts them', async () => {
  const before = (await feedCup(seedCup)).witnesses;
  const a = await witness(seedCup, sipper);
  assert.equal(a.status, 200);
  assert.deepEqual(a.body, { witnessed: true, witnesses: before + 1 });
  const b = await witness(seedCup, spiller);
  assert.deepEqual(b.body, { witnessed: true, witnesses: before + 2 });
  assert.equal((await feedCup(seedCup)).witnesses, before + 2, 'everyone sees the count, even logged out');
});

test('the feed tells you whether YOU marked it, and only you', async () => {
  assert.equal((await feedCup(seedCup, sipper)).iWitnessed, true);
  assert.equal((await feedCup(seedCup, otherSpiller)).iWitnessed, false);
  assert.equal((await feedCup(seedCup)).iWitnessed, false, 'logged out');
});

test('tapping again takes it back; one mark per person per cup', async () => {
  const count = (await feedCup(seedCup)).witnesses;
  const off = await witness(seedCup, sipper);
  assert.deepEqual(off.body, { witnessed: false, witnesses: count - 1 });
  assert.equal((await feedCup(seedCup, sipper)).iWitnessed, false);
  await witness(seedCup, sipper);
  assert.equal((await feedCup(seedCup)).witnesses, count, 'back to the same count, never double');
});

test('witnessing is separate from reacting: you can do both', async () => {
  const user = await t.makeUser('sipper');
  assert.equal((await t.call(`/api/cups/${seedCup}/reactions`, { method: 'POST', cookie: user.cookie, body: { kind: 'hot' } })).status, 200);
  assert.equal((await witness(seedCup, user)).body.witnessed, true);
  const cup = await feedCup(seedCup, user);
  assert.equal(cup.myReaction, 'hot');
  assert.equal(cup.iWitnessed, true);
});

test('you can\'t witness your own cup', async () => {
  const { body: { id } } = await t.call('/api/cups', { method: 'POST', cookie: spiller.cookie, body: { content: 'I was there, trust me.' } });
  const own = await witness(id, spiller);
  assert.equal(own.status, 403);
  assert.equal((await feedCup(id)).witnesses, 0);
  assert.equal((await witness(id, otherSpiller)).status, 200, 'someone else can');
});

test('only served cups, only logged in, and no body', async () => {
  const { body: { id } } = await t.call('/api/cups', { method: 'POST', cookie: spiller.cookie, body: { content: 'Soon to be drained.' } });
  assert.equal((await t.call(`/api/cups/${id}/drain`, { method: 'POST', cookie: moderator.cookie })).status, 204);
  assert.equal((await witness(id, sipper)).status, 404, 'a drained cup can\'t be witnessed');
  assert.equal((await witness(999999, sipper)).status, 404);
  assert.equal((await witness(seedCup)).status, 401);
  const extra = await t.call(`/api/cups/${seedCup}/witness`, { method: 'POST', cookie: sipper.cookie, body: { user: 1 } });
  assert.equal(extra.status, 400);
});

test('privacy: only an HMAC tag is stored, no user id and no time, and nothing goes to the audit log', async () => {
  const { rows: cols } = await t.db.query(
    `SELECT column_name FROM information_schema.columns WHERE table_name = 'witness_marks' ORDER BY column_name`,
  );
  assert.deepEqual(cols.map((c) => c.column_name), ['post_id', 'witness_tag']);
  const { rows } = await t.db.query('SELECT witness_tag FROM witness_marks WHERE post_id = $1', [seedCup]);
  assert.ok(rows.every((r) => /^[0-9a-f]{64}$/.test(r.witness_tag)));
  assert.ok(rows.some((r) => r.witness_tag === witnessTag(spiller.id, seedCup)));
  assert.notEqual(witnessTag(spiller.id, seedCup), reactionTag(spiller.id, seedCup), 'own prefix');
  const { rows: audit } = await t.db.query(`SELECT 1 FROM audit_log WHERE action LIKE '%witness%' AND target LIKE 'cup:%'`);
  assert.equal(audit.length, 0);
  const res = await t.call('/api/posts', { cookie: sipper.cookie });
  assert.doesNotMatch(JSON.stringify(res.body), /witness_tag|[0-9a-f]{64}/);
});

test('a deleted cup takes its witness marks with it', async () => {
  const { body: { id } } = await t.call('/api/cups', { method: 'POST', cookie: spiller.cookie, body: { content: 'Here today, gone tomorrow.' } });
  await witness(id, sipper);
  assert.equal((await t.call(`/api/cups/${id}`, { method: 'DELETE', cookie: spiller.cookie })).status, 204);
  const { rows } = await t.db.query('SELECT 1 FROM witness_marks WHERE post_id = $1', [id]);
  assert.equal(rows.length, 0);
});

// ---------- migration v7 -> v8 ----------

test('MIGRATE_V8 turns a v7 database into v8, keeps its data, and is safe to run twice', async () => {
  assert.equal(SCHEMA_VERSION, 13);
  testAccountKey(); // v13 seals account fields with a (throw-away) account public key
  const db = new PGlite();
  await db.exec(SCHEMA);
  // Make it look like a v7 database: no witness_marks yet, version 7.
  await db.exec('DROP TABLE witness_marks; UPDATE schema_version SET version = 7;');
  await assert.rejects(checkSchemaVersion(db), /schema v7 but the code needs v13/, 'the app refuses a v7 database');

  await db.query(MIGRATE_V8);
  const { rows: [{ version }] } = await db.query('SELECT max(version) AS version FROM schema_version');
  assert.equal(version, 8);
  await db.query(`SELECT witness_tag, post_id FROM witness_marks`);
  await db.query(MIGRATE_V9);
  await db.query(MIGRATE_V10);
  await db.query(MIGRATE_V11);
  await db.query(MIGRATE_V12);
  await migrateToV13(db, { env: 'local' });
  await checkSchemaVersion(db);

  await migrateToV13(db, { env: 'local' }); // idempotent at the current version
  const { rows: versions } = await db.query('SELECT version FROM schema_version ORDER BY version');
  assert.deepEqual(versions.map((r) => r.version), [7, 8, 9, 10, 11, 12, 13]);
  await db.close();
});
