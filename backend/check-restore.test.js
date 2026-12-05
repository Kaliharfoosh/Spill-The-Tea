// Tests for the restore check (WP 5.3, scripts/check-restore.js). A disposable in-memory database:
// never ./.pglite or Neon. The script itself only ever runs read-only SELECTs.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { startTestApp } from './testApp.js';
import { SCHEMA_VERSION } from './db/schema.js';
import { allReadable, checkDatabase, TABLES } from '../scripts/check-restore.js';

let t;
let spiller;

before(async () => {
  t = await startTestApp();
  spiller = await t.makeUser('spiller');
  const res = await t.call('/api/cups', { method: 'POST', cookie: spiller.cookie, body: { content: 'Drill marker 4 Dec' } });
  assert.equal(res.status, 201);
});
after(() => t.stop());

test('counts every table and reports the schema version', async () => {
  const s = await checkDatabase(t.db);
  assert.equal(s.schemaVersion, SCHEMA_VERSION);
  assert.deepEqual(Object.keys(s.tables), [...TABLES]);
  assert.ok(s.tables.posts >= 1);
  assert.ok(s.tables.users >= 1);
});

test('every encrypted value is counted and readable with the right key', async () => {
  const s = await checkDatabase(t.db);
  assert.ok(s.encrypted['posts.content_enc'].values >= 1);
  assert.ok(allReadable(s));
});

test('v13: account envelopes are counted separately as well-formed, never decrypted (the key is offline)', async () => {
  const s = await checkDatabase(t.db);
  assert.equal(s.encrypted['users.birth_year_enc'], undefined);
  assert.ok(s.sealed['users.birth_year_enc'].values >= 1);
  assert.equal(s.sealed['users.birth_year_enc'].envelopes, s.sealed['users.birth_year_enc'].values);
  // With another DATA_KEY the envelopes still count as well-formed: they never depended on it.
  const right = process.env.DATA_KEY;
  process.env.DATA_KEY = randomBytes(32).toString('base64');
  try {
    const other = await checkDatabase(t.db);
    assert.equal(other.sealed['users.birth_year_enc'].envelopes, s.sealed['users.birth_year_enc'].values);
  } finally {
    process.env.DATA_KEY = right;
  }
});

test('with the wrong DATA_KEY the values are counted as unreadable (a restore our keys can\'t read is caught)', async () => {
  const right = process.env.DATA_KEY;
  process.env.DATA_KEY = randomBytes(32).toString('base64');
  try {
    const s = await checkDatabase(t.db);
    assert.equal(s.encrypted['posts.content_enc'].readable, 0);
    assert.equal(allReadable(s), false);
  } finally {
    process.env.DATA_KEY = right;
  }
});

test('--find says yes or no for a cup\'s exact text, and nothing else', async () => {
  assert.equal((await checkDatabase(t.db, { find: 'Drill marker 4 Dec' })).found, true);
  assert.equal((await checkDatabase(t.db, { find: 'Drill marker 5 Dec' })).found, false);
  assert.equal((await checkDatabase(t.db)).found, null);
});

test('the summary never contains decrypted text, emails or cup content', async () => {
  const s = await checkDatabase(t.db, { find: 'Drill marker 4 Dec' });
  assert.doesNotMatch(JSON.stringify(s), /Drill marker|microwav|@/);
});

test('it only reads: nothing in the database changes', async () => {
  const snapshot = async () => (await t.db.query(
    `SELECT (SELECT count(*) FROM posts) AS p, (SELECT count(*) FROM audit_log) AS a,
            (SELECT string_agg(content_enc, ',' ORDER BY id) FROM posts) AS c`,
  )).rows[0];
  const before = await snapshot();
  await checkDatabase(t.db, { find: 'anything' });
  assert.deepEqual(await snapshot(), before);
});
