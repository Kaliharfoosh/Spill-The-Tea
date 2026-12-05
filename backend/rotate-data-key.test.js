// Tests for data-key rotation (WP 5.2, runbook scenario C). A disposable in-memory database: never
// ./.pglite or Neon. The keys are random per run.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { startTestApp } from './testApp.js';
import { authorTag, currentKeyVersion, decrypt, encrypt, safeEqual } from './crypto.js';
import { encryptedColumns, rotateDataKey } from '../scripts/rotate-data-key.js';
import { sealAccountField } from './pq/accountSeal.js';

const newKey = () => randomBytes(32).toString('base64');
const OLD = newKey();
const NEW = newKey();

let t;
let spiller;
let moderator;
let accountBefore;
let cupId;
let feedBefore;

// Every encrypted value in the database, as "table.column id" -> ciphertext.
async function allCiphertext() {
  const out = {};
  for (const { table, column } of await encryptedColumns(t.db)) {
    const { rows } = await t.db.query(`SELECT id, "${column}" AS v FROM "${table}" WHERE "${column}" IS NOT NULL`);
    for (const r of rows) out[`${table}.${column} ${r.id}`] = r.v;
  }
  return out;
}
const feedText = async () => (await t.call('/api/posts')).body.map((c) => c.content).sort();

before(async () => {
  process.env.DATA_KEY = OLD;
  delete process.env.DATA_KEY_VERSION;
  delete process.env.DATA_KEY_PREVIOUS;
  t = await startTestApp(); // seed cups are encrypted with OLD (v1)

  // A student with personal data in every account column, and a cup they wrote. Since schema v13
  // those columns are ML-KEM account envelopes (offline key), not DATA_KEY: rotation must leave them
  // alone. A Moderator brings a TOTP secret, which IS on DATA_KEY.
  spiller = await t.makeUser('spiller');
  moderator = await t.makeUser('moderator');
  const seal = (field, value) => sealAccountField(spiller.id, field, value);
  await t.db.query(
    `UPDATE users SET email_enc = $2, student_id_enc = $3, stats_consent = true, stats_consent_at = now(),
            faculty_enc = $4, study_year_enc = $5, gender_enc = $6 WHERE id = $1`,
    [spiller.id, seal('email', 'student@bue.edu.eg'), seal('student_id', '230001'), seal('faculty', 'engineering'), seal('study_year', 'y3'), seal('gender', 'female')],
  );
  accountBefore = (await t.db.query('SELECT email_enc, student_id_enc, birth_year_enc, faculty_enc, study_year_enc, gender_enc FROM users WHERE id = $1', [spiller.id])).rows[0];
  const res = await t.call('/api/cups', { method: 'POST', cookie: spiller.cookie, body: { content: 'Rotation test cup ☕ شاي' } });
  assert.equal(res.status, 201);
  cupId = res.body.id;
  feedBefore = await feedText();
});
after(() => t.stop());

test('before: every DATA_KEY value is on v1; the account envelopes are not DATA_KEY columns', async () => {
  const cols = (await encryptedColumns(t.db)).map((c) => `${c.table}.${c.column}`);
  for (const c of ['posts.content_enc', 'users.totp_secret_enc']) assert.ok(cols.includes(c), c);
  for (const c of ['users.email_enc', 'users.student_id_enc', 'users.birth_year_enc', 'users.faculty_enc', 'users.study_year_enc', 'users.gender_enc']) {
    assert.ok(!cols.includes(c), `${c} is an account envelope since v13, not rotated with DATA_KEY`);
  }
  const values = Object.values(await allCiphertext());
  assert.ok(values.length >= 5);
  assert.ok(values.every((v) => v.startsWith('v1:')));
});

test('a wrong old key stops the rotation before anything changes', async () => {
  process.env.DATA_KEY = NEW;
  process.env.DATA_KEY_VERSION = '2';
  process.env.DATA_KEY_PREVIOUS = newKey(); // not the real old key
  const before = await allCiphertext();
  await assert.rejects(rotateDataKey(t.db), /Stopped before changing anything/);
  assert.deepEqual(await allCiphertext(), before);
});

test('a dry run counts what would change and changes nothing', async () => {
  process.env.DATA_KEY_PREVIOUS = OLD;
  const before = await allCiphertext();
  const result = await rotateDataKey(t.db, { dryRun: true });
  assert.equal(result.rotated, 0);
  assert.equal(result.remaining, Object.keys(before).length);
  assert.deepEqual(await allCiphertext(), before);
});

test('during the rotation the app reads old (v1) and new (v2) values side by side', async () => {
  assert.equal(currentKeyVersion(), 'v2');
  assert.match(encrypt('new value'), /^v2:/);
  assert.deepEqual(await feedText(), feedBefore, 'v1 cups still read with DATA_KEY_PREVIOUS');
});

test('DEMO: rotation re-encrypts every value under the new key, and the app still reads them', async () => {
  const before = await allCiphertext();
  const result = await rotateDataKey(t.db);
  assert.equal(result.rotated, Object.keys(before).length);
  assert.equal(result.remaining, 0);

  const after = await allCiphertext();
  for (const [where, value] of Object.entries(after)) {
    assert.match(value, /^v2:/, where);
    assert.notEqual(value, before[where], `${where} was re-encrypted`);
  }

  // Retire the old key: from now on only DATA_KEY (version 2) exists.
  delete process.env.DATA_KEY_PREVIOUS;
  assert.deepEqual(await feedText(), feedBefore, 'the feed reads every cup with the new key alone');
  const { rows: [m] } = await t.db.query('SELECT totp_secret_enc FROM users WHERE id = $1', [moderator.id]);
  assert.match(m.totp_secret_enc, /^v2:/);
  assert.ok(decrypt(m.totp_secret_enc).length > 0, 'the TOTP secret reads with the new key alone');

  // The account envelopes were not touched (they never used DATA_KEY) and still open with the
  // offline account key.
  const { rows: [u] } = await t.db.query('SELECT email_enc, student_id_enc, birth_year_enc, faculty_enc, study_year_enc, gender_enc FROM users WHERE id = $1', [spiller.id]);
  assert.deepEqual(u, accountBefore);
  assert.equal(t.openAccount(spiller.id, 'email', u.email_enc), 'student@bue.edu.eg');
  assert.equal(t.openAccount(spiller.id, 'gender', u.gender_enc), 'female');

  // And the old key can no longer read anything.
  process.env.DATA_KEY = OLD;
  process.env.DATA_KEY_VERSION = '1';
  assert.throws(() => decrypt(m.totp_secret_enc), /Decryption failed/);
  process.env.DATA_KEY = NEW;
  process.env.DATA_KEY_VERSION = '2';
});

test('PEPPER is unchanged, so the writer still owns their cup after the rotation', async () => {
  const { rows: [cup] } = await t.db.query('SELECT author_tag FROM posts WHERE id = $1', [cupId]);
  assert.ok(safeEqual(authorTag(spiller.id, cupId), cup.author_tag));
  const mine = await t.call('/api/cups/mine', { cookie: spiller.cookie });
  assert.equal(mine.status, 200);
  assert.ok(mine.body.some((c) => c.id === cupId));
});

test('running it again changes nothing (safe to retry)', async () => {
  const before = await allCiphertext();
  const result = await rotateDataKey(t.db);
  assert.equal(result.rotated, 0);
  assert.equal(result.remaining, 0);
  assert.deepEqual(await allCiphertext(), before);
});

test('the rotation never puts plaintext in its result', async () => {
  const result = await rotateDataKey(t.db, { dryRun: true });
  assert.doesNotMatch(JSON.stringify(result), /student@bue|230001|Rotation test cup|engineering/);
});
