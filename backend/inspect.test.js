// Tests for the Spill Inspection console (WP 3.4): who may open it, and that it never shows plaintext,
// password hashes, full tags or session times. Real app on an in-memory PGlite (backend/testApp.js).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { sealAccountField } from './pq/accountSeal.js';
import { startTestApp, TEST_TOTP_SECRET } from './testApp.js';
import { hashToken, startSession, SESSION_COOKIE } from './session.js';
import { encrypt } from './crypto.js';
import { inspectRows, looksEncrypted, shorten } from './inspect.js';

let t;
let admin, moderator, spiller, sipper;
const CANARY = 'INSPECT-CANARY-plaintext-must-never-show';
const FAKE_BCRYPT = 'not-a-real-bcrypt-hash-for-inspect';

// Admins sign in with a password, so makeUser() can't create one (one_way_to_sign_in). Same as admin.test.js.
async function makeAdmin() {
  const { rows: [user] } = await t.db.query(
    `INSERT INTO users (handle, role, password_hash, totp_secret_enc, mfa_enabled)
     VALUES ('test_inspect_admin', 'admin', $1, $2, true) RETURNING id`,
    [FAKE_BCRYPT, encrypt(TEST_TOTP_SECRET)],
  );
  const token = await startSession(user.id);
  await t.db.query(`UPDATE sessions SET mfa_at = now() - interval '1 hour' WHERE token_hash = $1`, [hashToken(token)]);
  return { id: user.id, token, cookie: `${SESSION_COOKIE}=${token}` };
}

before(async () => {
  t = await startTestApp();
  admin = await makeAdmin();
  [moderator, spiller, sipper] = await Promise.all(
    ['moderator', 'spiller', 'sipper'].map((role) => t.makeUser(role)),
  );
  // A cup and an email with known plaintext, so we can prove neither comes back.
  const res = await t.call('/api/cups', { method: 'POST', cookie: spiller.cookie, body: { content: CANARY } });
  assert.equal(res.status, 201, 'spiller can post the canary cup');
  await t.db.query('UPDATE users SET email_enc = $2 WHERE id = $1', [sipper.id, sealAccountField(sipper.id, 'email', `${CANARY}@bue.edu.eg`)]);
  await t.call(`/api/cups/${res.body.id}/report`, { method: 'POST', cookie: sipper.cookie, body: {} });
});
after(() => t.stop());

test('only the Admin can open the inspection console: 401 without a session, 403 for every other role', async () => {
  assert.equal((await t.call('/api/admin/inspect')).status, 401);
  for (const user of [moderator, spiller, sipper]) {
    assert.equal((await t.call('/api/admin/inspect', { cookie: user.cookie })).status, 403);
  }
  assert.equal((await t.call('/api/admin/inspect', { cookie: admin.cookie })).status, 200);
});

test('an Admin session that has not passed the TOTP step is refused (WP 3.1)', async () => {
  const token = await startSession(admin.id); // no mfa_at
  assert.equal((await t.call('/api/admin/inspect', { cookie: `${SESSION_COOKIE}=${token}` })).status, 403);
});

test('query parameters are refused, so nothing can ask for more rows or a decrypt flag', async () => {
  assert.equal((await t.call('/api/admin/inspect?decrypt=1', { cookie: admin.cookie })).status, 400);
});

test('the view shows ciphertext only: no plaintext, no password hash, no full tags, no session times', async () => {
  const res = await t.call('/api/admin/inspect', { cookie: admin.cookie });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  const raw = JSON.stringify(res.body);

  assert.ok(!raw.includes(CANARY), 'no decrypted cup text or email');
  assert.ok(!raw.includes(FAKE_BCRYPT), 'no password hash');
  assert.ok(!raw.includes(hashToken(admin.token)), 'no full session token hash');

  const cup = res.body.posts.find((p) => p.content_enc?.startsWith('v1:') && p.author_tag);
  assert.ok(cup, 'the new cup is listed with ciphertext and a tag');
  assert.match(cup.author_tag, /…\(\d+ chars\)$/, 'author tag is shortened');
  assert.ok(res.body.reports.every((r) => !('reporter_id' in r) && /…/.test(r.reporter_tag)));

  for (const s of res.body.sessions) {
    assert.deepEqual(Object.keys(s).sort(), ['mfa_passed', 'session_version', 'token_hash', 'user_id']);
  }
  const adminRow = res.body.users.find((u) => u.id === admin.id);
  assert.equal(adminRow.password, 'bcrypt hash (not shown)');
  assert.ok(!('password_hash' in adminRow));
  assert.match(adminRow.totp_secret_enc, /^v1:/);

  assert.ok(res.body.check.encryptedFields > 0);
  assert.equal(res.body.check.notEncrypted, 0);
});

test('the check catches a field that was stored without encryption', async () => {
  // A DATA_KEY column (the TOTP secret), because the database itself refuses plain text in the
  // account columns since v13 (next test).
  const before = await inspectRows({ db: t.db });
  const { rows: [{ totp_secret_enc: original }] } = await t.db.query('SELECT totp_secret_enc FROM users WHERE id = $1', [moderator.id]);
  await t.db.query('UPDATE users SET totp_secret_enc = $2 WHERE id = $1', [moderator.id, 'JBSWY3DPEHPK3PXP']);
  try {
    const after = await inspectRows({ db: t.db });
    assert.equal(after.check.notEncrypted, before.check.notEncrypted + 1);
  } finally {
    await t.db.query('UPDATE users SET totp_secret_enc = $2 WHERE id = $1', [moderator.id, original]);
  }
});

test('v13: account envelopes count as encrypted, and the database refuses anything else in those columns', async () => {
  const view = await inspectRows({ db: t.db });
  const row = view.users.find((u) => u.id === sipper.id);
  assert.match(row.email_enc, /^\{"v":1,"suite":"MLKEM768/, 'shown as stored, shortened');
  assert.equal(view.check.notEncrypted, 0);
  await assert.rejects(t.db.query('UPDATE users SET birth_year_enc = $2 WHERE id = $1', [spiller.id, '1999']), /account_fields_are_envelopes/);
  await assert.rejects(t.db.query('UPDATE users SET birth_year_enc = $2 WHERE id = $1', [spiller.id, encrypt('1999')]), /account_fields_are_envelopes/);
});

test('helpers: looksEncrypted and shorten', () => {
  assert.equal(looksEncrypted(encrypt('x')), true);
  assert.equal(looksEncrypted('1999'), false);
  assert.equal(looksEncrypted('v1:not base64!:x:y'), false);
  // After a key rotation (WP 5.2) values carry the new version; they are still our ciphertext.
  assert.equal(looksEncrypted(encrypt('x').replace(/^v1:/, 'v2:')), true);
  assert.equal(looksEncrypted(encrypt('x').replace(/^v1:/, 'v0:')), false);
  assert.equal(looksEncrypted(null), false);
  assert.equal(shorten(null), null);
  assert.equal(shorten('abc', 5), 'abc');
  assert.equal(shorten('abcdefgh', 3), 'abc…(8 chars)');
});
