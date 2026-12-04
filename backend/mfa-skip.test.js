// Tests for "set up MFA at sign-in, skip at most 3 times" (schema v10, routes/mfa.js POST /mfa/skip,
// requireMfaSetup). Real app on an in-memory PGlite (backend/testApp.js): never ./.pglite or Neon.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import speakeasy from 'speakeasy';
import { startTestApp, testTotp, TEST_TOTP_SECRET } from './testApp.js';
import { hashToken, startSession, SESSION_COOKIE, MFA_SKIPS } from './session.js';
import { encrypt } from './crypto.js';

let t;
before(async () => { t = await startTestApp(); });
after(() => t.stop());

const post = (path, cookie, body, headers = {}) => t.call(path, { method: 'POST', cookie, body, headers });
const me = async (cookie) => (await t.call('/api/me', { cookie })).body;
const signIn = async (userId) => `${SESSION_COOKIE}=${await startSession(userId)}`;
// A student who has finished "About you" and has no MFA, on the setup screen of a fresh sign-in.
const newStudent = (role = 'spiller') => t.makeUser(role, { setupSkipped: false });
const anyCup = async () => (await t.call('/api/posts')).body[0].id;

test('DEMO: after signing in, an account without MFA sees the setup screen; Skip works, and is counted', async () => {
  const student = await newStudent();
  const cup = await anyCup();

  const before = await me(student.cookie);
  assert.equal(before.mfaSetupPrompt, true);
  assert.equal(before.mfaSkipsLeft, MFA_SKIPS);
  assert.deepEqual(before.permissions, [], 'no buttons until they choose');
  assert.equal((await post(`/api/cups/${cup}/report`, student.cookie)).status, 403, 'blocked until set up or skipped');
  assert.equal((await t.call('/api/posts', { cookie: student.cookie })).status, 200, 'the public feed stays readable');

  const skipped = await post('/api/mfa/skip', student.cookie);
  assert.equal(skipped.status, 200);
  assert.deepEqual(skipped.body, { skipsLeft: MFA_SKIPS - 1 });
  assert.equal((await me(student.cookie)).mfaSetupPrompt, false);
  assert.equal((await post(`/api/cups/${cup}/report`, student.cookie)).status, 204, 'in, for this sign-in');

  assert.deepEqual((await post('/api/mfa/skip', student.cookie)).body, { skipsLeft: MFA_SKIPS - 1 },
    'pressing Skip again in the same sign-in spends nothing');
});

test('3 sign-ins can skip; the 4th has no Skip and must set MFA up, which then opens the app', async () => {
  const student = await newStudent();
  for (let n = 1; n <= MFA_SKIPS; n += 1) {
    const cookie = await signIn(student.id);
    assert.deepEqual((await post('/api/mfa/skip', cookie)).body, { skipsLeft: MFA_SKIPS - n }, `sign-in ${n}`);
  }

  let cookie = await signIn(student.id);
  const refused = await post('/api/mfa/skip', cookie);
  assert.equal(refused.status, 403);
  assert.deepEqual(Object.keys(refused.body).sort(), ['error', 'requestId']);
  assert.equal((await me(cookie)).mfaSkipsLeft, 0);
  assert.equal((await me(cookie)).mfaSetupPrompt, true);
  assert.equal((await post(`/api/cups/${await anyCup()}/report`, cookie)).status, 403, 'still blocked');

  // Set MFA up: scan, then the first code switches it on and gives this browser a new session cookie.
  const { body: { secret } } = await post('/api/mfa/enrol', cookie);
  const confirmed = await post('/api/mfa/enrol/confirm', cookie, { code: speakeasy.totp({ secret, encoding: 'base32' }) });
  assert.equal(confirmed.status, 200);
  cookie = confirmed.headers.get('set-cookie').split(';')[0];
  const after = await me(cookie);
  assert.equal(after.mfaEnabled, true);
  assert.equal(after.mfaSetupPrompt, false);
  assert.equal((await post(`/api/cups/${await anyCup()}/report`, cookie)).status, 204);
});

test('the count is on the server: two browsers racing for the last skip get only one', async () => {
  const student = await newStudent();
  await t.db.query('UPDATE users SET mfa_skips = $2 WHERE id = $1', [student.id, MFA_SKIPS - 1]);
  const [a, b] = await Promise.all([signIn(student.id), signIn(student.id)]);
  const results = await Promise.all([post('/api/mfa/skip', a), post('/api/mfa/skip', b)]);
  assert.deepEqual(results.map((r) => r.status).sort(), [200, 403]);
  assert.equal((await t.db.query('SELECT mfa_skips FROM users WHERE id = $1', [student.id])).rows[0].mfa_skips, MFA_SKIPS);
});

test('nothing to skip once MFA is on, and Skip needs a session', async () => {
  const mod = await t.makeUser('moderator'); // MFA on
  assert.equal((await post('/api/mfa/skip', mod.cookie)).status, 403);
  assert.equal((await post('/api/mfa/skip')).status, 401);
});

test('a Moderator who skips can read and react, but still gets no moderation powers without MFA', async () => {
  const mod = await t.makeUser('moderator', { mfa: false, setupSkipped: false });
  assert.equal((await post('/api/mfa/skip', mod.cookie)).status, 200);
  assert.equal((await t.call('/api/queue', { cookie: mod.cookie })).status, 403, 'requirePerm: MFA required');
  assert.equal((await post(`/api/cups/${await anyCup()}/reactions`, mod.cookie, { kind: 'hot' })).status, 200);
});

test('after an Admin resets someone\'s MFA there is no Skip: they must set up a new authenticator', async () => {
  const { rows: [admin] } = await t.db.query(
    `INSERT INTO users (handle, role, password_hash, totp_secret_enc, mfa_enabled)
     VALUES ('skip_admin', 'admin', 'not-a-real-bcrypt-hash', $1, true) RETURNING id`, [encrypt(TEST_TOTP_SECRET)],
  );
  const token = await startSession(admin.id);
  await t.db.query(`UPDATE sessions SET mfa_at = now() - interval '1 hour' WHERE token_hash = $1`, [hashToken(token)]);
  const mod = await t.makeUser('moderator'); // MFA on, 0 skips used

  const reset = await post(`/api/admin/users/${mod.id}/mfa-reset`, `${SESSION_COOKIE}=${token}`, undefined, { 'X-MFA-Code': testTotp() });
  assert.equal(reset.status, 204);
  const cookie = await signIn(mod.id);
  assert.equal((await me(cookie)).mfaSkipsLeft, 0);
  assert.equal((await post('/api/mfa/skip', cookie)).status, 403);
});
