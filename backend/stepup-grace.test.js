// Tests for the step-up grace window ("sudo mode", routes/mfa.js requireRecentMfa): after a fresh
// code, account actions in the SAME session need no new code for 5 minutes. Credential changes always
// need one. Real app on an in-memory PGlite (backend/testApp.js): never ./.pglite or Neon.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestApp, testTotp, TEST_TOTP_SECRET } from './testApp.js';
import { hashToken, startSession, SESSION_COOKIE, STEP_UP_GRACE_MINUTES } from './session.js';
import { encrypt } from './crypto.js';

let t;
let admins = 0;

// An Admin with MFA on, whose session passed MFA at login an hour ago (so no grace window yet).
async function makeAdmin() {
  admins += 1;
  const { rows: [user] } = await t.db.query(
    `INSERT INTO users (handle, role, password_hash, totp_secret_enc, mfa_enabled)
     VALUES ($1, 'admin', 'not-a-real-bcrypt-hash', $2, true) RETURNING id`,
    [`grace_admin_${admins}`, encrypt(TEST_TOTP_SECRET)],
  );
  return { id: user.id, cookie: await sessionFor(user.id) };
}
async function sessionFor(userId) {
  const token = await startSession(userId);
  await t.db.query(`UPDATE sessions SET mfa_at = now() - interval '1 hour' WHERE token_hash = $1`, [hashToken(token)]);
  return `${SESSION_COOKIE}=${token}`;
}

before(async () => { t = await startTestApp(); });
after(() => t.stop());

// A new code for this user (each 30-second step is accepted once, so clear the last used one).
async function fresh(user) {
  await t.db.query('UPDATE users SET last_totp_step = NULL WHERE id = $1', [user.id]);
  return testTotp();
}
const post = (path, cookie, headers = {}) => t.call(path, { method: 'POST', cookie, headers });
const signOut = (admin, target, headers) => post(`/api/admin/users/${target.id}/revoke-sessions`, admin.cookie, headers);

test('DEMO: one code, then 5 minutes of account actions without being asked again', async () => {
  const admin = await makeAdmin();
  const [a, b] = await Promise.all([t.makeUser('spiller'), t.makeUser('sipper')]);

  const first = await signOut(admin, a);
  assert.equal(first.status, 403, 'no window yet: a code is needed');
  assert.equal(first.headers.get('x-step-up'), 'required', 'the app knows to ask for a code');

  const withCode = await signOut(admin, a, { 'X-MFA-Code': await fresh(admin) });
  assert.equal(withCode.status, 204);
  assert.equal(withCode.headers.get('x-step-up-seconds'), String(STEP_UP_GRACE_MINUTES * 60));

  const noCode = await signOut(admin, b);
  assert.equal(noCode.status, 204, 'inside the window: no code');
  const left = Number(noCode.headers.get('x-step-up-seconds'));
  assert.ok(left > 0 && left <= STEP_UP_GRACE_MINUTES * 60);
  assert.ok((await t.call('/api/me', { cookie: admin.cookie })).body.stepUpSecondsLeft > 0, '/api/me shows the window');
});

test('the window is fixed: actions do not extend it, and after 5 minutes a code is needed again', async () => {
  const admin = await makeAdmin();
  const target = await t.makeUser('sipper');
  assert.equal((await signOut(admin, target, { 'X-MFA-Code': await fresh(admin) })).status, 204);

  // Pretend the code was typed 5 minutes and 1 second ago.
  await t.db.query(`UPDATE sessions SET mfa_at = now() - make_interval(secs => $2)
                    WHERE user_id = $1`, [admin.id, STEP_UP_GRACE_MINUTES * 60 + 1]);
  const late = await signOut(admin, target);
  assert.equal(late.status, 403);
  assert.equal(late.headers.get('x-step-up'), 'required');
  assert.equal((await t.call('/api/me', { cookie: admin.cookie })).status, 200, 'still signed in, just no window');
});

test('"Ask me every time" (X-MFA-Remember: 0) and "Lock now" both end the window', async () => {
  const admin = await makeAdmin();
  const target = await t.makeUser('sipper');

  assert.equal((await signOut(admin, target, { 'X-MFA-Code': await fresh(admin), 'X-MFA-Remember': '0' })).status, 204);
  assert.equal((await signOut(admin, target)).status, 403, 'not remembered');

  assert.equal((await signOut(admin, target, { 'X-MFA-Code': await fresh(admin) })).status, 204);
  assert.equal((await post('/api/mfa/lock', admin.cookie)).status, 204);
  assert.equal((await signOut(admin, target)).status, 403, 'locked');
  assert.equal((await t.call('/api/me', { cookie: admin.cookie })).body.stepUpSecondsLeft, 0);
  assert.equal((await post('/api/mfa/lock')).status, 401, 'lock needs a session');
});

test('the window belongs to one session: the same Admin in another browser still needs a code', async () => {
  const admin = await makeAdmin();
  const otherBrowser = await sessionFor(admin.id);
  const target = await t.makeUser('sipper');
  assert.equal((await signOut(admin, target, { 'X-MFA-Code': await fresh(admin) })).status, 204);
  assert.equal((await signOut({ cookie: otherBrowser }, target)).status, 403);
});

test('credential changes always need a new code, even inside the window, and leave the window as it was', async () => {
  const admin = await makeAdmin();
  const target = await t.makeUser('sipper');
  assert.equal((await signOut(admin, target, { 'X-MFA-Code': await fresh(admin) })).status, 204);

  const noCode = await post('/api/mfa/recovery-codes', admin.cookie);
  assert.equal(noCode.status, 403, 'new recovery codes: always a code');
  const withCode = await t.call('/api/mfa/recovery-codes', { method: 'POST', cookie: admin.cookie, body: {}, headers: { 'X-MFA-Code': await fresh(admin) } });
  assert.equal(withCode.status, 200);
  assert.equal((await signOut(admin, target)).status, 204, 'the account-action window is still open');
});

test('a wrong code inside the window is still refused (a code, when sent, is always checked)', async () => {
  const admin = await makeAdmin();
  const target = await t.makeUser('sipper');
  assert.equal((await signOut(admin, target, { 'X-MFA-Code': await fresh(admin) })).status, 204);
  assert.equal((await signOut(admin, target, { 'X-MFA-Code': '000000' })).status, 403);
});

test('roles without the permission get nothing from a window: requirePerm still refuses', async () => {
  const mod = await t.makeUser('moderator');
  await t.db.query('UPDATE sessions SET mfa_at = now() WHERE user_id = $1', [mod.id]); // fresh window
  const target = await t.makeUser('sipper');
  assert.equal((await post(`/api/admin/users/${target.id}/revoke-sessions`, mod.cookie)).status, 403);
  assert.equal((await t.call('/api/me', { cookie: target.cookie })).status, 200, 'target still signed in');
});
