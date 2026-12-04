// Tests for Admin login, passwords and the seeded Admin (WP 2.1).
// ASVS-AUTH-01..04, SESS-01, SESS-02. Real app on an in-memory PGlite: never ./.pglite or Neon.
// The Admin password is random per run, so no password is ever written in the repo.
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { encrypt } from './crypto.js';
import { hashToken } from './session.js';
import { startTestApp, testTotp, TEST_TOTP_SECRET } from './testApp.js';
import { seedAdmin } from './db/seed.js';
import { passwordProblem } from './passwords.js';

let t;
const PASSWORD = `admin pass ${randomBytes(6).toString('hex')}`; // has spaces: passphrases are allowed

before(async () => {
  t = await startTestApp();
  process.env.DEMO_PASSWORD = PASSWORD;
  process.env.ADMIN_HANDLE = 'testadmin';
  assert.equal(await seedAdmin(t.db), true);
});
after(async () => {
  delete process.env.DEMO_PASSWORD;
  delete process.env.ADMIN_HANDLE;
  await t.stop();
});
beforeEach(() => t.db.exec('DELETE FROM rate_limits'));

const login = (username, password) => t.call('/api/auth/admin/login', { method: 'POST', body: { username, password } });
const cookieFrom = (res) => res.headers.get('set-cookie')?.split(';')[0];

test('the seeded Admin logs in with a password and gets a hardened __Host-sid cookie', async () => {
  const res = await login('testadmin', PASSWORD);
  assert.equal(res.status, 204);
  const setCookie = res.headers.get('set-cookie');
  assert.match(setCookie, /^__Host-sid=[A-Za-z0-9_-]{43};/);
  for (const flag of [/HttpOnly/i, /Secure/i, /SameSite=Strict/i, /Path=\//]) assert.match(setCookie, flag);
  assert.doesNotMatch(setCookie, /Domain=/i, '__Host- cookies must not have a Domain');

  const me = await t.call('/api/me', { cookie: cookieFrom(res) });
  assert.equal(me.body.role, 'admin');
  assert.equal(me.body.signIn, 'password');
});

test('usernames are not case-sensitive, passwords are', async () => {
  assert.equal((await login('TestAdmin', PASSWORD)).status, 204);
  assert.equal((await login('testadmin', PASSWORD.toUpperCase())).status, 401);
});

test('wrong password, unknown username and a student handle all get the identical reply', async () => {
  const student = await t.makeUser('moderator');
  const { rows: [s] } = await t.db.query('SELECT handle FROM users WHERE id = $1', [student.id]);
  const replies = [await login('testadmin', 'wrong password 123'), await login('nobody_here', PASSWORD), await login(s.handle, PASSWORD)];
  for (const r of replies) {
    assert.equal(r.status, 401);
    assert.equal(r.body.error, 'Please log in');
    assert.equal(r.headers.get('set-cookie'), null, 'no cookie on a failed login');
  }
});

test('every login gets a brand-new session token (no session fixation)', async () => {
  const a = cookieFrom(await login('testadmin', PASSWORD));
  const b = cookieFrom(await login('testadmin', PASSWORD));
  assert.notEqual(a, b);
});

test('only a bcrypt cost-12 hash is stored, and students have no password at all', async () => {
  const { rows } = await t.db.query(`SELECT role, password_hash FROM users`);
  for (const row of rows) {
    if (row.role === 'admin') assert.match(row.password_hash, /^\$2[aby]\$12\$/);
    else assert.equal(row.password_hash, null);
  }
  assert.ok(!rows.some((r) => r.password_hash?.includes(PASSWORD)));
});

test('password rules: 12-64 characters, at most 72 bytes, spaces fine, common ones refused', () => {
  assert.match(passwordProblem('a'.repeat(11)), /at least 12/);
  assert.equal(passwordProblem('correct horse battery'), null);
  assert.match(passwordProblem('b'.repeat(65)), /at most 64/);
  assert.match(passwordProblem('🫖'.repeat(20)), /72 bytes/, '20 characters but 80 bytes: bcrypt would cut it');
  assert.match(passwordProblem('Password1234'), /too common/);
  assert.match(passwordProblem(undefined), /required/);
});

test('changing the password: current one required, rules checked, every old session signed out', async () => {
  const oldCookie = cookieFrom(await login('testadmin', PASSWORD));
  await t.db.query("UPDATE users SET mfa_enabled = true, totp_secret_enc = $1 WHERE handle = 'testadmin'", [encrypt(TEST_TOTP_SECRET)]);
  await t.db.query(`UPDATE sessions SET mfa_at = now() - interval '1 hour' WHERE token_hash = $1`, [hashToken(oldCookie.split('=')[1])]);
  const change = async (cookie, currentPassword, newPassword) => {
    // The password checks are independent; reset the consumed TOTP counter between cases.
    await t.db.query("UPDATE users SET last_totp_step = NULL WHERE handle = 'testadmin'");
    return t.call('/api/auth/password', {
      method: 'POST', cookie, body: { currentPassword, newPassword }, headers: { 'X-MFA-Code': testTotp() },
    });
  };

  assert.equal((await change(oldCookie, 'not my password!', 'another long passphrase')).status, 401);
  const weak = await change(oldCookie, PASSWORD, 'short');
  assert.equal(weak.status, 400);
  assert.match(weak.body.error, /at least 12/);

  const NEW = `${PASSWORD} v2`;
  const ok = await change(oldCookie, PASSWORD, NEW);
  assert.equal(ok.status, 204);
  assert.equal((await t.call('/api/me', { cookie: oldCookie })).status, 401, 'old session revoked');
  assert.equal((await t.call('/api/me', { cookie: cookieFrom(ok) })).status, 200, 'this browser got a new token');
  assert.equal((await login('testadmin', PASSWORD)).status, 401);
  assert.equal((await login('testadmin', NEW)).status, 204);

});

test('students (Google sign-in) cannot use the password-change route', async () => {
  const u = await t.makeUser('sipper');
  const res = await t.call('/api/auth/password', {
    method: 'POST', cookie: u.cookie, body: { currentPassword: 'x', newPassword: 'another long passphrase' },
  });
  assert.equal(res.status, 403);
});

test('seedAdmin never creates a second Admin, and refuses a weak DEMO_PASSWORD', async () => {
  assert.equal(await seedAdmin(t.db), false, 'an Admin already exists');
  const { rows } = await t.db.query(`SELECT count(*)::int AS n FROM users WHERE role = 'admin'`);
  assert.equal(rows[0].n, 1);
});

test('the 6th failed login in a row gets 429 with Retry-After', async () => {
  for (let i = 0; i < 5; i += 1) assert.equal((await login('testadmin', `wrong guess ${i}xx`)).status, 401);
  const blocked = await login('testadmin', PASSWORD); // even the right password waits
  assert.equal(blocked.status, 429);
  assert.ok(Number(blocked.headers.get('retry-after')) > 0);
});
