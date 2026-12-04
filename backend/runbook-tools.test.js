// Tests for the runbook tools (WP 5.2): Reset MFA and Revoke sessions, for one user and for a role.
// These are what the team uses in the first hour of an incident (docs/runbook.md, scenarios A and B).
// Real app on an in-memory PGlite (backend/testApp.js): never ./.pglite or Neon.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { startTestApp, TEST_TOTP_SECRET } from './testApp.js';
import { hashToken, startSession, SESSION_COOKIE } from './session.js';
import { encrypt } from './crypto.js';

let t;
let admin;

// An Admin with MFA on, in a session that passed the TOTP step (same as admin.test.js).
let admins = 0;
async function makeAdmin() {
  admins += 1;
  const { rows: [user] } = await t.db.query(
    `INSERT INTO users (handle, role, password_hash, totp_secret_enc, mfa_enabled)
     VALUES ($1, 'admin', 'not-a-real-bcrypt-hash', $2, true) RETURNING id`,
    [`runbook_admin_${admins}`, encrypt(TEST_TOTP_SECRET)],
  );
  const token = await startSession(user.id);
  await t.db.query(`UPDATE sessions SET mfa_at = now() - interval '1 hour' WHERE token_hash = $1`, [hashToken(token)]);
  return { id: user.id, cookie: `${SESSION_COOKIE}=${token}` };
}

before(async () => {
  t = await startTestApp();
  admin = await makeAdmin();
});
after(() => t.stop());

// The code a phone authenticator shows right now for a base32 secret (RFC 6238).
function codeNow(secret) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of secret.replace(/=+$/, '')) bits += alphabet.indexOf(ch).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const hash = createHmac('sha1', key).update(counter).digest();
  const offset = hash[hash.length - 1] & 0x0f;
  return String((hash.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

const post = (path, cookie, body = undefined, code = undefined) =>
  t.call(path, { method: 'POST', cookie, body, headers: code ? { 'X-MFA-Code': code } : {} });
const signedIn = async (cookie) => (await t.call('/api/me', { cookie })).status === 200;
// A fresh step-up code for this Admin (each TOTP time step is accepted once, so clear the last one).
async function fresh(user) {
  await t.db.query('UPDATE users SET last_totp_step = NULL WHERE id = $1', [user.id]);
  return codeNow(TEST_TOTP_SECRET);
}
const newLogin = async (userId) => `${SESSION_COOKIE}=${await startSession(userId)}`;
const canModerate = async (cookie) => (await t.call('/api/queue', { cookie })).status;
const auditFor = async (target) =>
  (await t.db.query('SELECT actor_id, action FROM audit_log WHERE target = $1 ORDER BY id', [target])).rows.map((r) => [r.actor_id, r.action]);

// ---------- Reset MFA (scenario B: a leaked authenticator secret) ----------

test('DEMO: Reset MFA ends the Moderator\'s sessions, and they must enrol again before moderating', async () => {
  const mod = await t.makeUser('moderator'); // MFA on, session passed the TOTP step
  assert.equal(await canModerate(mod.cookie), 200);

  assert.equal((await post(`/api/admin/users/${mod.id}/mfa-reset`, admin.cookie, undefined, codeNow(TEST_TOTP_SECRET))).status, 204);

  // The old session (maybe the attacker's) stops working at once.
  assert.equal(await signedIn(mod.cookie), false);
  const { rows: [row] } = await t.db.query('SELECT mfa_enabled, totp_secret_enc FROM users WHERE id = $1', [mod.id]);
  assert.equal(row.mfa_enabled, false);
  assert.equal(row.totp_secret_enc, null, 'the leaked secret is gone from the database');

  // Signing back in: Sipper base only, no Reports, until MFA is set up again.
  const back = await newLogin(mod.id);
  const me = (await t.call('/api/me', { cookie: back })).body;
  assert.equal(me.mfaRequired, true);
  assert.equal(me.mfaEnabled, false);
  assert.equal(await canModerate(back), 403);
  // A code from the leaked secret is useless now.
  assert.equal((await post('/api/mfa/verify', back, { code: codeNow(TEST_TOTP_SECRET) })).status, 403);

  // Enrol again with a NEW secret, then Reports opens.
  const { body: { secret } } = await post('/api/mfa/enrol', back);
  assert.notEqual(secret, TEST_TOTP_SECRET);
  const confirmed = await post('/api/mfa/enrol/confirm', back, { code: codeNow(secret) });
  assert.equal(confirmed.status, 200);
  assert.equal(await canModerate(confirmed.headers.get('set-cookie')?.split(';')[0]), 200);

  assert.deepEqual(await auditFor(`user:${mod.id}`), [[admin.id, 'mfa.reset']]);
});

test('Reset MFA: never for an Admin, 404 for no such user, and only the Admin may use it', async () => {
  const mod = await t.makeUser('moderator');
  const otherAdmin = await makeAdmin();
  const code = codeNow(TEST_TOTP_SECRET);
  assert.equal((await post(`/api/admin/users/${admin.id}/mfa-reset`, otherAdmin.cookie, undefined, code)).status, 403);
  const missingTargetAdmin = await makeAdmin();
  assert.equal((await post('/api/admin/users/999999/mfa-reset', missingTargetAdmin.cookie, undefined, code)).status, 404);
  assert.equal((await post(`/api/admin/users/${mod.id}/mfa-reset`, admin.cookie, { force: true })).status, 400);
  assert.equal((await post(`/api/admin/users/${mod.id}/mfa-reset`)).status, 401);
  for (const role of ['sipper', 'spiller', 'moderator']) {
    const user = await t.makeUser(role);
    assert.equal((await post(`/api/admin/users/${mod.id}/mfa-reset`, user.cookie)).status, 403, role);
  }
  assert.ok(await signedIn(mod.cookie), 'nothing happened to the Moderator');
  assert.ok(await signedIn(admin.cookie));
});

// ---------- Revoke sessions, one user ----------

test('Revoke sessions signs one user out on every device, and only them', async () => {
  const spiller = await t.makeUser('spiller');
  const otherDevice = await newLogin(spiller.id);
  const bystander = await t.makeUser('spiller');

  assert.equal((await post(`/api/admin/users/${spiller.id}/revoke-sessions`, admin.cookie, undefined, await fresh(admin))).status, 204);
  assert.equal(await signedIn(spiller.cookie), false);
  assert.equal(await signedIn(otherDevice), false);
  assert.ok(await signedIn(bystander.cookie));
  assert.ok(await signedIn(await newLogin(spiller.id)), 'they can sign in again');
  assert.deepEqual(await auditFor(`user:${spiller.id}`), [[admin.id, 'sessions.revoked']]);

  assert.equal((await post('/api/admin/users/999999/revoke-sessions', admin.cookie, undefined, await fresh(admin))).status, 404);
  const mod = await t.makeUser('moderator');
  assert.equal((await post(`/api/admin/users/${bystander.id}/revoke-sessions`, mod.cookie)).status, 403);
});

test('an Admin account can be signed out too (a stolen Admin session), including your own', async () => {
  const second = await makeAdmin();
  assert.equal((await post(`/api/admin/users/${second.id}/revoke-sessions`, admin.cookie, undefined, await fresh(admin))).status, 204);
  assert.equal(await signedIn(second.cookie), false);

  const me = await makeAdmin();
  assert.equal((await post(`/api/admin/users/${me.id}/revoke-sessions`, me.cookie, undefined, await fresh(me))).status, 204);
  assert.equal(await signedIn(me.cookie), false);
  assert.ok(await signedIn(admin.cookie));
});

// ---------- Revoke sessions, a whole role (scenario A: a misconfigured role) ----------

test('Revoke a role signs out everyone with that role, and nobody else', async () => {
  const [v1, v2, mod, spiller] = await Promise.all(['sipper', 'sipper', 'moderator', 'spiller'].map((r) => t.makeUser(r)));
  const res = await post('/api/admin/roles/sipper/revoke-sessions', admin.cookie, undefined, await fresh(admin));
  assert.equal(res.status, 200);
  assert.ok(res.body.signedOut >= 2);
  assert.deepEqual(Object.keys(res.body), ['signedOut'], 'a count, never a list of who');

  assert.equal(await signedIn(v1.cookie), false);
  assert.equal(await signedIn(v2.cookie), false);
  assert.ok(await signedIn(mod.cookie));
  assert.ok(await signedIn(spiller.cookie));
  assert.deepEqual(await auditFor('role:sipper'), [[admin.id, 'sessions.revoked.role']]);
});

test('Revoke sessions (one user or a whole role) needs a fresh authenticator code, or nobody is signed out', async () => {
  const spiller = await t.makeUser('spiller');
  const sipper = await t.makeUser('sipper');
  // End the 5-minute grace window left by the earlier tests' codes (step-up "Lock now").
  assert.equal((await post('/api/mfa/lock', admin.cookie)).status, 204);
  assert.equal((await post(`/api/admin/users/${spiller.id}/revoke-sessions`, admin.cookie)).status, 403, 'no code');
  assert.equal((await post('/api/admin/roles/sipper/revoke-sessions', admin.cookie, undefined, '12345')).status, 403, 'bad code');
  assert.ok(await signedIn(spiller.cookie));
  assert.ok(await signedIn(sipper.cookie));
  assert.ok(await signedIn(admin.cookie), 'the Admin who forgot the code is still signed in');
  assert.deepEqual(await auditFor(`user:${spiller.id}`), []);
});

test('Revoke a role: unknown roles are 400, and only the Admin may use it', async () => {
  for (const role of ['unmask', 'Admin', '__proto__', 'all']) {
    assert.equal((await post(`/api/admin/roles/${role}/revoke-sessions`, admin.cookie)).status, 400, role);
  }
  const mod = await t.makeUser('moderator');
  assert.equal((await post('/api/admin/roles/sipper/revoke-sessions', mod.cookie)).status, 403);
  assert.equal((await post('/api/admin/roles/sipper/revoke-sessions')).status, 401);
  assert.ok(await signedIn(mod.cookie));
});

test('the audit page filters the runbook actions', async () => {
  const rows = (await t.call('/api/admin/audit?action=sessions.revoked', { cookie: admin.cookie })).body;
  const kinds = new Set(rows.map((r) => r.action));
  assert.ok(kinds.has('sessions.revoked') && kinds.has('sessions.revoked.role'));
  assert.ok(rows.some((r) => r.target === 'role:sipper'));
  const resets = (await t.call('/api/admin/audit?action=mfa.reset', { cookie: admin.cookie })).body;
  assert.ok(resets.length >= 1 && resets.every((r) => r.action === 'mfa.reset'));
});
