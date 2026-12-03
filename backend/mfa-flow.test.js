// Tests for MFA enrolment and the login step (WP 3.1). Brief requirement 3, NIST SP 800-63B.
// Real app on an in-memory PGlite (backend/testApp.js). Codes are worked out here from the secret with
// node:crypto straight from RFC 6238, the way a phone authenticator app does.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { startTestApp, TEST_TOTP_SECRET } from './testApp.js';
import { startSession, SESSION_COOKIE } from './session.js';
import { requirePerm } from './permissions.js';

let t;
let servedCup;

before(async () => {
  t = await startTestApp();
  servedCup = (await t.db.query(`SELECT id FROM posts WHERE status = 'served' ORDER BY id LIMIT 1`)).rows[0].id;
});
after(() => t.stop());

// ---------- helpers ----------

function base32Decode(text) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of text.replace(/=+$/, '')) bits += alphabet.indexOf(ch).toString(2).padStart(5, '0');
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}
// The code a phone shows right now for this secret.
function codeNow(secret) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const hash = createHmac('sha1', base32Decode(secret)).update(counter).digest();
  const offset = hash[hash.length - 1] & 0x0f;
  return String((hash.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}
// A 6-digit code that is NOT right now, or in the step before or after.
function wrongCode(secret) {
  const right = codeNow(secret);
  return String((Number(right) + 500_000) % 1_000_000).padStart(6, '0');
}

const post = (path, cookie, body = undefined) => t.call(path, { method: 'POST', cookie, body });
const me = async (cookie) => (await t.call('/api/me', { cookie })).body;
const newLogin = async (userId) => `${SESSION_COOKIE}=${await startSession(userId)}`; // like signing in again
const userRow = async (id) => (await t.db.query('SELECT totp_secret_enc, mfa_enabled FROM users WHERE id = $1', [id])).rows[0];
const canModerate = async (cookie) => (await t.call('/api/queue', { cookie })).status;
const canReact = async (cookie) => (await post(`/api/cups/${servedCup}/reactions`, cookie, { kind: 'hot' })).status;

// ---------- MFA roles are held back until MFA is on ----------

test('a Moderator without MFA keeps the Sipper base but none of their extra powers', async () => {
  const mod = await t.makeUser('moderator', { mfa: false });
  const info = await me(mod.cookie);
  assert.equal(info.mfaRequired, true);
  assert.equal(info.mfaEnabled, false);
  assert.equal(info.mfaPending, false);
  assert.ok(!info.permissions.includes('queue:read'));
  assert.ok(info.permissions.includes('cups:react'));

  assert.equal(await canModerate(mod.cookie), 403);
  assert.equal(await canReact(mod.cookie), 200);
});

test('requirePerm refuses an MFA role\'s extra powers unless the session passed MFA (fail closed)', async () => {
  const run = async (user, perm) => {
    let status = 'next';
    const res = { status(code) { status = code; return this; }, json() { return this; } };
    await requirePerm(perm)({ id: 'x', method: 'GET', path: '/x', user }, res, () => {});
    return status;
  };
  for (const role of ['verifier', 'moderator', 'admin']) {
    for (const mfaPassed of [false, undefined, 'yes', 1]) {
      const extra = { verifier: 'cups:verdict', moderator: 'queue:read', admin: 'audit:read' }[role];
      assert.equal(await run({ role, mfaPassed }, extra), 403, `${role} with mfaPassed=${mfaPassed}`);
      assert.equal(await run({ role, mfaPassed }, 'cups:read'), 'next');
    }
    assert.equal(await run({ role, mfaPassed: true }, 'cups:read'), 'next');
  }
  assert.equal(await run({ role: 'spiller', mfaPassed: false }, 'cups:create'), 'next', 'roles without MFA are not affected');
});

// ---------- enrolment ----------

test('enrolment: a QR code, the secret stored only encrypted, and on only after a right code', async () => {
  const mod = await t.makeUser('moderator', { mfa: false });
  const start = await post('/api/mfa/enrol', mod.cookie);
  assert.equal(start.status, 200);
  assert.match(start.body.qr, /^data:image\/png;base64,/);
  const { secret } = start.body;
  assert.match(secret, /^[A-Z2-7]+=*$/);

  const stored = await userRow(mod.id);
  assert.match(stored.totp_secret_enc, /^v1:/, 'ciphertext only');
  assert.ok(!stored.totp_secret_enc.includes(secret));
  assert.equal(stored.mfa_enabled, false, 'not on until confirmed');

  assert.equal((await post('/api/mfa/enrol/confirm', mod.cookie, { code: wrongCode(secret) })).status, 401);
  assert.equal((await userRow(mod.id)).mfa_enabled, false);
  for (const code of ['12345', '1234567', 'abcdef', 123456]) {
    assert.equal((await post('/api/mfa/enrol/confirm', mod.cookie, { code })).status, 400, String(code));
  }

  assert.equal((await post('/api/mfa/enrol/confirm', mod.cookie, { code: codeNow(secret) })).status, 204);
  assert.equal((await userRow(mod.id)).mfa_enabled, true);
  // The right code was typed in this session, so it can moderate straight away.
  assert.equal(await canModerate(mod.cookie), 200);
  const info = await me(mod.cookie);
  assert.equal(info.mfaEnabled, true);
  assert.equal(info.mfaPending, false);
  assert.ok(info.permissions.includes('queue:read'));
  assert.doesNotMatch(JSON.stringify(info), new RegExp(secret), '/me never sends the secret');
});

test('once MFA is on, the secret can\'t be replaced (a stolen session can\'t swap in another phone)', async () => {
  const mod = await t.makeUser('moderator'); // MFA already on
  const before = (await userRow(mod.id)).totp_secret_enc;
  assert.equal((await post('/api/mfa/enrol', mod.cookie)).status, 403);
  assert.equal((await post('/api/mfa/enrol/confirm', mod.cookie, { code: codeNow(TEST_TOTP_SECRET) })).status, 403);
  assert.equal((await userRow(mod.id)).totp_secret_enc, before);
});

test('confirming before starting enrolment is refused', async () => {
  const sipper = await t.makeUser('sipper');
  assert.equal((await post('/api/mfa/enrol/confirm', sipper.cookie, { code: '123456' })).status, 400);
});

// ---------- the login step ----------

test('DONE WHEN: a new login with MFA on must pass the code before doing anything else', async () => {
  const mod = await t.makeUser('moderator');
  const login = await newLogin(mod.id);

  const info = await me(login);
  assert.equal(info.mfaPending, true);
  assert.deepEqual(info.permissions, []);
  assert.equal(await canModerate(login), 403);
  assert.equal(await canReact(login), 403, 'the gate blocks even the Sipper base while the code is pending');

  assert.equal((await post('/api/mfa/verify', login, { code: wrongCode(TEST_TOTP_SECRET) })).status, 401);
  assert.equal(await canModerate(login), 403);

  assert.equal((await post('/api/mfa/verify', login, { code: codeNow(TEST_TOTP_SECRET) })).status, 204);
  assert.equal((await me(login)).mfaPending, false);
  assert.equal(await canModerate(login), 200);
});

test('a code proves only this session: another login still has to pass its own step', async () => {
  const mod = await t.makeUser('moderator');
  const laptop = await newLogin(mod.id);
  const phone = await newLogin(mod.id);
  assert.equal((await post('/api/mfa/verify', laptop, { code: codeNow(TEST_TOTP_SECRET) })).status, 204);
  assert.equal(await canModerate(laptop), 200);
  assert.equal(await canModerate(phone), 403);
});

test('any user may turn MFA on, and then their logins are gated too', async () => {
  const sipper = await t.makeUser('sipper');
  assert.equal((await me(sipper.cookie)).mfaRequired, false);
  const { body: { secret } } = await post('/api/mfa/enrol', sipper.cookie);
  assert.equal((await post('/api/mfa/enrol/confirm', sipper.cookie, { code: codeNow(secret) })).status, 204);

  const login = await newLogin(sipper.id);
  assert.equal(await canReact(login), 403);
  assert.equal((await post('/api/mfa/verify', login, { code: codeNow(secret) })).status, 204);
  assert.equal(await canReact(login), 200);
});

test('verify is refused without MFA on, and every MFA route needs a login', async () => {
  const sipper = await t.makeUser('sipper');
  assert.equal((await post('/api/mfa/verify', sipper.cookie, { code: '123456' })).status, 403);
  assert.equal((await post('/api/mfa/enrol')).status, 401);
  assert.equal((await post('/api/mfa/enrol/confirm', undefined, { code: '123456' })).status, 401);
  assert.equal((await post('/api/mfa/verify', undefined, { code: '123456' })).status, 401);
  assert.equal((await post('/api/mfa/verify', sipper.cookie, { code: '123456', remember: true })).status, 400);
});

test('wrong codes are rate limited: after 5 in a row even the right code gets 429', async () => {
  const mod = await t.makeUser('moderator');
  const login = await newLogin(mod.id);
  for (let i = 0; i < 5; i++) {
    assert.equal((await post('/api/mfa/verify', login, { code: wrongCode(TEST_TOTP_SECRET) })).status, 401);
  }
  const blocked = await post('/api/mfa/verify', login, { code: codeNow(TEST_TOTP_SECRET) });
  assert.equal(blocked.status, 429);
  assert.ok(Number(blocked.headers.get('retry-after')) > 0);
  assert.equal(await canModerate(login), 403);
});
