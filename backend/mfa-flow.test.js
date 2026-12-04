// Tests for MFA enrolment and the login step (WP 3.1). Brief requirement 3, NIST SP 800-63B.
// Real app on an in-memory PGlite (backend/testApp.js). Codes are worked out here from the secret with
// node:crypto straight from RFC 6238, the way a phone authenticator app does.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { startTestApp, TEST_TOTP_SECRET } from './testApp.js';
import { startSession, SESSION_COOKIE } from './session.js';
import { checkPassword, hashPassword } from './passwords.js';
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
function codeNow(secret, time = Date.now()) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(time / 30_000)));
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
const cookieFrom = (res) => res.headers.get('set-cookie')?.split(';')[0];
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
  for (const role of ['moderator', 'admin']) {
    for (const mfaPassed of [false, undefined, 'yes', 1]) {
      const extra = { moderator: 'queue:read', admin: 'audit:read' }[role];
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

  const confirmed = await post('/api/mfa/enrol/confirm', mod.cookie, { code: codeNow(secret) });
  assert.equal(confirmed.status, 200);
  assert.equal(confirmed.body.codes.length, 8);
  const cookie = cookieFrom(confirmed);
  assert.notEqual(cookie, mod.cookie);
  assert.equal((await t.call('/api/me', { cookie: mod.cookie })).status, 401);
  assert.equal((await userRow(mod.id)).mfa_enabled, true);
  // The right code was typed in this session, so it can moderate straight away.
  assert.equal(await canModerate(cookie), 200);
  const info = await me(cookie);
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

  const verified = await post('/api/mfa/verify', login, { code: codeNow(TEST_TOTP_SECRET) });
  assert.equal(verified.status, 204);
  const cookie = cookieFrom(verified);
  assert.notEqual(cookie, login);
  assert.equal((await t.call('/api/me', { cookie: login })).status, 401);
  assert.equal((await me(cookie)).mfaPending, false);
  assert.equal(await canModerate(cookie), 200);
});

test('a code proves only this session: another login still has to pass its own step', async () => {
  const mod = await t.makeUser('moderator');
  const laptop = await newLogin(mod.id);
  const phone = await newLogin(mod.id);
  const code = codeNow(TEST_TOTP_SECRET);
  const results = await Promise.all([laptop, phone].map((cookie) => post('/api/mfa/verify', cookie, { code })));
  assert.deepEqual(results.map((result) => result.status).sort(), [204, 401]);
  const winner = results.findIndex((result) => result.status === 204);
  assert.equal(await canModerate(cookieFrom(results[winner])), 200);
  assert.equal(await canModerate([laptop, phone][1 - winner]), 403);
});

test('any user may turn MFA on, and then their logins are gated too', async () => {
  const sipper = await t.makeUser('sipper');
  assert.equal((await me(sipper.cookie)).mfaRequired, false);
  const { body: { secret } } = await post('/api/mfa/enrol', sipper.cookie);
  const time = Date.now();
  assert.equal((await post('/api/mfa/enrol/confirm', sipper.cookie, { code: codeNow(secret, time - 30_000) })).status, 200);

  const login = await newLogin(sipper.id);
  assert.equal(await canReact(login), 403);
  const verified = await post('/api/mfa/verify', login, { code: codeNow(secret, time) });
  assert.equal(verified.status, 204);
  assert.equal(await canReact(cookieFrom(verified)), 200);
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

test('recovery codes are issued after fresh TOTP, stored as hashes and consumed once', async () => {
  await t.db.exec('DELETE FROM rate_limits');
  const mod = await t.makeUser('moderator');
  const path = '/api/mfa/recovery-codes';
  assert.equal((await post(path, mod.cookie)).status, 403);
  const code = codeNow(TEST_TOTP_SECRET);
  const issued = await t.call(path, { method: 'POST', cookie: mod.cookie, headers: { 'X-MFA-Code': code } });
  assert.equal(issued.status, 200);
  assert.equal(issued.body.codes.length, 8);
  assert.equal(new Set(issued.body.codes).size, 8);

  const { rows } = await t.db.query('SELECT code_hash FROM recovery_codes WHERE user_id = $1 ORDER BY id', [mod.id]);
  assert.equal(rows.length, 8);
  for (const [index, row] of rows.entries()) {
    assert.match(row.code_hash, /^[a-f0-9]{12}:\$2[aby]\$12\$/);
    assert.ok(!row.code_hash.includes(issued.body.codes[index]));
  }
  assert.ok(await checkPassword(issued.body.codes[0], rows[0].code_hash.split(':')[1]));
  const recovery = issued.body.codes[0];
  const cookies = await Promise.all([newLogin(mod.id), newLogin(mod.id)]);
  const attempts = await Promise.all(cookies.map((cookie) => post('/api/mfa/verify', cookie, { code: recovery })));
  assert.deepEqual(attempts.map((result) => result.status).sort(), [204, 401]);
  const signedIn = cookieFrom(attempts.find((result) => result.status === 204));
  assert.equal(await canModerate(signedIn), 200);
  assert.equal((await t.call(path, { method: 'POST', cookie: signedIn, headers: { 'X-MFA-Code': recovery } })).status, 403);
});

test('live HTTP rehearsal: admin password, enrolment, logout, TOTP login, lost-device recovery and replay', async () => {
  const password = randomBytes(24).toString('hex');
  const username = 'demo_rehearsal';
  await t.db.query("INSERT INTO users(handle,role,password_hash) VALUES ($1,'admin',$2)",
    [username, await hashPassword(password)]);
  async function login() {
    const result = await post('/api/auth/admin/login', undefined, { username, password });
    assert.equal(result.status, 204);
    return cookieFrom(result);
  }
  const audit = async (cookie) => (await t.call('/api/admin/audit', { cookie })).status;
  const verify = (cookie, code) => post('/api/mfa/verify', cookie, { code });
  const first = await login();
  assert.equal(await audit(first), 403);
  const setup = await post('/api/mfa/enrol', first);
  assert.equal(setup.status, 200);
  const secret = setup.body.secret;
  const confirmed = await post('/api/mfa/enrol/confirm', first, { code: codeNow(secret, Date.now() - 30_000) });
  assert.equal(confirmed.status, 200);
  assert.equal(await audit(first), 401);
  const enrolled = cookieFrom(confirmed);
  assert.equal(await audit(enrolled), 200);
  assert.equal((await post('/api/auth/logout', enrolled)).status, 204);
  const pending = await login();
  assert.equal(await audit(pending), 403);
  const verified = await verify(pending, codeNow(secret, Date.now()));
  assert.equal(verified.status, 204);
  const oldDevice = cookieFrom(verified);
  assert.equal(await audit(oldDevice), 200);
  const lostPhone = await login();
  const recovery = confirmed.body.codes[0];
  const recovered = await verify(lostPhone, recovery);
  assert.equal(recovered.status, 204);
  assert.equal(await audit(cookieFrom(recovered)), 200);
  assert.equal(await audit(lostPhone), 401);
  assert.equal(await audit(oldDevice), 401);
  const replay = await login();
  assert.equal((await verify(replay, recovery)).status, 401);
  assert.equal(await audit(replay), 403);
});
