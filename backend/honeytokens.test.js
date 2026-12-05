// Tests for the honeytokens (backend/honeytokens.js, Moaaz): the fake Admin, the fake cup and the decoy
// paths. Real app on an in-memory PGlite: never ./.pglite or Neon. Every request in these tests comes
// from 127.0.0.1, so the IP block is cleared before each test.
import { test, before, after, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { startTestApp, TEST_TOTP_SECRET } from './testApp.js';
import { hashToken, startSession, SESSION_COOKIE } from './session.js';
import { encrypt } from './crypto.js';
import { hashPassword } from './passwords.js';
import { honeyConfig, isHoneyAdmin, DECOY_PATHS } from './honeytokens.js';
import { logAudit, logTrap, TRAP_ACTIONS } from './audit.js';

let t;
let fakeAdmin;
let fakeCup;
let realCup;
const FAKE_PASSWORD = 'password1234'; // a common one, like the real plant script picks

before(async () => {
  t = await startTestApp();
  // What `npm run honeytokens -- plant` creates.
  ({ rows: [{ id: fakeAdmin }] } = await t.db.query(
    `INSERT INTO users (handle, role, password_hash) VALUES ('it_backup', 'admin', $1) RETURNING id`,
    [await hashPassword(FAKE_PASSWORD)],
  ));
  ({ rows: [{ id: fakeCup }] } = await t.db.query(
    `INSERT INTO posts (content_enc, author_tag, author_handle, status) VALUES ($1, $2, 'tea_0a1b2c3d4e', 'served') RETURNING id`,
    [encrypt('bait'), randomBytes(32).toString('hex')],
  ));
  await t.db.query(`UPDATE posts SET status = 'drained' WHERE id = $1`, [fakeCup]);
  ({ rows: [{ id: realCup }] } = await t.db.query(`SELECT id FROM posts WHERE status = 'served' ORDER BY id LIMIT 1`));
});
after(async () => {
  delete process.env.HONEYTOKENS;
  await t.stop();
});
beforeEach(async () => {
  process.env.HONEYTOKENS = JSON.stringify({ admin: 'it_backup', cups: [fakeCup] });
  await t.db.exec('DELETE FROM rate_limits');
});

// Captures the JSON log lines written while a test runs.
let lines;
const real = { error: console.error, warn: console.warn };
beforeEach(() => {
  lines = [];
  console.error = (line) => lines.push(JSON.parse(line));
  console.warn = (line) => lines.push(JSON.parse(line));
});
afterEach(() => Object.assign(console, real));

const alarms = async (action) =>
  (await t.db.query('SELECT actor_id, target, request_id FROM audit_log WHERE action = $1 ORDER BY id', [action])).rows;
const login = (username, password) => t.call('/api/auth/admin/login', { method: 'POST', body: { username, password } });

test('HONEYTOKENS is read safely: a broken value turns honeytokens off instead of breaking the site', () => {
  assert.deepEqual([...honeyConfig({ HONEYTOKENS: '{"admin":"IT_Backup","cups":[7]}' }).admins], ['it_backup']);
  assert.equal(honeyConfig({ HONEYTOKENS: '' }).admins.size, 0);
  for (const broken of ['not json', '{"admin":"bad name!"}', '{"cups":["7"]}', '{"cups":[-1]}']) {
    const config = honeyConfig({ HONEYTOKENS: broken });
    assert.equal(config.admins.size + config.cups.size, 0, broken);
  }
  assert.equal(isHoneyAdmin(' IT_BACKUP '), true);
  assert.equal(isHoneyAdmin('admin'), false);
});

test('logging in as the fake Admin, even with the right password: same 401 as any failure, an alarm, and the IP is blocked', async () => {
  const wrong = await login('nobody_here', 'some wrong password');
  const res = await login('it_backup', FAKE_PASSWORD);
  assert.equal(res.status, 401);
  assert.deepEqual(Object.keys(res.body).sort(), ['error', 'requestId']);
  assert.equal(res.body.error, wrong.body.error, 'the attacker cannot tell the trap from a normal failure');
  assert.equal(res.headers.get('set-cookie'), null, 'no session');

  const rows = await alarms('honeytoken.admin-login');
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0], { actor_id: null, target: `user:${fakeAdmin}`, request_id: res.body.requestId });

  const log = lines.find((l) => l.event === 'security.honeytoken');
  assert.equal(log.level, 'error');
  assert.equal(log.kind, 'admin-login');
  assert.doesNotMatch(JSON.stringify(lines), new RegExp(FAKE_PASSWORD), 'the password is never logged');
  assert.doesNotMatch(JSON.stringify(lines), /127\.0\.0\.1/, 'the raw IP is never logged');

  // Blocked from the whole API for now, health check aside.
  assert.equal((await t.call('/api/posts')).status, 403);
  assert.equal((await login('it_backup', FAKE_PASSWORD)).status, 403);
  assert.equal((await t.call('/api/health')).status, 200);
  assert.equal((await alarms('honeytoken.admin-login')).length, 1, 'a blocked attacker cannot flood the audit log');
});

test('asking for the fake cup by id trips the alarm, and records which account did it', async () => {
  const student = await t.makeUser('spiller');
  const res = await t.call(`/api/cups/${fakeCup}/report`, { method: 'POST', cookie: student.cookie, body: {} });
  assert.equal(res.status, 404, 'answered like a cup that does not exist');
  const rows = await alarms('honeytoken.cup');
  assert.equal(rows.at(-1).actor_id, student.id, 'a real account touching the trap is a stolen account');
  assert.equal(rows.at(-1).target, `cup:${fakeCup}`);
  assert.equal((await t.call('/api/posts', { cookie: student.cookie })).status, 403);
});

test('the fake cup trips without logging in too, and never shows in the feed', async () => {
  const before = (await alarms('honeytoken.cup')).length;
  const feed = await t.call('/api/posts');
  assert.ok(!JSON.stringify(feed.body).includes(`"id":${fakeCup},`), 'not in the feed');
  assert.equal((await t.call(`/api/cups/${fakeCup}/reactions`, { method: 'POST', body: { kind: 'hot' } })).status, 404);
  const rows = await alarms('honeytoken.cup');
  assert.equal(rows.length, before + 1);
  assert.equal(rows.at(-1).actor_id, null);
});

test('decoy paths answer 404 and log a warning, but never block (a shared campus IP must not be locked out)', async () => {
  for (const path of DECOY_PATHS) {
    const res = await t.call(`/api${path}`);
    assert.equal(res.status, 404, path);
  }
  assert.equal((await t.call('/api/DEBUG/')).status, 404, 'case and trailing slash do not dodge it');
  assert.equal(lines.filter((l) => l.event === 'security.decoy-path').length, DECOY_PATHS.length + 1);
  assert.equal((await t.call('/api/posts')).status, 200, 'not blocked');
});

test('real cups and real Admins are not affected', async () => {
  const student = await t.makeUser('spiller');
  const res = await t.call(`/api/cups/${realCup}/reactions`, { method: 'POST', cookie: student.cookie, body: { kind: 'hot' } });
  assert.notEqual(res.status, 403);
  assert.notEqual(res.status, 404);
  assert.equal((await login('nobody_here', 'some wrong password')).status, 401);
  assert.equal((await t.call('/api/posts')).status, 200, 'a normal failed login does not block');
  assert.equal(lines.filter((l) => l.event === 'security.honeytoken').length, 0);
});

test('with HONEYTOKENS unset, the fake ones are just data and nothing is blocked', async () => {
  process.env.HONEYTOKENS = '';
  assert.equal((await login('it_backup', 'wrong password here')).status, 401);
  assert.equal((await t.call('/api/posts')).status, 200);
  assert.equal(lines.filter((l) => l.event === 'security.honeytoken').length, 0);
});

test('the Admin account list never shows the fake Admin', async () => {
  // A real Admin signs in with a password, so makeUser() can't make one (same as backend/admin.test.js).
  const { rows: [real] } = await t.db.query(
    `INSERT INTO users (handle, role, password_hash, totp_secret_enc, mfa_enabled)
     VALUES ('real_admin', 'admin', 'not-a-real-bcrypt-hash', $1, true) RETURNING id`,
    [encrypt(TEST_TOTP_SECRET)],
  );
  const token = await startSession(real.id);
  await t.db.query(`UPDATE sessions SET mfa_at = now() - interval '1 hour' WHERE token_hash = $1`, [hashToken(token)]);
  const res = await t.call('/api/admin/users', { cookie: `${SESSION_COOKIE}=${token}` });
  assert.equal(res.status, 200);
  assert.ok(res.body.length > 0);
  assert.ok(res.body.some((u) => u.handle === 'real_admin'), 'real Admins are still listed');
  assert.ok(!res.body.some((u) => u.handle === 'it_backup'));
});

test('alarm rows: only the honeytoken actions, the right target kind, and logAudit cannot write them', async () => {
  const db = { query: async () => ({ rows: [] }), transaction: async () => assert.fail('nothing may be written') };
  assert.deepEqual(Object.keys(TRAP_ACTIONS).sort(), ['honeytoken.admin-login', 'honeytoken.cup']);
  await assert.rejects(logTrap({ action: 'cup.drain', target: 'cup:1' }, db), TypeError);
  await assert.rejects(logTrap({ action: 'honeytoken.cup', target: 'user:1' }, db), /needs a cup target/);
  await assert.rejects(logTrap({ action: 'honeytoken.cup', target: 'cup:1', actorId: 0 }, db), TypeError);
  await assert.rejects(logTrap({ action: 'honeytoken.cup', target: 'cup:1', requestId: 'x\n{"fake":1}' }, db), TypeError);
  await assert.rejects(logAudit({ actorId: 1, action: 'honeytoken.cup', target: 'cup:1' }, db), TypeError);
});
