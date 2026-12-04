// Tests for the Admin console and the audit log (WP 2.4). ASVS-AC-01, AC-03, SESS-04, LOG-01.
// Real app on an in-memory PGlite (backend/testApp.js): never ./.pglite or Neon.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestApp, testTotp, TEST_TOTP_SECRET } from './testApp.js';
import { hashToken, startSession, SESSION_COOKIE } from './session.js';
import { encrypt } from './crypto.js';

let t;
let admin, moderator, spiller, sipper;

// The Admin signs in with a password, never Google, so makeUser() can't create one (the database's
// one_way_to_sign_in rule refuses it). Insert the row the seed would, with MFA on, then start a session
// that has passed the TOTP step (WP 3.1).
async function makeAdmin(handle = 'test_admin') {
  const { rows: [user] } = await t.db.query(
    `INSERT INTO users (handle, role, password_hash, totp_secret_enc, mfa_enabled)
     VALUES ($2, 'admin', 'not-a-real-bcrypt-hash', $1, true) RETURNING id`,
    [encrypt(TEST_TOTP_SECRET), handle],
  );
  const token = await startSession(user.id);
  await t.db.query(`UPDATE sessions SET mfa_at = now() - interval '1 hour' WHERE token_hash = $1`, [hashToken(token)]);
  return { id: user.id, cookie: `${SESSION_COOKIE}=${token}` };
}

before(async () => {
  t = await startTestApp();
  admin = await makeAdmin();
  [moderator, spiller, sipper] = await Promise.all(['moderator', 'spiller', 'sipper'].map((role) => t.makeUser(role)));
});
after(() => t.stop());

const post = (path, cookie, body = undefined, code = undefined) =>
  t.call(path, { method: 'POST', cookie, body, headers: code ? { 'X-MFA-Code': code } : {} });
const roleOf = async (id) => (await t.db.query('SELECT role FROM users WHERE id = $1', [id])).rows[0].role;
const handleOf = async (id) => (await t.db.query('SELECT handle FROM users WHERE id = $1', [id])).rows[0].handle;
const auditFor = async (target) =>
  (await t.db.query('SELECT actor_id, action, request_id FROM audit_log WHERE target = $1 ORDER BY id', [target])).rows;
const signedIn = async (user) => (await t.call('/api/me', { cookie: user.cookie })).status === 200;
// A fresh step-up code for this user. Each TOTP time step is accepted once (replay protection), so a
// test that steps up twice in the same 30 seconds clears the last used step first.
async function fresh(user) {
  await t.db.query('UPDATE users SET last_totp_step = NULL WHERE id = $1', [user.id]);
  return testTotp();
}

// ---------- who may use the admin routes ----------

test('only the Admin can use the admin routes: other roles get 403, nobody logged in gets 401', async () => {
  const target = await t.makeUser('sipper');
  const routes = [
    ['GET', '/api/admin/users'],
    ['POST', `/api/users/${target.id}/role`, { role: 'spiller' }],
    ['POST', `/api/admin/users/${target.id}/disable`],
    ['GET', '/api/admin/audit'],
  ];
  for (const [method, path, body] of routes) {
    assert.equal((await t.call(path, { method, body })).status, 401, `${method} ${path} without a session`);
    for (const user of [moderator, spiller, sipper]) {
      assert.equal((await t.call(path, { method, body, cookie: user.cookie })).status, 403, `${method} ${path}`);
    }
  }
  assert.equal(await roleOf(target.id), 'sipper');
  assert.ok(await signedIn(target));
  assert.deepEqual(await auditFor(`user:${target.id}`), []);
});

test('DONE WHEN: a Moderator trying to make someone Admin gets 403, and nothing changes', async () => {
  const target = await t.makeUser('sipper');
  const res = await post(`/api/users/${target.id}/role`, moderator.cookie, { role: 'admin' });
  assert.equal(res.status, 403);
  assert.equal(await roleOf(target.id), 'sipper');
  assert.deepEqual(await auditFor(`user:${target.id}`), []);
});

// ---------- user list ----------

test('the user list shows handle, role, MFA and status, and no personal data', async () => {
  const res = await t.call('/api/admin/users', { cookie: admin.cookie });
  assert.equal(res.status, 200);
  const mod = res.body.find((u) => u.id === moderator.id);
  assert.deepEqual(Object.keys(mod).sort(), ['disabled', 'handle', 'id', 'mfaEnabled', 'role', 'signIn']);
  assert.equal(mod.role, 'moderator');
  assert.equal(mod.signIn, 'google');
  assert.equal(res.body.find((u) => u.id === admin.id).signIn, 'password');
  assert.doesNotMatch(JSON.stringify(res.body), /email|google_sub|birth|student|faculty|gender|hash|session|totp/i);
});

// ---------- role changes ----------

test('the Admin changes a role: it is saved, the user is signed out, and it is in the audit log', async () => {
  const target = await t.makeUser('sipper');
  const path = `/api/users/${target.id}/role`;
  assert.equal((await post(path, admin.cookie, { role: 'spiller' })).status, 403, 'step-up required');
  const res = await post(path, admin.cookie, { role: 'spiller' }, testTotp());
  assert.equal(res.status, 204);
  assert.equal(await roleOf(target.id), 'spiller');
  assert.equal(await signedIn(target), false, 'old session ended, so the next one has the new role (ASVS-SESS-04)');

  const rows = await auditFor(`user:${target.id}`);
  assert.deepEqual(rows.map((r) => [r.actor_id, r.action]), [[admin.id, 'role.changed.spiller']]);
  assert.equal(rows[0].request_id, res.headers.get('x-request-id'), 'the row links to the server log line');
});

test('refused role changes: make Admin, change the Admin, same role, bad body, no such user', async () => {
  const target = await t.makeUser('moderator');
  const cases = [
    [`/api/users/${target.id}/role`, { role: 'admin' }, 403],
    [`/api/users/${admin.id}/role`, { role: 'sipper' }, 403],
    [`/api/users/${target.id}/role`, { role: 'moderator' }, 403],
    [`/api/users/${target.id}/role`, { role: 'unmask' }, 403],
    [`/api/users/${target.id}/role`, { role: 'spiller', disabled: false }, 403],
    ['/api/users/999999/role', { role: 'spiller' }, 404],
  ];
  for (const [path, body, status] of cases) {
    assert.equal((await post(path, admin.cookie, body)).status, status, `${path} ${JSON.stringify(body)}`);
  }
  assert.equal(await roleOf(target.id), 'moderator');
  assert.equal(await roleOf(admin.id), 'admin');
  assert.deepEqual(await auditFor(`user:${target.id}`), []);
});

// ---------- disabling ----------

test('the Admin disables an account: signed out, can\'t be changed, recorded once', async () => {
  const target = await t.makeUser('spiller');
  assert.equal((await post(`/api/admin/users/${target.id}/disable`, admin.cookie, undefined, await fresh(admin))).status, 204);
  assert.equal(await signedIn(target), false);
  assert.equal((await t.db.query('SELECT disabled FROM users WHERE id = $1', [target.id])).rows[0].disabled, true);

  assert.equal((await post(`/api/admin/users/${target.id}/disable`, admin.cookie, undefined, await fresh(admin))).status, 204, 'twice is fine');
  assert.equal((await post(`/api/users/${target.id}/role`, admin.cookie, { role: 'sipper' }, await fresh(admin))).status, 404);
  assert.deepEqual((await auditFor(`user:${target.id}`)).map((r) => [r.actor_id, r.action]), [[admin.id, 'user.disabled']]);
});

test('disabling needs a fresh authenticator code: none, a bad one or a reused one is 403 and changes nothing', async () => {
  const target = await t.makeUser('spiller');
  const path = `/api/admin/users/${target.id}/disable`;
  assert.equal((await post('/api/mfa/lock', admin.cookie)).status, 204, 'end the grace window from earlier codes');
  assert.equal((await post(path, admin.cookie)).status, 403, 'no code');
  assert.equal((await post(path, admin.cookie, undefined, '000000')).status, 403, 'wrong code');
  const code = await fresh(admin);
  await t.db.query('UPDATE users SET last_totp_step = $2 WHERE id = $1', [admin.id, Math.floor(Date.now() / 30_000)]);
  assert.equal((await post(path, admin.cookie, undefined, code)).status, 403, 'a code already used');
  assert.equal((await t.db.query('SELECT disabled FROM users WHERE id = $1', [target.id])).rows[0].disabled, false);
  assert.ok(await signedIn(target));
  assert.deepEqual(await auditFor(`user:${target.id}`), []);
});

test('an Admin can\'t be disabled, and an unknown id is 404', async () => {
  assert.equal((await post(`/api/admin/users/${admin.id}/disable`, admin.cookie, undefined, await fresh(admin))).status, 403);
  assert.ok(await signedIn(admin));
  assert.equal((await post('/api/admin/users/999999/disable', admin.cookie, undefined, await fresh(admin))).status, 404);
  assert.equal((await post(`/api/admin/users/${admin.id}/disable`, admin.cookie, { force: true })).status, 400);
});

// ---------- cup actions in the audit log ----------

test('Moderator and Verifier actions are recorded with them as the actor; writing or reporting a cup never is', async () => {
  const { body: { id } } = await post('/api/cups', spiller.cookie, { content: 'Audit me, but never my writer.' });
  assert.equal((await post(`/api/cups/${id}/report`, sipper.cookie)).status, 204);
  assert.equal((await post(`/api/cups/${id}/reports/resolve`, moderator.cookie)).status, 204);
  assert.equal((await post(`/api/cups/${id}/drain`, moderator.cookie)).status, 204);

  assert.deepEqual((await auditFor(`cup:${id}`)).map((r) => [r.actor_id, r.action]), [
    [moderator.id, 'reports.resolved'],
    [moderator.id, 'cup.drain'],
  ]);
  // The writer and the reporter appear nowhere in the audit log (CLAUDE.md rules 1 and 8).
  const { rows } = await t.db.query('SELECT 1 FROM audit_log WHERE actor_id = ANY($1)', [[spiller.id, sipper.id]]);
  assert.equal(rows.length, 0);
});

test('a Moderator promoting a Sipper to Witness is recorded', async () => {
  const target = await t.makeUser('sipper');
  assert.equal((await post('/api/users/grant-posting', moderator.cookie, { handle: await handleOf(target.id) }, testTotp())).status, 204);
  assert.deepEqual((await auditFor(`user:${target.id}`)).map((r) => [r.actor_id, r.action]), [[moderator.id, 'role.changed.spiller']]);
});

// ---------- the audit log page ----------

test('the audit page lists newest first with handles, and filters by action or family', async () => {
  const res = await t.call('/api/admin/audit', { cookie: admin.cookie });
  assert.equal(res.status, 200);
  assert.ok(res.body.length >= 5);
  const ids = res.body.map((r) => r.id);
  assert.deepEqual(ids, [...ids].sort((a, b) => b - a), 'newest first');
  assert.deepEqual(Object.keys(res.body[0]).sort(), ['action', 'actor', 'at', 'id', 'requestId', 'target', 'targetHandle']);
  assert.ok(res.body.some((r) => r.action === 'cup.drain' && r.actor === 'test_moderator_1' && r.targetHandle === null));

  const roles = (await t.call('/api/admin/audit?action=role.changed', { cookie: admin.cookie })).body;
  assert.ok(roles.length >= 2 && roles.every((r) => r.action.startsWith('role.changed.') && r.targetHandle));
  const drains = (await t.call('/api/admin/audit?action=cup.drain', { cookie: admin.cookie })).body;
  assert.ok(drains.length >= 1 && drains.every((r) => r.action === 'cup.drain'));
});

test('the audit page pages with before and limit, and refuses bad filters with 400', async () => {
  const first = (await t.call('/api/admin/audit?limit=2', { cookie: admin.cookie })).body;
  assert.equal(first.length, 2);
  const next = (await t.call(`/api/admin/audit?limit=2&before=${first[1].id}`, { cookie: admin.cookie })).body;
  assert.ok(next.every((r) => r.id < first[1].id));

  for (const q of ['action=cup.created', 'action=role.changed.admin', 'action=bogus', "action=x'%20OR%201=1", 'limit=0', 'limit=500', 'before=-1', 'author=1']) {
    assert.equal((await t.call(`/api/admin/audit?${q}`, { cookie: admin.cookie })).status, 400, q);
  }
});

test('audit rows can\'t be changed or deleted, even straight in SQL (WP 1.10 trigger)', async () => {
  await assert.rejects(t.db.query('DELETE FROM audit_log'));
  await assert.rejects(t.db.query(`UPDATE audit_log SET action = 'cup.serve'`));
});

test('resetting student MFA requires step-up, revokes sessions and codes, and records an audit event', async () => {
  const actor = await makeAdmin('reset_admin');
  const target = await t.makeUser('moderator');
  const path = `/api/admin/users/${target.id}/mfa-reset`;
  await t.db.query('INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)', [target.id, hashToken('test fixture')]);
  assert.equal((await post(path, actor.cookie)).status, 403);
  assert.equal((await post(path, moderator.cookie, undefined, testTotp())).status, 403);
  assert.equal((await post(path, actor.cookie, undefined, testTotp())).status, 204);
  assert.equal(await signedIn(target), false);
  const { rows } = await t.db.query(
    'SELECT mfa_enabled, totp_secret_enc, last_totp_step FROM users WHERE id = $1', [target.id],
  );
  assert.deepEqual(rows[0], { mfa_enabled: false, totp_secret_enc: null, last_totp_step: null });
  assert.equal((await t.db.query('SELECT id FROM recovery_codes WHERE user_id = $1', [target.id])).rows.length, 0);
  assert.equal((await auditFor(`user:${target.id}`))[0].action, 'mfa.reset');
});
