// Tests for the permission matrix (WP 1.2). ASVS-AC-01, AC-03.
//
// EXPECTED below is a second, hand-written copy of the matrix in docs/permissions.md. If someone changes
// backend/permissions.js without changing the agreed table, these tests fail.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { requestId } from './log.js';
import {
  ROLES, PERMISSIONS, ALL_PERMISSIONS, MFA_ROLES, ROLE_CHANGES, can, canChange, canChangeRole, needsMfa, requirePerm,
} from './permissions.js';

const EXPECTED = {
  'cups:read':             ['sipper', 'spiller', 'witness', 'verifier', 'moderator', 'admin'],
  'cups:react':            ['sipper', 'spiller', 'witness', 'verifier', 'moderator', 'admin'],
  'cups:report':           ['sipper', 'spiller', 'witness', 'verifier', 'moderator', 'admin'],
  'cups:create':           ['spiller'],
  'cups:edit-own':         ['spiller'],
  'cups:delete-own':       ['spiller'],
  'reactions:witness':     ['witness'],
  'cups:verdict':          ['verifier'],
  'queue:read':            ['moderator'],
  'stats:read':            ['moderator', 'admin'],
  'cups:moderate':         ['moderator'],
  'reports:resolve':       ['moderator'],
  'users:promote-witness': ['moderator', 'admin'],
  'users:grant-posting': ['moderator'],
  'users:revoke-posting': ['moderator'],
  'users:manage':          ['admin'],
  'audit:read':            ['admin'],
  'settings:manage':       ['admin'],
  'data:inspect':          ['admin'],
};

test('the six roles are exactly the ones the database allows', () => {
  assert.deepEqual([...ROLES], ['sipper', 'spiller', 'witness', 'verifier', 'moderator', 'admin']);
  assert.deepEqual(Object.keys(PERMISSIONS).sort(), [...ROLES].sort());
});

test('every role x permission matches the agreed matrix', () => {
  assert.deepEqual([...ALL_PERMISSIONS].sort(), Object.keys(EXPECTED).sort(), 'no extra or missing permissions');
  for (const [perm, roles] of Object.entries(EXPECTED)) {
    for (const role of ROLES) {
      assert.equal(can(role, perm), roles.includes(role), `${role} / ${perm}`);
    }
  }
});

test('no role can unmask a poster, under any name', () => {
  for (const role of ROLES) {
    assert.equal(can(role, 'author:unmask'), false);
    for (const perm of PERMISSIONS[role]) assert.doesNotMatch(perm, /unmask|author|identity/i);
  }
});

test('each role adds one group on top of the Sipper base, and none contains another', () => {
  for (const role of ROLES) {
    for (const perm of PERMISSIONS.sipper) assert.ok(can(role, perm), `${role} keeps base ${perm}`);
  }
  for (const a of ROLES.filter((r) => r !== 'sipper')) {
    for (const b of ROLES.filter((r) => r !== 'sipper' && r !== a)) {
      const extra = PERMISSIONS[a].filter((p) => !PERMISSIONS.sipper.includes(p));
      assert.ok(extra.some((p) => !can(b, p)), `${b} must not have every power of ${a}`);
    }
  }
});

test('unknown roles, unknown permissions and inherited property names are refused', () => {
  assert.equal(can('superuser', 'cups:read'), false);
  assert.equal(can(undefined, 'cups:read'), false);
  assert.equal(can('ADMIN', 'users:manage'), false); // role names are exact
  assert.equal(can('admin', 'cups:fly'), false);
  for (const name of ['__proto__', 'constructor', 'toString', 'hasOwnProperty']) {
    assert.equal(can(name, 'cups:read'), false, name);
    assert.equal(can('admin', name), false, name);
  }
});

test('the matrix cannot be changed at run time', () => {
  assert.throws(() => { PERMISSIONS.sipper.push('users:manage'); }, TypeError);
  assert.throws(() => { PERMISSIONS.hacker = ['users:manage']; }, TypeError);
  assert.equal(can('sipper', 'users:manage'), false);
});

test('MFA is required for Verifier, Moderator and Admin only', () => {
  assert.deepEqual([...MFA_ROLES].sort(), ['admin', 'moderator', 'verifier']);
  assert.equal(needsMfa('sipper'), false);
  assert.equal(needsMfa('admin'), true);
});

test('only the allowed cup status changes pass', () => {
  assert.equal(canChange('moderator', 'cups:moderate', 'brewing', 'served'), false);
  assert.equal(canChange('moderator', 'cups:moderate', 'brewing', 'drained'), false);
  assert.ok(canChange('moderator', 'cups:moderate', 'served', 'drained'));
  assert.equal(canChange('moderator', 'cups:moderate', 'drained', 'served'), false, 'a drained cup stays drained');
  assert.equal(canChange('moderator', 'cups:moderate', 'served', 'brewing'), false);
  assert.equal(canChange('admin', 'cups:moderate', 'brewing', 'served'), false, 'admin does not moderate');
  assert.equal(canChange('moderator', 'cups:read', 'brewing', 'served'), false, 'a permission without status rules changes nothing');
});

test('verdicts only on served cups, only by Verifiers', () => {
  assert.ok(canChange('verifier', 'cups:verdict', 'served', 'served'));
  assert.equal(canChange('verifier', 'cups:verdict', 'brewing', 'brewing'), false);
  assert.equal(canChange('verifier', 'cups:verdict', 'drained', 'drained'), false);
  assert.equal(canChange('moderator', 'cups:verdict', 'served', 'served'), false);
});

test('a Spiller can edit an own cup only while it is brewing', () => {
  assert.ok(canChange('spiller', 'cups:edit-own', 'brewing', 'brewing'));
  assert.equal(canChange('spiller', 'cups:edit-own', 'served', 'served'), false, 'no edits after a Moderator served it');
  assert.equal(canChange('spiller', 'cups:edit-own', 'served', 'brewing'), false);
  assert.equal(canChange('spiller', 'cups:edit-own', 'drained', 'drained'), false);
});

test('a Moderator can only promote a Sipper to Witness, never demote or reach other roles', () => {
  assert.ok(canChangeRole('moderator', 'users:promote-witness', 'sipper', 'witness'));
  for (const from of ROLES.filter((r) => r !== 'sipper')) {
    assert.equal(canChangeRole('moderator', 'users:promote-witness', from, 'witness'), false, `${from} -> witness`);
  }
  for (const to of ROLES.filter((r) => r !== 'witness')) {
    assert.equal(canChangeRole('moderator', 'users:promote-witness', 'sipper', to), false, `sipper -> ${to}`);
  }
  assert.equal(canChangeRole('moderator', 'users:manage', 'sipper', 'spiller'), false, 'moderator lacks users:manage');
});

test('an Admin can move students between student roles, but nobody becomes or stops being Admin', () => {
  assert.ok(canChangeRole('admin', 'users:manage', 'sipper', 'spiller'));
  assert.ok(canChangeRole('admin', 'users:manage', 'verifier', 'sipper'));
  for (const role of ROLES) {
    assert.equal(canChangeRole('admin', 'users:manage', role, 'admin'), false, `${role} -> admin`);
    assert.equal(canChangeRole('admin', 'users:manage', 'admin', role), false, `admin -> ${role}`);
    assert.equal(canChangeRole('admin', 'users:manage', role, role), false, `${role} -> ${role} is not a change`);
  }
  for (const pairs of Object.values(ROLE_CHANGES)) {
    assert.ok(pairs.every(([f, t]) => f !== 'admin' && t !== 'admin'), 'admin never appears in ROLE_CHANGES');
  }
});

test('requirePerm with a status change but no way to read the status fails at start-up', () => {
  assert.throws(() => requirePerm('cups:moderate', { to: 'served' }), /statusOf/);
});

test('requirePerm for promote-witness without a way to read roles fails at start-up', () => {
  assert.throws(() => requirePerm('users:promote-witness'), /roleOf/);
  assert.throws(() => requirePerm('users:manage', { roleOf: async () => 'sipper' }), /newRoleOf/);
  assert.doesNotThrow(() => requirePerm('users:manage'), 'disabling an account is not a role change');
});

// ---- requirePerm over real HTTP --------------------------------------------------------------
// A small test app. The X-Test-Role header stands in for the session middleware (WP 2.1), which
// will set req.user from the session cookie. Nothing like this header exists in the real app.

const cupStatus = { 1: 'brewing', 2: 'served', 3: 'drained' };
const statusOf = async (req) => cupStatus[req.params.id];
const userRole = { 1: 'sipper', 2: 'verifier', 3: 'admin' };
const roleOf = async (req) => userRole[req.params.id];
const newRoleOf = (req) => req.get('X-Test-New-Role'); // stands in for req.valid.body.role

let server;
let base;

before(async () => {
  const app = express();
  app.use(requestId);
  app.use((req, res, next) => {
    const role = req.get('X-Test-Role');
    if (role) req.user = { role, mfaPassed: true }; // as if the TOTP step was passed (WP 3.1)
    next();
  });
  const ok = (req, res) => res.json({ ok: true });
  app.get('/feed', requirePerm('cups:read'), ok);
  app.get('/audit', requirePerm('audit:read'), ok);
  app.get('/typo', requirePerm('audit:raed'), ok); // a misspelt permission name
  app.post('/cups/:id/drain', requirePerm('cups:moderate', { to: 'drained', statusOf }), ok);
  app.post('/cups/:id/verdict', requirePerm('cups:verdict', { to: 'served', statusOf }), ok);
  app.post('/cups/:id/edit', requirePerm('cups:edit-own', { to: 'brewing', statusOf }), ok);
  app.post('/users/:id/witness', requirePerm('users:promote-witness', { roleOf, newRoleOf }), ok);
  app.post('/users/:id/role', requirePerm('users:manage', { roleOf, newRoleOf }), ok);

  server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => new Promise((resolve) => server.close(resolve)));

async function call(method, path, role, newRole) {
  const headers = {};
  if (role) headers['X-Test-Role'] = role;
  if (newRole) headers['X-Test-New-Role'] = newRole;
  const res = await fetch(base + path, { method, headers });
  return { status: res.status, body: await res.json(), id: res.headers.get('x-request-id') };
}

test('not logged in gets 401 with only { error, requestId }', async (t) => {
  t.mock.method(console, 'warn', () => {});
  const { status, body, id } = await call('GET', '/feed');
  assert.equal(status, 401);
  assert.deepEqual(body, { error: 'Please log in', requestId: id });
});

test('every role reaches a route only if the matrix allows it', async (t) => {
  t.mock.method(console, 'warn', () => {});
  for (const role of ROLES) {
    assert.equal((await call('GET', '/feed', role)).status, 200, `${role} reads`);
    const audit = await call('GET', '/audit', role);
    assert.equal(audit.status, role === 'admin' ? 200 : 403, `${role} audit`);
    if (audit.status === 403) assert.deepEqual(audit.body, { error: 'Not allowed', requestId: audit.id });
  }
  assert.equal((await call('GET', '/audit', 'superuser')).status, 403, 'unknown role');
  assert.equal((await call('GET', '/audit', '__proto__')).status, 403, 'inherited property name');
});

test('an unknown permission name is refused with 403, even for Admin', async (t) => {
  t.mock.method(console, 'warn', () => {});
  assert.equal((await call('GET', '/typo', 'admin')).status, 403);
});

test('status changes are checked against the stored status, not the request', async (t) => {
  t.mock.method(console, 'warn', () => {});
  assert.equal((await call('POST', '/cups/2/drain', 'moderator')).status, 200, 'served -> drained');
  assert.equal((await call('POST', '/cups/1/drain', 'moderator')).status, 403, 'legacy drafts stay private');
  assert.equal((await call('POST', '/cups/2/drain', 'admin')).status, 403, 'admin cannot moderate');
  assert.equal((await call('POST', '/cups/99/drain', 'moderator')).status, 404, 'no such cup');
  assert.equal((await call('POST', '/cups/2/verdict', 'verifier')).status, 200, 'verdict on served');
  assert.equal((await call('POST', '/cups/1/verdict', 'verifier')).status, 403, 'verdict on brewing');
  assert.equal((await call('POST', '/cups/1/edit', 'spiller')).status, 200, 'edit while brewing');
  assert.equal((await call('POST', '/cups/2/edit', 'spiller')).status, 403, 'edit after served');
});

test('role changes are checked against the stored role, not the request', async (t) => {
  t.mock.method(console, 'warn', () => {});
  assert.equal((await call('POST', '/users/1/witness', 'moderator', 'witness')).status, 200, 'sipper -> witness');
  assert.equal((await call('POST', '/users/2/witness', 'moderator', 'witness')).status, 403, 'verifier -> witness is a demotion');
  assert.equal((await call('POST', '/users/3/witness', 'moderator', 'witness')).status, 403, 'admin -> witness');
  assert.equal((await call('POST', '/users/1/witness', 'moderator', 'moderator')).status, 403, 'sipper -> moderator');
  assert.equal((await call('POST', '/users/99/witness', 'moderator', 'witness')).status, 404, 'no such user');
  assert.equal((await call('POST', '/users/1/role', 'admin', 'spiller')).status, 200, 'admin: sipper -> spiller');
  assert.equal((await call('POST', '/users/1/role', 'admin', 'admin')).status, 403, 'nobody is made admin');
  assert.equal((await call('POST', '/users/1/role', 'moderator', 'spiller')).status, 403, 'moderator lacks users:manage');
});

test('a refusal is logged with role and reason, never with who the user is', async (t) => {
  const logged = [];
  t.mock.method(console, 'warn', (line) => logged.push(JSON.parse(line)));
  await call('GET', '/audit', 'spiller');
  const entry = logged.find((e) => e.event === 'authz.denied');
  assert.ok(entry);
  assert.equal(entry.role, 'spiller');
  assert.equal(entry.perm, 'audit:read');
  assert.equal(entry.reason, 'role-lacks-permission');
  assert.equal(entry.status, 403);
  assert.equal(entry.userId, undefined);
});
