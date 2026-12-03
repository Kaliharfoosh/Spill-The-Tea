
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ROLES, ALL_PERMISSIONS, can, requirePerm } from './permissions.js';
import { ROUTES, FORBIDDEN_ROUTES } from '../scripts/attack-routes.js';

// Runs one middleware call and reports what happened: a status code, or 'next' if it let it through.
async function run(perm, opts, role, path = '/test') {
  // mfaPassed: a session that passed the TOTP step (WP 3.1). Without it, MFA roles are refused their
  // extra powers; that rule is tested in backend/mfa-flow.test.js.
  const req = { id: 'rbac-test', method: 'POST', path, user: role ? { role, mfaPassed: true } : undefined };
  let status = 'next';
  const res = {
    status(code) { status = code; return this; },
    json() { return this; },
  };
  await requirePerm(perm, opts)(req, res, () => {});
  return status;
}

// Options for a route row: status and role checks always see a legal "from", so only the role decides.
function optsFor(route) {
  const opts = {};
  if (route.to !== undefined) {
    opts.to = route.to;
    opts.statusOf = async () => route.from;
  }
  if (route.fromRole !== undefined) {
    opts.roleOf = async () => route.fromRole;
    opts.newRoleOf = () => route.toRole;
  }
  return opts;
}

test('every route uses a permission that exists', () => {
  for (const r of ROUTES) assert.ok(ALL_PERMISSIONS.includes(r.perm), `${r.method} ${r.path}: unknown permission ${r.perm}`);
});

test('every permission is covered by at least one route, so the suite tests all of them', () => {
  for (const perm of ALL_PERMISSIONS) {
    assert.ok(ROUTES.some((r) => r.perm === perm), `no route in attack-routes.js uses ${perm}`);
  }
});

test('no unmask permission exists for any role', () => {
  for (const perm of ALL_PERMISSIONS) assert.doesNotMatch(perm, /unmask|author|reporter/i);
  assert.ok(FORBIDDEN_ROUTES.length > 0);
});

for (const route of ROUTES) {
  test(`${route.method} ${route.path} (${route.perm}) matches the matrix for every role`, async () => {
    assert.equal(await run(route.perm, optsFor(route), undefined), 401, 'no session must get 401');
    for (const role of ROLES) {
      const expected = can(role, route.perm) ? 'next' : 403;
      assert.equal(await run(route.perm, optsFor(route), role), expected, `${role} on ${route.method} ${route.path}`);
    }
  });
}

// Moves a role must not make even though it holds the permission.
const refused = [
  ['a Moderator serves a drained cup again', 'moderator', 'cups:moderate', { to: 'served', statusOf: async () => 'drained' }, 403],
  ['a Moderator drains an already drained cup', 'moderator', 'cups:moderate', { to: 'drained', statusOf: async () => 'drained' }, 403],
  ['a Spiller edits a served cup (moderation bypass, T-2)', 'spiller', 'cups:edit-own', { to: 'brewing', statusOf: async () => 'served' }, 403],
  ['a Verifier gives a verdict on a brewing cup', 'verifier', 'cups:verdict', { to: 'served', statusOf: async () => 'brewing' }, 403],
  ['a Moderator acts on a cup that does not exist', 'moderator', 'cups:moderate', { to: 'served', statusOf: async () => null }, 404],
  ['a Moderator "promotes" a Verifier to Witness (silent demotion, E2)', 'moderator', 'users:promote-witness', { roleOf: async () => 'verifier', newRoleOf: () => 'witness' }, 403],
  ['a Moderator promotes a Sipper to Moderator', 'moderator', 'users:promote-witness', { roleOf: async () => 'sipper', newRoleOf: () => 'moderator' }, 403],
  ['an Admin makes a student Admin', 'admin', 'users:manage', { roleOf: async () => 'sipper', newRoleOf: () => 'admin' }, 403],
  ['an Admin demotes an Admin', 'admin', 'users:manage', { roleOf: async () => 'admin', newRoleOf: () => 'sipper' }, 403],
  ['an unknown permission name is refused even for Admin', 'admin', 'author:unmask', {}, 403],
  ['an unknown role is refused', '__proto__', 'cups:read', {}, 403],
];

for (const [name, role, perm, opts, expected] of refused) {
  test(`refused: ${name}`, async () => {
    assert.equal(await run(perm, opts, role), expected);
  });
}
