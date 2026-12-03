// The permission matrix (WP 1.2): which role may do what. This file is the ONLY place that answers
// "is this allowed?". Every API route asks it through requirePerm(); hiding a button in React is
// never the check (ASVS-AC-01: access control is enforced on a trusted server).
//
// Shape of the matrix: every logged-in role shares a base of read, react and report, and each role
// adds ONE capability group on top. docs/permissions.md explains why each role differs from Sipper.
//
// What is deliberately missing: there is no permission to unmask a poster, for any role. Posts have
// no user_id, so there is nothing to unmask, and there is no route for it either (CLAUDE.md rule 1).

import { logSafe, publicMessage } from './log.js';

export const ROLES = Object.freeze(['sipper', 'spiller', 'witness', 'verifier', 'moderator', 'admin']);

// What every logged-in user can do.
const BASE = ['cups:read', 'cups:react', 'cups:report'];

// role -> list of permissions. Frozen so no code can grant itself extra rights at run time.
export const PERMISSIONS = Object.freeze({
  sipper: Object.freeze([...BASE]),
  spiller: Object.freeze([...BASE, 'cups:create', 'cups:edit-own', 'cups:delete-own']),
  witness: Object.freeze([...BASE, 'reactions:witness']),
  verifier: Object.freeze([...BASE, 'cups:verdict']),
  moderator: Object.freeze([...BASE, 'queue:read', 'cups:moderate', 'reports:resolve', 'users:promote-witness', 'users:grant-posting', 'users:revoke-posting']),
  admin: Object.freeze([
    ...BASE,
    'users:promote-witness',
    'users:manage', // change roles, disable accounts
    'audit:read',
    'settings:manage',
    'data:inspect', // see raw (encrypted) rows to prove encryption at rest
  ]),
});

// Every permission name that exists. Anything else is a typo or an attack and is refused.
export const ALL_PERMISSIONS = Object.freeze([...new Set(Object.values(PERMISSIONS).flat())]);

// Roles that must pass TOTP MFA before they can use their extra powers (enforced by the MFA step, WP 3.1).
export const MFA_ROLES = Object.freeze(['verifier', 'moderator', 'admin']);

// Which cup status changes a permission may make, as [from, to] pairs. Anything not listed is refused,
// so a drained cup can never be served again. The current status always comes from the database,
// never from the request body (ASVS-AC-03). A verdict leaves the status as it is and is only allowed
// on served cups. The spec's `flagged` state is not modelled yet (team decision pending).
export const STATUS_CHANGES = Object.freeze({
  'cups:moderate': Object.freeze([
    ['brewing', 'served'],
    ['brewing', 'drained'],
    ['served', 'drained'],
  ]),
  'cups:verdict': Object.freeze([['served', 'served']]),
  // A Spiller may edit a cup only while it is still brewing. Editing a served cup would let new
  // text go live without a Moderator ever seeing it (moderation bypass, threat T-2).
  'cups:edit-own': Object.freeze([['brewing', 'brewing']]),
});

// Which role changes a permission may make, as [current role, new role] pairs. The current role
// always comes from the database. Admin is never in this table: the one seeded Admin signs in with a
// password, students sign in with Google, and the database's one_way_to_sign_in constraint refuses
// to turn one into the other. So nobody can be made Admin, or stop being Admin, through the app.
const STUDENT_ROLES = ROLES.filter((r) => r !== 'admin');
export const ROLE_CHANGES = Object.freeze({
  // Moderator promotions start from Sipper. Without the "from" check, "promote to Witness"
  // aimed at a Verifier or a Moderator would quietly demote them (threat E2).
  'users:promote-witness': Object.freeze([['sipper', 'witness']]),
  'users:grant-posting': Object.freeze([['sipper', 'spiller']]),
  'users:revoke-posting': Object.freeze([['spiller', 'sipper']]),
  // An Admin can move a student between any two student roles.
  'users:manage': Object.freeze(
    STUDENT_ROLES.flatMap((from) => STUDENT_ROLES.filter((to) => to !== from).map((to) => Object.freeze([from, to]))),
  ),
});

// Does this role have this permission? Unknown roles and unknown permissions are always "no"
// (deny by default). Object.hasOwn stops names like "__proto__" or "constructor" from reaching
// properties that every JavaScript object inherits.
export function can(role, perm) {
  if (typeof role !== 'string' || !Object.hasOwn(PERMISSIONS, role)) return false;
  return PERMISSIONS[role].includes(perm);
}

// May this role move a cup from status `from` to status `to` using this permission?
export function canChange(role, perm, from, to) {
  if (!can(role, perm)) return false;
  const allowed = Object.hasOwn(STATUS_CHANGES, perm) ? STATUS_CHANGES[perm] : [];
  return allowed.some(([f, t]) => f === from && t === to);
}

// May a user with role `actorRole` change someone from `fromRole` to `toRole` using this permission?
export function canChangeRole(actorRole, perm, fromRole, toRole) {
  if (!can(actorRole, perm)) return false;
  const allowed = Object.hasOwn(ROLE_CHANGES, perm) ? ROLE_CHANGES[perm] : [];
  return allowed.some(([f, t]) => f === fromRole && t === toRole);
}

export function needsMfa(role) {
  return MFA_ROLES.includes(role);
}

// Express middleware. Put it on every route:
//
//   app.get('/api/queue', requirePerm('queue:read'), handler);
//   app.post('/api/cups/:id/serve', requirePerm('cups:moderate', { to: 'served', statusOf }), handler);
//   app.post('/api/users/:id/role', validate(...), requirePerm('users:manage', { roleOf, newRoleOf }), handler);
//
// - 401 when nobody is logged in (req.user is set by the session middleware, WP 2.1).
// - 403 when the role lacks the permission, or the permission name doesn't exist.
// - With `to`, the route also passes `statusOf(req)`, which reads the cup's CURRENT status from the
//   database. 404 if there is no such cup, 403 if this change isn't allowed from that status.
// - With `roleOf` (reads the target user's CURRENT role from the database) and `newRoleOf` (the
//   requested role, from req.valid after validate()): 404 if there is no such user, 403 if this
//   role change isn't in ROLE_CHANGES.
export function requirePerm(perm, { to, statusOf, roleOf, newRoleOf } = {}) {
  // Programming mistakes, caught when the app starts rather than on the first request.
  if (to !== undefined && typeof statusOf !== 'function') {
    throw new Error(`requirePerm('${perm}'): a status change needs a statusOf(req) function`);
  }
  // Restricted role changes always need the role check.
  // users:manage also covers non-role actions (disabling an account), so there the route opts in.
  const restrictedRoleChange = perm !== 'users:manage' && Object.hasOwn(ROLE_CHANGES, perm);
  const roleChange = restrictedRoleChange || roleOf !== undefined || newRoleOf !== undefined;
  if (roleChange && (typeof roleOf !== 'function' || typeof newRoleOf !== 'function')) {
    throw new Error(`requirePerm('${perm}'): a role change needs roleOf(req) and newRoleOf(req) functions`);
  }

  return async function checkPermission(req, res, next) {
    const role = req.user?.role;
    if (!role) return deny(req, res, 401, perm, 'not-logged-in');
    if (!ALL_PERMISSIONS.includes(perm)) return deny(req, res, 403, perm, 'unknown-permission', role);
    if (!can(role, perm)) return deny(req, res, 403, perm, 'role-lacks-permission', role);
    // WP 3.1: Verifier, Moderator and Admin may use their extra powers only in a session that passed
    // the TOTP step. Reading, reacting and reporting (the Sipper base) stay open. Anything but an
    // explicit true is "no", so a session without the flag is refused (fail closed).
    if (needsMfa(role) && !PERMISSIONS.sipper.includes(perm) && req.user.mfaPassed !== true) {
      return deny(req, res, 403, perm, 'mfa-required', role);
    }

    if (to !== undefined) {
      const from = await statusOf(req);
      if (from === undefined || from === null) {
        return res.status(404).json({ error: publicMessage(404), requestId: req.id });
      }
      if (!canChange(role, perm, from, to)) return deny(req, res, 403, perm, 'status-change-not-allowed', role);
    }

    if (roleChange) {
      const fromRole = await roleOf(req);
      if (fromRole === undefined || fromRole === null) {
        return res.status(404).json({ error: publicMessage(404), requestId: req.id });
      }
      if (!canChangeRole(role, perm, fromRole, newRoleOf(req))) {
        return deny(req, res, 403, perm, 'role-change-not-allowed', role);
      }
    }

    next();
  };
}

// Refuse, log it, and tell the client nothing beyond "Please log in" / "Not allowed".
// We log the role but never who the user is (CLAUDE.md rule 6); every 403 is an audit event (ASVS-LOG-01).
function deny(req, res, status, perm, reason, role) {
  logSafe('authz.denied', { requestId: req.id, method: req.method, route: req.path, status, perm, role, reason }, 'warn');
  return res.status(status).json({ error: publicMessage(status), requestId: req.id });
}
