// Route table for the role-attack suite (WP 2.3).
//
// One row per API action that needs a permission. Both attack tools read it:
//   - backend/rbac.test.js runs requirePerm() for every row x every role (runs in CI today).
//   - scripts/attack.mjs sends real HTTP requests to a running site with each role's session.
//
// The permission names come straight from backend/permissions.js and are exact. The METHOD and PATH
// match the routes in backend/routes/ (3 Dec); rows marked `planned` are proposed until that WP
// builds them. When a route's path changes, change it here (one line). The `body` is a valid-looking body, so a forbidden role
// is refused by the permission check (403) and not earlier by input validation (400).
//
// `from` / `to`: for routes that change a cup's status, a legal starting status, so the only reason a
// request can be refused is the role. `fromRole` / `toRole`: the same for routes that change a role.

export const ROUTES = Object.freeze([
  // Everyone. The feed is public on purpose (anyone can read served cups), so it has no 401 check.
  { method: 'GET', path: '/api/posts', perm: 'cups:read', public: true },
  { method: 'POST', path: '/api/cups/:id/reactions', perm: 'cups:react', body: { kind: 'hot' } },
  { method: 'POST', path: '/api/cups/:id/report', perm: 'cups:report', body: {} },

  // Admin and Moderator
  { method: 'GET', path: '/api/stats', perm: 'stats:read' },

  // Spiller
  { method: 'POST', path: '/api/cups', perm: 'cups:create', body: { content: 'attack suite test cup' } },
  { method: 'GET', path: '/api/cups/mine', perm: 'cups:edit-own' },
  { method: 'PUT', path: '/api/cups/:id', perm: 'cups:edit-own', to: 'brewing', from: 'brewing', body: { content: 'edited' } },
  { method: 'DELETE', path: '/api/cups/:id', perm: 'cups:delete-own' },

  // Witness. There is no route of its own: the reactions route marks a reaction as witnessed when
  // the role has this permission. So it is checked in rbac.test.js only, not over HTTP.
  { method: 'POST', path: '/api/cups/:id/reactions', perm: 'reactions:witness', insideRoute: true },
  // "I saw this" witness marks: everyone logged in (cups:react); without a session, 401.
  { method: 'POST', path: '/api/cups/:id/witness', perm: 'cups:react', body: {} },

  // Verifier
  { method: 'POST', path: '/api/cups/:id/verdict', perm: 'cups:verdict', to: 'served', from: 'served', body: { verdict: 'steeped' } },

  // Moderator
  { method: 'GET', path: '/api/queue', perm: 'queue:read' },
  { method: 'POST', path: '/api/cups/:id/drain', perm: 'cups:moderate', to: 'drained', from: 'served', body: {} },
  { method: 'POST', path: '/api/cups/:id/reports/resolve', perm: 'reports:resolve', body: {} },
  { method: 'POST', path: '/api/users/promote-witness', perm: 'users:promote-witness', fromRole: 'sipper', toRole: 'witness', body: { handle: 'test_missing_sipper' } },
  { method: 'POST', path: '/api/users/grant-posting', perm: 'users:grant-posting', fromRole: 'sipper', toRole: 'spiller', body: { handle: 'test_missing_sipper' } },
  { method: 'POST', path: '/api/users/revoke-posting', perm: 'users:revoke-posting', fromRole: 'spiller', toRole: 'sipper', body: { handle: 'test_missing_spiller' } },

  // Admin (WP 2.4)
  { method: 'GET', path: '/api/admin/users', perm: 'users:manage' },
  { method: 'POST', path: '/api/users/:id/role', perm: 'users:manage', fromRole: 'sipper', toRole: 'spiller', body: { role: 'spiller' } },
  { method: 'POST', path: '/api/admin/users/:id/disable', perm: 'users:manage', body: {} },
  { method: 'GET', path: '/api/admin/audit', perm: 'audit:read' },
  // Runbook tools (WP 5.2). Only forbidden roles are sent, so these never sign anyone out.
  { method: 'POST', path: '/api/admin/users/:id/mfa-reset', perm: 'users:manage', body: {} },
  { method: 'POST', path: '/api/admin/users/:id/revoke-sessions', perm: 'users:manage', body: {} },
  { method: 'POST', path: '/api/admin/roles/sipper/revoke-sessions', perm: 'users:manage', body: {} },
  // Not built yet. The paths are proposed until their WP lands.
  { method: 'PUT', path: '/api/admin/settings', perm: 'settings:manage', body: {}, planned: 'no route yet' },
  { method: 'GET', path: '/api/admin/inspect', perm: 'data:inspect' },
]);

// Routes that must never exist, for any role (CLAUDE.md rule 1: no one can unmask a poster).
export const FORBIDDEN_ROUTES = Object.freeze([
  { method: 'GET', path: '/api/cups/:id/author' },
  { method: 'GET', path: '/api/cups/:id/unmask' },
  { method: 'GET', path: '/api/posts/:id/author' },
  { method: 'GET', path: '/api/reports/:id/reporter' },
]);

// Keys that must never appear anywhere in an API response, because each one could link a cup or a
// report to a person (rule A1, rule A8).
export const LEAKY_KEYS = Object.freeze([
  'user_id', 'userId', 'author', 'author_id', 'authorId', 'author_tag', 'authorTag',
  'reporter', 'reporter_id', 'reporterId', 'reporter_tag', 'reporterTag', 'created_at', 'createdAt',
]);

// Fill in :id with an id that doesn't exist. A forbidden role is refused before the route looks the
// cup up, so this never changes real data.
export function fillPath(path, id = '999999999') {
  return path.replace(':id', id);
}
