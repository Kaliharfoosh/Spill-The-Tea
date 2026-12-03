// Route table for the role-attack suite (WP 2.3).
//
// One row per API action that needs a permission. Both attack tools read it:
//   - backend/rbac.test.js runs requirePerm() for every row x every role (runs in CI today).
//   - scripts/attack.mjs sends real HTTP requests to a running site with each role's session.
//
// The permission names come straight from backend/permissions.js and are exact. The METHOD and PATH
// of each row are PROPOSED until WP 2.1 / 2.2 / 2.4 build the routes: when a route lands with a
// different path, change it here (one line). The `body` is a valid-looking body, so a forbidden role
// is refused by the permission check (403) and not earlier by input validation (400).
//
// `from` / `to`: for routes that change a cup's status, a legal starting status, so the only reason a
// request can be refused is the role. `fromRole` / `toRole`: the same for routes that change a role.

export const ROUTES = Object.freeze([
  // Everyone logged in (the Sipper base)
  { method: 'GET', path: '/api/posts', perm: 'cups:read' },
  { method: 'POST', path: '/api/cups/:id/reactions', perm: 'cups:react', body: { kind: 'hot' } },
  { method: 'POST', path: '/api/cups/:id/reports', perm: 'cups:report', body: {} },

  // Spiller
  { method: 'POST', path: '/api/cups', perm: 'cups:create', body: { content: 'attack suite test cup' } },
  { method: 'PATCH', path: '/api/cups/:id', perm: 'cups:edit-own', to: 'brewing', from: 'brewing', body: { content: 'edited' } },
  { method: 'DELETE', path: '/api/cups/:id', perm: 'cups:delete-own' },

  // Witness
  { method: 'POST', path: '/api/cups/:id/witness', perm: 'reactions:witness', body: { kind: 'hot' } },

  // Verifier
  { method: 'POST', path: '/api/cups/:id/verdict', perm: 'cups:verdict', to: 'served', from: 'served', body: { verdict: 'steeped' } },

  // Moderator
  { method: 'GET', path: '/api/queue', perm: 'queue:read' },
  { method: 'POST', path: '/api/cups/:id/serve', perm: 'cups:moderate', to: 'served', from: 'brewing', body: {} },
  { method: 'POST', path: '/api/cups/:id/drain', perm: 'cups:moderate', to: 'drained', from: 'brewing', body: {} },
  { method: 'POST', path: '/api/reports/:id/resolve', perm: 'reports:resolve', body: {} },
  { method: 'POST', path: '/api/users/:id/promote-witness', perm: 'users:promote-witness', fromRole: 'sipper', toRole: 'witness', body: {} },
  { method: 'POST', path: '/api/users/grant-posting', perm: 'users:grant-posting', fromRole: 'sipper', toRole: 'spiller', body: { handle: 'test_missing_sipper' } },
  { method: 'POST', path: '/api/users/revoke-posting', perm: 'users:revoke-posting', fromRole: 'spiller', toRole: 'sipper', body: { handle: 'test_missing_spiller' } },

  // Admin
  { method: 'GET', path: '/api/admin/users', perm: 'users:manage' },
  { method: 'POST', path: '/api/users/:id/role', perm: 'users:manage', fromRole: 'sipper', toRole: 'spiller', body: { role: 'spiller' } },
  { method: 'POST', path: '/api/admin/users/:id/disable', perm: 'users:manage', body: {} },
  { method: 'GET', path: '/api/admin/audit', perm: 'audit:read' },
  { method: 'PUT', path: '/api/admin/settings', perm: 'settings:manage', body: {} },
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
