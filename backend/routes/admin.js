// Admin console (WP 2.4). Admin only: every route starts with requirePerm(), so a Moderator or anyone
// else gets 403 whatever they send (ASVS-AC-01). The paths are the ones in scripts/attack-routes.js,
// so the role-attack suite (WP 2.3) tests them for all six roles.
//
//   GET  /api/admin/users               list accounts: handle, role, MFA on/off, disabled
//   POST /api/users/:id/role            change a student's role          (users:manage)
//   POST /api/admin/users/:id/disable   disable an account               (users:manage)
//   GET  /api/admin/audit               the audit log, filterable        (audit:read)
//
// What an Admin can NOT do here, by design:
// - Make anyone Admin, or change or disable an Admin: ROLE_CHANGES in permissions.js has no Admin
//   rows, and the disable route refuses Admins. So no Admin can lock out or create another.
// - See emails, student IDs, Google ids, birth years or stats answers: the user list sends none of
//   them (data minimisation). And there is no way to see who wrote a cup: no such data exists.
// Every change ends the user's sessions (ASVS-SESS-04) and is written to the audit log (STRIDE R).
// MFA: Admins must pass TOTP before these routes once WP 3.1's login step lands.

import { Router } from 'express';
import { requireFreshMfa } from './mfa.js';
import { query, transaction } from '../db/connection.js';
import { validate } from '../validate.js';
import { auditQuery, idParams, noBody, noQuery, roleChange } from '../schemas.js';
import { requirePerm } from '../permissions.js';
import { endAllSessions } from '../session.js';
import { audit, isAuditFilter, listAudit } from '../audit.js';
import { logSafe, publicMessage } from '../log.js';

const router = Router();

const reply = (req, res, status) => res.status(status).json({ error: publicMessage(status), requestId: req.id });

// ---------- users ----------

router.get('/admin/users', requirePerm('users:manage'), validate({ query: noQuery }), async (req, res) => {
  const { rows } = await query(
    `SELECT id, handle, role, mfa_enabled, disabled, password_hash IS NOT NULL AS has_password
       FROM users ORDER BY id`,
  );
  res.json(
    rows.map((u) => ({
      id: u.id,
      handle: u.handle,
      role: u.role,
      mfaEnabled: u.mfa_enabled,
      disabled: u.disabled,
      signIn: u.has_password ? 'password' : 'google',
    })),
  );
});

// requirePerm runs before validate() (same order as the cup routes), so it reads the id and the new
// role itself. The CURRENT role always comes from the database, never from the request (ASVS-AC-03).
function targetId(req) {
  const parsed = idParams.safeParse(req.params);
  return parsed.success ? parsed.data.id : null;
}
async function roleOf(req) {
  const id = targetId(req);
  if (id === null) return undefined;
  const { rows } = await query('SELECT role FROM users WHERE id = $1 AND NOT disabled', [id]);
  return rows[0]?.role;
}
function newRoleOf(req) {
  const parsed = roleChange.safeParse(req.body ?? {});
  return parsed.success ? parsed.data.role : undefined; // undefined is never an allowed change: 403
}

router.post(
  '/users/:id/role',
  // Checks the move [current role, new role] against ROLE_CHANGES: student roles only, never Admin.
  requirePerm('users:manage', { roleOf, newRoleOf }),
  validate({ params: idParams, query: noQuery, body: roleChange }),
  requireFreshMfa,
  async (req, res) => {
    const { id } = req.valid.params;
    const to = req.valid.body.role;
    const from = await roleOf(req);
    // "AND role = $3": if someone else changed the role a moment ago, nothing happens (404) instead of
    // making a change that requirePerm never checked.
    const { rows } = await query(
      `UPDATE users SET role = $2 WHERE id = $1 AND role = $3 AND role <> 'admin' AND NOT disabled RETURNING id`,
      [id, to, from],
    );
    if (rows.length === 0) return reply(req, res, 404);
    // Signed out everywhere, so the next request starts a session with the new role (ASVS-SESS-01).
    await endAllSessions(id);
    logSafe('role.changed', { requestId: req.id, actorId: req.user.id, target: `user:${id}`, from, to });
    await audit(req, `role.changed.${to}`, `user:${id}`);
    res.status(204).end();
  },
);

router.post(
  '/admin/users/:id/disable',
  requirePerm('users:manage'),
  validate({ params: idParams, query: noQuery, body: noBody }),
  async (req, res) => {
    const { id } = req.valid.params;
    const { rows: [user] } = await query('SELECT role, disabled FROM users WHERE id = $1', [id]);
    if (!user) return reply(req, res, 404);
    // An Admin can't disable an Admin (or themselves): that could leave nobody able to run the app.
    if (user.role === 'admin') return reply(req, res, 403);
    if (user.disabled) return res.status(204).end(); // already disabled: nothing new to record

    await query('UPDATE users SET disabled = true WHERE id = $1', [id]);
    await endAllSessions(id); // and they can't sign in again: startSession skips disabled accounts
    logSafe('user.disabled', { requestId: req.id, actorId: req.user.id, target: `user:${id}` });
    await audit(req, 'user.disabled', `user:${id}`);
    res.status(204).end();
  },
);

router.post(
  '/admin/users/:id/reset-mfa',
  requirePerm('users:manage'),
  validate({ params: idParams, query: noQuery, body: noBody }),
  requireFreshMfa,
  async (req, res) => {
    const { id } = req.valid.params;
    const reset = await transaction(async (db) => {
      const { rows } = await db.query(
        `UPDATE users SET mfa_enabled = false, totp_secret_enc = NULL, last_totp_step = NULL,
           session_version = session_version + 1
         WHERE id = $1 AND role <> 'admin' AND NOT disabled AND mfa_enabled
         RETURNING id`,
        [id],
      );
      if (!rows.length) return false;
      await db.query('DELETE FROM recovery_codes WHERE user_id = $1', [id]);
      return true;
    });
    if (!reset) return reply(req, res, 404);
    await audit(req, 'mfa.reset', `user:${id}`);
    res.status(204).end();
  },
);

// ---------- audit log ----------

router.get('/admin/audit', requirePerm('audit:read'), validate({ query: auditQuery }), async (req, res) => {
  const { action = null, before = null, limit = 50 } = req.valid.query;
  if (action !== null && !isAuditFilter(action)) return reply(req, res, 400);
  const rows = await listAudit({ action, beforeId: before, limit });
  res.json(
    rows.map((r) => ({
      id: Number(r.id), // BIGSERIAL: Postgres drivers may hand it back as text
      at: r.at,
      actor: r.actor_handle ?? (r.actor_id ? `user:${r.actor_id}` : null),
      action: r.action,
      target: r.target,
      targetHandle: r.target_handle ?? null,
      requestId: r.request_id,
    })),
  );
});

export default router;
