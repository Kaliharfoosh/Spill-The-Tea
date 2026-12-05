// Admin console (WP 2.4). Admin only: every route starts with requirePerm(), so a Moderator or anyone
// else gets 403 whatever they send (ASVS-AC-01). The paths are the ones in scripts/attack-routes.js,
// so the role-attack suite (WP 2.3) tests them for all six roles.
//
//   GET  /api/admin/users               list accounts: handle, role, MFA on/off, disabled
//   POST /api/users/:id/role            change a student's role          (users:manage)
//   POST /api/admin/users/:id/disable   disable an account               (users:manage)
//   GET  /api/admin/audit               the audit log, filterable        (audit:read)
//   GET  /api/admin/inspect             raw rows, ciphertext only         (data:inspect, WP 3.4)
//
// Runbook tools (WP 5.2), for the first hour of an incident (docs/runbook.md):
//   POST /api/admin/users/:id/mfa-reset         clear a student's MFA secret; signs them out (users:manage)
//   POST /api/admin/users/:id/revoke-sessions   sign one user out everywhere                  (users:manage)
//   POST /api/admin/roles/:role/revoke-sessions sign out everyone with a role                 (users:manage)
//
// What an Admin can NOT do here, by design:
// - Make anyone Admin, or change or disable an Admin: ROLE_CHANGES in permissions.js has no Admin
//   rows, and the disable route refuses Admins. So no Admin can lock out or create another.
// - See emails, student IDs, Google ids, birth years or stats answers: the user list sends none of
//   them (data minimisation). And there is no way to see who wrote a cup: no such data exists.
// Every change ends the user's sessions (ASVS-SESS-04) and is written to the audit log (STRIDE R).
// Step-up (CLAUDE.md rule 5): every route that changes an account (role, disable, MFA reset, sign
// out a user or a whole role) needs a TOTP code typed in this session in the last 5 minutes
// (requireRecentMfa, routes/mfa.js). A stolen Admin cookie alone can't lock people out or sign
// everyone out.
// MFA: Admins must pass TOTP before these routes once WP 3.1's login step lands.

import { Router } from 'express';
import { requireRecentMfa } from './mfa.js';
import { query, transaction } from '../db/connection.js';
import { recordGrant } from '../roleGrants.js';
import { validate } from '../validate.js';
import { auditQuery, idParams, noBody, noQuery, roleChange, roleParams } from '../schemas.js';
import { requirePerm } from '../permissions.js';
import { MFA_SKIPS, endAllSessions } from '../session.js';
import { audit, isAuditFilter, listAudit } from '../audit.js';
import { logSafe, publicMessage } from '../log.js';
import { inspectRows } from '../inspect.js';
import { isHoneyAdmin } from '../honeytokens.js';

const router = Router();

const reply = (req, res, status) => res.status(status).json({ error: publicMessage(status), requestId: req.id });

// ---------- users ----------

router.get('/admin/users', requirePerm('users:manage'), validate({ query: noQuery }), async (req, res) => {
  const { rows } = await query(
    `SELECT id, handle, role, mfa_enabled, disabled, password_hash IS NOT NULL AS has_password
       FROM users ORDER BY id`,
  );
  res.json(
    // The fake Admin (backend/honeytokens.js) is left out, so nobody disables or "fixes" it by mistake,
    // and an insider looking at this page can't learn which account is the trap.
    rows.filter((u) => !isHoneyAdmin(u.handle)).map((u) => ({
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
  requireRecentMfa,
  async (req, res) => {
    const { id } = req.valid.params;
    const to = req.valid.body.role;
    const from = await roleOf(req);
    // "AND role = $3": if someone else changed the role a moment ago, nothing happens (404) instead of
    // making a change that requirePerm never checked.
    // PQ-ACIL (backend/roleGrants.js): the new role gets a new role_version and a dual-signed grant
    // with the same number, in ONE transaction, so if signing fails the role change is undone too.
    const changed = await transaction(async (db) => {
      const { rows } = await db.query(
        `UPDATE users SET role = $2, role_version = GREATEST(role_version, COALESCE((SELECT max(version) FROM role_grants WHERE user_id = $1), 0)) + 1
         WHERE id = $1 AND role = $3 AND role <> 'admin' AND NOT disabled RETURNING role_version`,
        [id, to, from],
      );
      if (rows.length === 0) return false;
      await recordGrant(db, id, to, rows[0].role_version);
      return true;
    });
    if (!changed) return reply(req, res, 404);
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
  requireRecentMfa, // step-up: a recent TOTP code, like role changes and MFA reset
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

// ---------- runbook tools (WP 5.2) ----------

// Scenario B, a leaked MFA secret: the secret is cleared, so codes made from the leaked copy stop
// working, and every session ends, including one an attacker may already hold. At the next sign-in
// the user has to scan a new QR code; a Verifier, Moderator or Admin gets none of their extra powers
// until they do (WP 3.1). Never an Admin: one Admin must not be able to switch off another's MFA
// (an Admin's MFA is reset by the database owner, docs/runbook.md).
router.post(
  '/admin/users/:id/mfa-reset',
  requirePerm('users:manage'),
  validate({ params: idParams, query: noQuery, body: noBody }),
  requireRecentMfa,
  async (req, res) => {
    const { id } = req.valid.params;
    const { rows: [user] } = await query('SELECT role FROM users WHERE id = $1', [id]);
    if (!user) return reply(req, res, 404);
    if (user.role === 'admin') return reply(req, res, 403);
    const reset = await transaction(async (db) => {
      const { rows } = await db.query(
        `UPDATE users SET mfa_enabled = false, totp_secret_enc = NULL, last_totp_step = NULL,
           mfa_skips = $2, -- no Skip after a reset: they must set up a new authenticator at next sign-in
           session_version = session_version + 1
         WHERE id = $1 AND role <> 'admin'
         RETURNING id`,
        [id, MFA_SKIPS],
      );
      if (!rows.length) return false;
      await db.query('DELETE FROM recovery_codes WHERE user_id = $1', [id]);
      await db.query('DELETE FROM sessions WHERE user_id = $1', [id]);
      return true;
    });
    if (!reset) return reply(req, res, 404);
    logSafe('mfa.reset', { requestId: req.id, actorId: req.user.id, target: `user:${id}` });
    await audit(req, 'mfa.reset', `user:${id}`);
    res.status(204).end();
  },
);

// Scenarios A, B and C: sign one user out on every device. Works for any account, an Admin included
// (for example a stolen Admin session). Revoking your own account signs you out too.
router.post(
  '/admin/users/:id/revoke-sessions',
  requirePerm('users:manage'),
  validate({ params: idParams, query: noQuery, body: noBody }),
  requireRecentMfa, // step-up: a recent TOTP code, like role changes and MFA reset
  async (req, res) => {
    const { id } = req.valid.params;
    const { rows } = await query('SELECT 1 FROM users WHERE id = $1', [id]);
    if (rows.length === 0) return reply(req, res, 404);
    await endAllSessions(id);
    logSafe('sessions.revoked', { requestId: req.id, actorId: req.user.id, target: `user:${id}` });
    await audit(req, 'sessions.revoked', `user:${id}`);
    res.status(204).end();
  },
);

// Scenario A, a misconfigured role: everyone with that role is signed out at once, so nobody keeps
// using powers they should never have had. They sign in again under the fixed permissions.
// Bumping session_version makes every old session invalid even if a row were missed; deleting the
// rows tidies up. Revoking "admin" signs out the Admin who asked as well.
router.post(
  '/admin/roles/:role/revoke-sessions',
  requirePerm('users:manage'),
  validate({ params: roleParams, query: noQuery, body: noBody }),
  requireRecentMfa, // step-up: a recent TOTP code, like role changes and MFA reset
  async (req, res) => {
    const { role } = req.valid.params;
    const { rows } = await query(
      'UPDATE users SET session_version = session_version + 1 WHERE role = $1 RETURNING id',
      [role],
    );
    await query('DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE role = $1)', [role]);
    // How many accounts, never which ones: the log doesn't need a list of who holds a role.
    logSafe('sessions.revoked', { requestId: req.id, actorId: req.user.id, target: `role:${role}`, accounts: rows.length });
    await audit(req, 'sessions.revoked.role', `role:${role}`);
    res.json({ signedOut: rows.length });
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

// ---------- inspection console (WP 3.4) ----------

// The same view as `npm run inspect`: rows as stored, encrypted fields never decrypted, no session
// times, no password hashes (backend/inspect.js). Logged, but not in the audit table: that table only
// takes actions on one user or cup, and this one reads many.
router.get('/admin/inspect', requirePerm('data:inspect'), validate({ query: noQuery }), async (req, res) => {
  const view = await inspectRows();
  logSafe('data.inspected', { requestId: req.id, actorId: req.user.id });
  res.set('Cache-Control', 'no-store');
  res.json(view);
});

export default router;
