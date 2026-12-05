// Admin login and password change (WP 2.1). Students never come here: they sign in with Google
// (backend/routes/google.js) and have no password at all.
//
// ASVS-AUTH-04: every failed login gets the SAME reply ("Please log in", 401), whether the username
//   doesn't exist, the password is wrong, the account is disabled or it is a student account. An
//   unknown username still costs one bcrypt compare, so timing doesn't tell them apart either.
// ASVS-AUTH-03: rate limited per IP and per account (backend/rateLimit.js): after 5 failures in a
//   row, 429 with Retry-After.
// ASVS-SESS-01: a brand-new session token at login and after a password change.
// MFA: password login creates a session that must still pass the TOTP gate for privileged actions.

import { Router } from 'express';
import { requireFreshMfa } from './mfa.js';
import { query } from '../db/connection.js';
import { validate } from '../validate.js';
import { adminLogin, passwordChange, noQuery } from '../schemas.js';
import { rateLimit } from '../rateLimit.js';
import { checkPassword, hashPassword, passwordProblem, spendSameTime } from '../passwords.js';
import { endAllSessions, logIn } from '../session.js';
import { logSafe, publicMessage } from '../log.js';
import { isHoneyAdmin, trip } from '../honeytokens.js';

const router = Router();

async function findAdmin(username) {
  const { rows } = await query(
    `SELECT id, password_hash FROM users WHERE handle = $1 AND role = 'admin' AND NOT disabled`,
    [username],
  );
  return rows[0];
}

router.post(
  '/auth/admin/login',
  validate({ query: noQuery, body: adminLogin }),
  // Per-account limit as well as per-IP, so spreading guesses over many IPs doesn't help.
  rateLimit('login', { accountOf: async (req) => (await findAdmin(req.valid.body.username))?.id }),
  async (req, res) => {
    const { username, password } = req.valid.body;

    // Honeytoken (backend/honeytokens.js): nobody honest knows this username, so trying it means our
    // users table has leaked. Raise the alarm, then answer exactly like any failed login (same 401,
    // same bcrypt time), so the attacker can't tell they hit a trap. The password is never checked.
    if (isHoneyAdmin(username)) {
      const { rows: [fake] } = await query('SELECT id FROM users WHERE handle = $1', [username]);
      await spendSameTime(password);
      if (fake) await trip(req, 'admin-login', `user:${fake.id}`);
      else logSafe('security.honeytoken', { requestId: req.id, kind: 'admin-login', problem: 'fake Admin not in this database' }, 'error');
      return res.status(401).json({ error: publicMessage(401), requestId: req.id });
    }

    const admin = await findAdmin(username);
    const ok = admin ? await checkPassword(password, admin.password_hash) : await spendSameTime(password);

    if (!ok) {
      await req.rateLimit.fail();
      // No username in the log: people sometimes type their password into the username box.
      logSafe('auth.login', { requestId: req.id, method: 'password', outcome: 'failure' }, 'warn');
      return res.status(401).json({ error: publicMessage(401), requestId: req.id });
    }

    await req.rateLimit.succeed();
    await logIn(res, admin.id);
    logSafe('auth.login', { requestId: req.id, method: 'password', outcome: 'success', actorId: admin.id });
    res.status(204).end();
  },
);

// An Admin changes their own password. Needs the current one; afterwards every OTHER session of this
// account is signed out and this browser gets a new token (ASVS-SESS-01, SESS-04).
// A fresh TOTP code is required before changing the password (WP 3.5).
router.post(
  '/auth/password',
  validate({ query: noQuery, body: passwordChange }),
  requireFreshMfa,
  rateLimit('password', { accountOf: (req) => req.user?.id }),
  async (req, res) => {
    if (!req.user) return res.status(401).json({ error: publicMessage(401), requestId: req.id });
    if (req.user.signIn !== 'password') return res.status(403).json({ error: publicMessage(403), requestId: req.id });

    const { currentPassword, newPassword } = req.valid.body;
    const { rows: [me] } = await query('SELECT password_hash FROM users WHERE id = $1', [req.user.id]);
    if (!(await checkPassword(currentPassword, me.password_hash))) {
      await req.rateLimit.fail();
      logSafe('auth.password-change', { requestId: req.id, outcome: 'wrong-current', actorId: req.user.id }, 'warn');
      return res.status(401).json({ error: publicMessage(401), requestId: req.id });
    }
    await req.rateLimit.succeed();

    const problem = passwordProblem(newPassword) ?? (newPassword === currentPassword ? 'Choose a new password' : null);
    if (problem) return res.status(400).json({ error: problem, requestId: req.id });

    await query('UPDATE users SET password_hash = $1, password_changed_at = now() WHERE id = $2', [
      await hashPassword(newPassword),
      req.user.id,
    ]);
    await endAllSessions(req.user.id);
    await logIn(res, req.user.id, { mfaPassed: true });
    logSafe('auth.password-change', { requestId: req.id, outcome: 'success', actorId: req.user.id });
    res.status(204).end();
  },
);

export default router;
