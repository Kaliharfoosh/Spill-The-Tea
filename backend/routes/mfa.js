// TOTP multi-factor authentication (WP 3.1). Brief requirement 3, NIST SP 800-63B.
// The code itself (secrets, QR codes, checking a code) is in backend/mfa.js.
//
//   POST /api/mfa/enrol           start: a new secret, as a QR code for the phone (not switched on yet)
//   POST /api/mfa/enrol/confirm   { code }  the first code from the phone switches MFA on
//   POST /api/mfa/verify          { code }  the second step of every login once MFA is on
//
// How login works with MFA:
// 1. Password (Admin) or Google (students) as before. That gives a session whose TOTP step is not done.
// 2. If MFA is on for the account, every route after requireMfaStep (cups, moderation, admin) answers
//    403 until POST /api/mfa/verify gets a right code. /api/me says mfaPending, so the app asks for it.
// 3. Verifier, Moderator and Admin MUST have MFA: requirePerm() refuses their extra powers in any
//    session that hasn't passed the TOTP step (backend/permissions.js). Their Sipper base stays open,
//    so they can still sign in and set MFA up.
//
// Security notes:
// - Codes are rate limited per IP and per account (scope 'mfa', backend/rateLimit.js): 5 wrong codes in
//   a row, then 429. A 6-digit code has a million values; this stops guessing.
// - A secret can't be replaced once MFA is on (403), or someone with a stolen session could swap in
//   their own phone. Resetting MFA is an Admin runbook tool (WP 5.2), after checking who is asking.
// - The secret is stored only as AES-256-GCM ciphertext (users.totp_secret_enc) and is never logged;
//   codes are never logged either (CLAUDE.md rules 4 and 6).
// - Left for WP 3.5 (Habiba): replay protection with users.last_totp_step (checkCode already returns
//   the step), a fresh session token after this step, step-up and recovery codes.

import { Router } from 'express';
import { query } from '../db/connection.js';
import { validate } from '../validate.js';
import { mfaCode, noBody, noQuery } from '../schemas.js';
import { rateLimit } from '../rateLimit.js';
import { checkCode, newSecret, openSecret, qrDataUrl, sealSecret } from '../mfa.js';
import { markMfaPassed } from '../session.js';
import { logSafe, publicMessage } from '../log.js';

const router = Router();

const reply = (req, res, status) => res.status(status).json({ error: publicMessage(status), requestId: req.id });

// The stored secret, decrypted, or null if there is none yet.
async function secretOf(userId) {
  const { rows } = await query('SELECT totp_secret_enc FROM users WHERE id = $1', [userId]);
  return rows[0]?.totp_secret_enc ? openSecret(rows[0].totp_secret_enc) : null;
}

// ---------- enrolment ----------

router.post('/mfa/enrol', validate({ query: noQuery, body: noBody }), async (req, res) => {
  if (!req.user) return reply(req, res, 401);
  if (req.user.mfaEnabled) return reply(req, res, 403); // never swap the secret of a live MFA account

  const { secret, otpauthUrl } = newSecret(req.user.handle);
  // Saved now, switched on only after the first right code. Starting again replaces it.
  await query('UPDATE users SET totp_secret_enc = $2 WHERE id = $1 AND NOT mfa_enabled', [req.user.id, sealSecret(secret)]);
  logSafe('mfa.enrol-started', { requestId: req.id, actorId: req.user.id });
  // The secret goes to this browser once, to show as a QR code (and as text, for typing it in by hand).
  // API replies are Cache-Control: no-store, so it isn't kept in any cache.
  res.json({ qr: await qrDataUrl(otpauthUrl), secret });
});

router.post(
  '/mfa/enrol/confirm',
  validate({ query: noQuery, body: mfaCode }),
  rateLimit('mfa', { accountOf: (req) => req.user?.id }),
  async (req, res) => {
    if (!req.user) return reply(req, res, 401);
    if (req.user.mfaEnabled) return reply(req, res, 403);
    const secret = await secretOf(req.user.id);
    if (!secret) return reply(req, res, 400); // enrolment wasn't started

    if (checkCode(secret, req.valid.body.code) === null) {
      await req.rateLimit.fail();
      logSafe('mfa.enrol-confirm', { requestId: req.id, actorId: req.user.id, outcome: 'wrong-code' }, 'warn');
      return reply(req, res, 401);
    }
    await req.rateLimit.succeed();
    await query('UPDATE users SET mfa_enabled = true WHERE id = $1 AND totp_secret_enc IS NOT NULL', [req.user.id]);
    // The right code was just typed in this session, so it counts as this session's TOTP step.
    // Every OTHER session of this account now has to pass the step too (requireMfaStep).
    await markMfaPassed(req);
    logSafe('mfa.enrolled', { requestId: req.id, actorId: req.user.id });
    res.status(204).end();
  },
);

// ---------- the login step ----------

router.post(
  '/mfa/verify',
  validate({ query: noQuery, body: mfaCode }),
  rateLimit('mfa', { accountOf: (req) => req.user?.id }),
  async (req, res) => {
    if (!req.user) return reply(req, res, 401);
    if (!req.user.mfaEnabled) return reply(req, res, 403);
    if (req.user.mfaPassed) return res.status(204).end();

    const secret = await secretOf(req.user.id);
    if (!secret || checkCode(secret, req.valid.body.code) === null) {
      await req.rateLimit.fail();
      logSafe('auth.mfa', { requestId: req.id, actorId: req.user.id, outcome: 'failure' }, 'warn');
      return reply(req, res, 401);
    }
    await req.rateLimit.succeed();
    await markMfaPassed(req);
    logSafe('auth.mfa', { requestId: req.id, actorId: req.user.id, outcome: 'success' });
    res.status(204).end();
  },
);

// Gate, mounted in app.js before the cup and admin routes: once MFA is on for an account, a session
// that hasn't passed the TOTP step can't use them (403). Like requireProfile for "About you".
export function requireMfaStep(req, res, next) {
  if (req.user?.mfaEnabled && !req.user.mfaPassed) return reply(req, res, 403);
  next();
}

export default router;
