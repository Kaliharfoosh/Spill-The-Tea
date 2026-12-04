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
// 3. Moderator and Admin MUST have MFA: requirePerm() refuses their extra powers in any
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
// - WP 3.5 consumes each TOTP time step once across all sessions.

import { randomBytes } from 'node:crypto';
import { Router } from 'express';
import { query, transaction } from '../db/connection.js';
import { validate } from '../validate.js';
import { mfaCode, mfaLoginCode, noBody, noQuery } from '../schemas.js';
import { rateLimit } from '../rateLimit.js';
import { checkCode, newSecret, openSecret, qrDataUrl, sealSecret } from '../mfa.js';
import { MFA_SKIPS, STEP_UP_GRACE_MINUTES, hashToken, rotateMfaSession, setSessionCookie, setStepUpWindow } from '../session.js';
import { checkPassword, hashPassword } from '../passwords.js';
import { logSafe, publicMessage } from '../log.js';

const router = Router();

const reply = (req, res, status) => res.status(status).json({ error: publicMessage(status), requestId: req.id });

// Compare the encrypted secret too, so a concurrent restart or reset cannot validate an old key.
async function consumeTotp(db, req, code, enrol = false) {
  const { rows: [account] } = await db.query(
    'SELECT totp_secret_enc FROM users WHERE id = $1', [req.user.id],
  );
  const encrypted = account?.totp_secret_enc;
  if (!encrypted) return null;
  const step = checkCode(openSecret(encrypted), code);
  if (step === null) return null;

  const { rows } = await db.query(
    `UPDATE users SET last_totp_step = $3, mfa_enabled = true
     WHERE id = $1 AND totp_secret_enc = $2 AND NOT disabled AND mfa_enabled <> $4
       AND (last_totp_step IS NULL OR last_totp_step < $3)
       AND EXISTS (SELECT 1 FROM sessions
         WHERE token_hash = $5 AND user_id = users.id AND session_version = users.session_version)
     RETURNING id`,
    [req.user.id, encrypted, step, enrol, req.sessionHash],
  );
  return rows.length === 1 ? step : null;
}

function withMfaLimit() {
  return rateLimit('mfa', { accountOf: (req) => req.user?.id });
}

// Step-up for sensitive changes (CLAUDE.md rule 5, spec 2.2). Two strengths:
//
//   requireFreshMfa   ALWAYS a new code in X-MFA-Code. For credential changes (password, new recovery
//                     codes): OWASP asks for re-authentication on every credential change.
//   requireRecentMfa  a new code, OR a code typed in THIS session in the last STEP_UP_GRACE_MINUTES
//                     ("sudo mode", like GitHub). For account actions (roles, disable, sign out, MFA
//                     reset, posting access), so an Admin handling an incident isn't asked six times.
//
// The grace window, and why it is still safe:
// - It is per session (sessions.mfa_at), never per account: another browser or a stolen cookie from
//   before the code gets nothing.
// - It is fixed at 5 minutes from the code. Actions don't extend it, so it can't be kept open forever.
// - The person chooses: "X-MFA-Remember: 0" (the dialog's checkbox unticked) ends it at once, and
//   POST /api/mfa/lock ends it any time. Logout, sign-out and role changes end the session itself.
// - Every action is still checked by requirePerm and written to the audit log with who did it.
// Refusals that a code would fix carry "X-Step-Up: required", so the app knows to ask for one.
function needCode(req, res, message) {
  res.set('X-Step-Up', 'required');
  return res.status(403).json({ error: message, requestId: req.id });
}

function checkStepUp({ allowGrace }) {
  return async function stepUp(req, res, next) {
    if (!req.user) return reply(req, res, 401);
    if (!req.user.mfaEnabled || !req.user.mfaPassed) {
      return res.status(403).json({ error: 'Complete MFA before continuing.', requestId: req.id });
    }
    const code = req.get('X-MFA-Code');
    if (code === undefined && allowGrace && req.user.stepUpSecondsLeft > 0) {
      logSafe('mfa.step-up', { requestId: req.id, actorId: req.user.id, method: 'grace', route: req.path });
      res.set('X-Step-Up-Seconds', String(req.user.stepUpSecondsLeft));
      return next();
    }
    if (!/^[0-9]{6}$/.test(code ?? '')) return needCode(req, res, 'Enter a fresh authenticator code.');

    const step = await consumeTotp({ query }, req, code);
    if (step === null) {
      await req.rateLimit.fail();
      return needCode(req, res, 'Use a fresh authenticator code and try again.');
    }
    await req.rateLimit.succeed();
    req.freshMfaStep = step;
    logSafe('mfa.step-up', { requestId: req.id, actorId: req.user.id, method: 'code', route: req.path });

    // Account actions: start the grace window, unless the person asked to be asked every time.
    // Credential changes (requireFreshMfa) leave the window as it was.
    if (allowGrace) {
      const remember = req.get('X-MFA-Remember') !== '0';
      await setStepUpWindow(req.sessionHash, remember);
      res.set('X-Step-Up-Seconds', String(remember ? STEP_UP_GRACE_MINUTES * 60 : 0));
    }
    next();
  };
}

export const requireFreshMfa = [withMfaLimit(), checkStepUp({ allowGrace: false })];
export const requireRecentMfa = [withMfaLimit(), checkStepUp({ allowGrace: true })];

// "Lock now": end this session's grace window, so the next account action asks for a code again.
router.post('/mfa/lock', validate({ query: noQuery, body: noBody }), async (req, res) => {
  if (!req.user) return reply(req, res, 401);
  await setStepUpWindow(req.sessionHash, false);
  logSafe('mfa.step-up-locked', { requestId: req.id, actorId: req.user.id });
  res.status(204).end();
});

async function consumeRecovery(db, req, rawCode) {
  const code = rawCode.toLowerCase();
  const { rows: candidates } = await db.query(
    `SELECT id, code_hash FROM recovery_codes
     WHERE user_id = $1 AND used_at IS NULL AND split_part(code_hash, ':', 1) = $2`,
    [req.user.id, recoveryLookup(code)],
  );
  let matched;
  for (const candidate of candidates) {
    if (await checkPassword(code, candidate.code_hash.split(':')[1])) {
      matched = candidate.id;
      break;
    }
  }
  if (!matched) return false;
  const { rows } = await db.query(
    `UPDATE recovery_codes SET used_at = now()
     WHERE user_id = $1 AND id = $2 AND used_at IS NULL
       AND EXISTS (SELECT 1 FROM users u JOIN sessions s ON s.user_id = u.id
         WHERE u.id = $1 AND u.mfa_enabled AND NOT u.disabled
           AND s.token_hash = $3 AND s.session_version = u.session_version)
     RETURNING id`,
    [req.user.id, matched, req.sessionHash],
  );
  return rows.length === 1;
}

// A short lookup keeps a failed guess from running bcrypt against every unused code.
function recoveryLookup(code) {
  return hashToken(code).slice(0, 12);
}

async function newRecoveryCodes() {
  const codes = Array.from({ length: 8 }, () => randomBytes(16).toString('hex'));
  const hashes = await Promise.all(codes.map(async (code) => `${recoveryLookup(code)}:${await hashPassword(code)}`));
  return { codes, hashes };
}

async function saveRecoveryCodes(db, userId, hashes) {
  await db.query('DELETE FROM recovery_codes WHERE user_id = $1', [userId]);
  await db.query(
    `INSERT INTO recovery_codes (user_id, code_hash)
     SELECT $1, code_hash FROM unnest($2::text[]) AS codes(code_hash)`,
    [userId, hashes],
  );
}

// Consume the proof and rotate the session together. A revoked session cannot burn a code.
const SESSION_REVOKED = new Error('MFA session was revoked');

async function finishMfa(req, res, prove, { recovery = false } = {}) {
  try {
    const token = await transaction(async (db) => {
      if (!(await prove(db))) return null;
      const rotated = await rotateMfaSession(db, req.sessionHash);
      if (!rotated) throw SESSION_REVOKED;
      if (recovery) {
        // Recovery may follow a lost device. Only the newly recovered session survives.
        await db.query('DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2',
          [req.user.id, hashToken(rotated)]);
      }
      return rotated;
    });
    if (!token) return false;
    setSessionCookie(res, token);
    return true;
  } catch (error) {
    if (error === SESSION_REVOKED) return false;
    throw error;
  }
}

// Existing MFA accounts can create a set after proving a fresh authenticator code.
router.post('/mfa/recovery-codes', validate({ query: noQuery, body: noBody }), requireFreshMfa, async (req, res) => {
  const { codes, hashes } = await newRecoveryCodes();
  const saved = await transaction(async (db) => {
    const { rows } = await db.query(
      `SELECT id FROM users
       WHERE id = $1 AND mfa_enabled AND NOT disabled AND last_totp_step = $3
         AND EXISTS (SELECT 1 FROM sessions
           WHERE token_hash = $2 AND user_id = users.id AND session_version = users.session_version)
       FOR UPDATE`,
      [req.user.id, req.sessionHash, req.freshMfaStep],
    );
    if (!rows.length) return false;
    await saveRecoveryCodes(db, req.user.id, hashes);
    return true;
  });
  if (!saved) return reply(req, res, 403);
  res.json({ codes });
});

// ---------- enrolment ----------

router.post('/mfa/enrol', validate({ query: noQuery, body: noBody }), async (req, res) => {
  if (!req.user) return reply(req, res, 401);
  if (req.user.mfaEnabled) return reply(req, res, 403); // never swap the secret of a live MFA account

  const { secret, otpauthUrl } = newSecret(req.user.handle);
  // Saved now, switched on only after the first right code. Starting again replaces it.
  const { rows } = await query(
    `UPDATE users SET totp_secret_enc = $2 WHERE id = $1 AND NOT mfa_enabled AND NOT disabled
      AND EXISTS (SELECT 1 FROM sessions WHERE token_hash = $3 AND user_id = users.id
        AND session_version = users.session_version) RETURNING id`,
    [req.user.id, sealSecret(secret), req.sessionHash],
  );
  if (!rows.length) return reply(req, res, 403);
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
    const { rows: [account] } = await query('SELECT totp_secret_enc FROM users WHERE id = $1', [req.user.id]);
    if (!account?.totp_secret_enc) return reply(req, res, 400);
    const { code } = req.valid.body;
    const step = checkCode(openSecret(account.totp_secret_enc), code);
    const recovery = step === null ? null : await newRecoveryCodes();
    const accepted = recovery && await finishMfa(req, res, async (db) => {
      if ((await consumeTotp(db, req, code, true)) === null) return false;
      await saveRecoveryCodes(db, req.user.id, recovery.hashes);
      return true;
    });
    if (!accepted) {
      await req.rateLimit.fail();
      logSafe('mfa.enrol-confirm', { requestId: req.id, actorId: req.user.id, outcome: 'wrong-code' }, 'warn');
      return reply(req, res, 401);
    }
    await req.rateLimit.succeed();
    logSafe('mfa.enrolled', { requestId: req.id, actorId: req.user.id });
    res.json({ codes: recovery.codes });
  },
);

// ---------- the login step ----------

router.post(
  '/mfa/verify',
  validate({ query: noQuery, body: mfaLoginCode }),
  rateLimit('mfa', { accountOf: (req) => req.user?.id }),
  async (req, res) => {
    if (!req.user) return reply(req, res, 401);
    if (!req.user.mfaEnabled) return reply(req, res, 403);
    if (req.user.mfaPassed) return res.status(204).end();

    const { code } = req.valid.body;
    const accepted = await finishMfa(req, res, async (db) =>
      code.length === 6 ? (await consumeTotp(db, req, code)) !== null : consumeRecovery(db, req, code),
      { recovery: code.length !== 6 });
    if (!accepted) {
      await req.rateLimit.fail();
      logSafe('auth.mfa', { requestId: req.id, actorId: req.user.id, outcome: 'failure' }, 'warn');
      return reply(req, res, 401);
    }
    await req.rateLimit.succeed();
    logSafe('auth.mfa', { requestId: req.id, actorId: req.user.id, outcome: 'success', method: code.length === 6 ? 'totp' : 'recovery' });
    res.status(204).end();
  },
);

// ---------- setting MFA up at sign-in, with up to 3 skips ----------
//
// Every account without MFA sees the setup screen after signing in (after "About you" for students).
// "Skip for now" works for 3 sign-ins per account; after that there is no Skip and the app is blocked
// (requireMfaSetup below) until MFA is on. Moderator and Admin powers still need MFA from the start:
// skipping only hides the screen, requirePerm keeps refusing their extra powers (fail closed).
//
// Why on the server: a counter in the browser could be reset by clearing storage or using another
// browser. Here the count lives in users.mfa_skips (CHECK 0..3 in the database), and the "skipped"
// mark lives on this session only, so a new sign-in shows the screen again.
router.post('/mfa/skip', validate({ query: noQuery, body: noBody }), async (req, res) => {
  if (!req.user) return reply(req, res, 401);
  if (req.user.mfaEnabled) return reply(req, res, 403); // nothing to skip
  if (req.user.mfaSetupSkipped) return res.json({ skipsLeft: req.user.mfaSkipsLeft }); // already, this sign-in

  const skipsLeft = await transaction(async (db) => {
    // One statement checks and spends a skip, so two tabs clicking at once can't both get one free.
    const { rows } = await db.query(
      `UPDATE users SET mfa_skips = mfa_skips + 1
       WHERE id = $1 AND NOT mfa_enabled AND NOT disabled AND mfa_skips < $2
       RETURNING mfa_skips`,
      [req.user.id, MFA_SKIPS],
    );
    if (!rows.length) return null;
    await db.query('UPDATE sessions SET mfa_setup_skipped = true WHERE token_hash = $1', [req.sessionHash]);
    return MFA_SKIPS - rows[0].mfa_skips;
  });
  if (skipsLeft === null) {
    return res.status(403).json({ error: 'No skips left: set up MFA to continue.', requestId: req.id });
  }
  logSafe('mfa.setup-skipped', { requestId: req.id, actorId: req.user.id, skipsLeft });
  res.json({ skipsLeft });
});

// Gate, mounted in app.js after the MFA routes: an account without MFA must set it up, or skip for
// this sign-in, before using the app. The public feed, /me, logout and the MFA routes stay open.
export function requireMfaSetup(req, res, next) {
  if (req.user && !req.user.mfaEnabled && !req.user.mfaSetupSkipped) {
    return res.status(403).json({ error: 'Set up MFA, or skip it for now, to continue.', requestId: req.id });
  }
  next();
}

// Gate, mounted in app.js before the cup and admin routes: once MFA is on for an account, a session
// that hasn't passed the TOTP step can't use them (403). Like requireProfile for "About you".
export function requireMfaStep(req, res, next) {
  if (req.user?.mfaEnabled && !req.user.mfaPassed) return reply(req, res, 403);
  next();
}

export default router;
