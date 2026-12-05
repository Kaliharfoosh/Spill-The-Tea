// Routes about the logged-in account (WP 2.1): who am I, log out, "About you" and the stats choice.
// Shared by students (Google sign-in) and Admins (password login).

import { Router } from 'express';
import { validate } from '../validate.js';
import { aboutYou, noBody, noQuery, statsChoice } from '../schemas.js';
import { query } from '../db/connection.js';
import { sealAccountField } from '../pq/accountSeal.js';
import { PERMISSIONS, needsMfa } from '../permissions.js';
import { clearSessionCookie, endSession } from '../session.js';
import { logSafe, publicMessage } from '../log.js';

const router = Router();

// What the React app needs to draw the right screens. The permission list is for hiding buttons
// only: every route still checks with requirePerm() (hiding a button is never the check).
// No email, no Google data and no id: the app doesn't need them, so the API doesn't send them.
router.get('/me', validate({ query: noQuery }), (req, res) => {
  if (!req.user) return res.status(401).json({ error: publicMessage(401), requestId: req.id });
  const { handle, role, signIn, needsProfile, statsConsent, mfaEnabled, mfaPassed, stepUpSecondsLeft, mfaSkipsLeft, mfaSetupSkipped } = req.user;
  // WP 3.1: waiting for the TOTP code of this login, so nothing else is allowed yet.
  const mfaPending = mfaEnabled && !mfaPassed;
  // No MFA and this sign-in hasn't skipped the setup screen yet (v10): show it, nothing else allowed.
  const mfaSetupPrompt = !needsProfile && !mfaEnabled && !mfaSetupSkipped;
  // Moderator and Admin get only the Sipper base until this session passes MFA (requirePerm
  // refuses the rest anyway; this just keeps the buttons in step).
  const permissions = needsProfile || mfaPending || mfaSetupPrompt ? [] : needsMfa(role) && !mfaPassed ? PERMISSIONS.sipper : PERMISSIONS[role];
  res.json({
    handle,
    role,
    signIn,
    needsProfile,
    statsConsent,
    mfaEnabled,
    mfaRequired: needsMfa(role),
    mfaPending,
    permissions,
    // Seconds left in which account actions need no new code (step-up grace, routes/mfa.js).
    stepUpSecondsLeft: mfaPending ? 0 : stepUpSecondsLeft,
    mfaSetupPrompt,
    mfaSkipsLeft: mfaEnabled ? 0 : mfaSkipsLeft,
  });
});

// Ends this session on the server (the row is deleted), not just in the browser (ASVS-SESS-04).
router.post('/auth/logout', validate({ query: noQuery, body: noBody }), async (req, res) => {
  await endSession(req, res);
  res.status(204).end();
});

export const MIN_AGE = 18;

// The three opt-in stats fields, sealed for the offline account key (schema v13: the app can't read
// them back), or all empty without consent. The database's stats_only_with_consent constraint
// refuses any other combination as well.
function statsColumns(userId, { statsConsent, faculty, studyYear, gender }) {
  if (!statsConsent) return [false, null, null, null];
  return [
    true,
    sealAccountField(userId, 'faculty', faculty),
    sealAccountField(userId, 'study_year', studyYear),
    sealAccountField(userId, 'gender', gender),
  ];
}

// First sign-in: "About you". Only once, only for students who haven't filled it in yet.
// Under 18: refused, and the account just created is deleted, so we keep nothing about a minor.
router.post('/me/profile', validate({ query: noQuery, body: aboutYou }), async (req, res) => {
  if (!req.user) return res.status(401).json({ error: publicMessage(401), requestId: req.id });
  if (!req.user.needsProfile) return res.status(403).json({ error: publicMessage(403), requestId: req.id });

  const { birthYear } = req.valid.body;
  // By year only: someone turning 18 later this year is let in a few months early. We don't ask for
  // the full birth date because we don't need it (data minimisation).
  if (new Date().getFullYear() - birthYear < MIN_AGE) {
    await query('DELETE FROM users WHERE id = $1', [req.user.id]); // sessions go with it (ON DELETE CASCADE)
    clearSessionCookie(res);
    logSafe('account.refused-under-18', { requestId: req.id });
    return res.status(403).json({ error: 'Spill The Tea is only for students aged 18 or over', requestId: req.id });
  }

  await query(
    `UPDATE users SET birth_year_enc = $2, stats_consent = $3, faculty_enc = $4, study_year_enc = $5, gender_enc = $6,
            stats_consent_at = CASE WHEN $3 THEN now() END
     WHERE id = $1 AND birth_year_enc IS NULL`,
    [req.user.id, sealAccountField(req.user.id, 'birth_year', String(birthYear)), ...statsColumns(req.user.id, req.valid.body)],
  );
  res.status(204).end();
});

// Settings: join the anonymised stats later, or withdraw. Withdrawing erases faculty, year and gender
// in the same update (Law 151/2020: consent can be withdrawn as easily as it was given).
router.put('/me/stats', validate({ query: noQuery, body: statsChoice }), async (req, res) => {
  if (!req.user) return res.status(401).json({ error: publicMessage(401), requestId: req.id });
  if (req.user.signIn !== 'google' || req.user.needsProfile) {
    return res.status(403).json({ error: publicMessage(403), requestId: req.id });
  }
  await query(
    `UPDATE users SET stats_consent = $2, faculty_enc = $3, study_year_enc = $4, gender_enc = $5,
            stats_consent_at = CASE WHEN $2 THEN now() END
     WHERE id = $1`,
    [req.user.id, ...statsColumns(req.user.id, req.valid.body)],
  );
  res.status(204).end();
});

// Students who haven't filled in "About you" can only use the routes above, log out and sign in
// again. Everything mounted after this gate (cups, moderation) answers 403 until they do.
export function requireProfile(req, res, next) {
  if (req.user?.needsProfile) return res.status(403).json({ error: publicMessage(403), requestId: req.id });
  next();
}

export default router;
