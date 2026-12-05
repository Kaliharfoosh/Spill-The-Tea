// Login sessions (WP 2.1). ASVS-SESS-01, SESS-02, SESS-04, spec 2.3.
//
// How it works:
// - At login we make a random 256-bit token and put it in the `__Host-sid` cookie. The database keeps
//   only the SHA-256 of the token, so a stolen copy of the sessions table can't be used to log in.
// - On every request, loadSession() hashes the cookie, finds the session and sets req.user. Sessions
//   live in the database, not in memory, because Vercel functions share no memory.
// - A session ends after 30 minutes without a request (idle) or 12 hours after login (absolute),
//   on logout, and whenever the user's session_version changes (role change, password change,
//   account disabled): bumping that number signs the user out everywhere at once.
// - A NEW token is made at every login, so a token planted before login is useless (session fixation).
//
// The cookie: HttpOnly (page scripts can't read it, so an XSS can't steal it), Secure (HTTPS only),
// SameSite=Strict (not sent on requests started by other sites, CSRF), Path=/ and the __Host- prefix
// (the browser refuses it unless it is Secure, Path=/ and has no Domain, so a subdomain can't set it).

import { createHash, randomBytes } from 'node:crypto';
import { query } from './db/connection.js';
import { logSafe } from './log.js';
import { effectiveRole } from './roleGrants.js';

export const SESSION_COOKIE = '__Host-sid';
export const IDLE_MINUTES = 30;
export const ABSOLUTE_HOURS = 12;
// Step-up grace ("sudo mode", as on GitHub): after a code is typed in this session, account actions
// need no new code for this many minutes. Fixed from the code, never extended by the actions themselves.
export const STEP_UP_GRACE_MINUTES = 5;
// MFA setup can be skipped at sign-in this many times per account (routes/mfa.js POST /mfa/skip).
// The database's CHECK on users.mfa_skips holds the same limit.
export const MFA_SKIPS = 3;

const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: true,
  sameSite: 'strict',
  path: '/',
  maxAge: ABSOLUTE_HOURS * 60 * 60 * 1000, // the browser drops it too; the server check is what counts
};

export function hashToken(token) {
  return createHash('sha256').update(token).digest('hex');
}

// Read one cookie from the Cookie header. We parse it ourselves instead of adding a package.
export function readCookie(req, name) {
  const header = req.headers.cookie;
  if (!header) return undefined;
  for (const part of header.split(';')) {
    const at = part.indexOf('=');
    if (at > 0 && part.slice(0, at).trim() === name) return part.slice(at + 1).trim();
  }
  return undefined;
}

// Create a session row for this user and return the raw token (only ever sent in the cookie).
export async function startSession(userId, { mfaPassed = false } = {}) {
  const token = randomBytes(32).toString('base64url');
  await query(
    `INSERT INTO sessions (token_hash, user_id, session_version, mfa_at)
     SELECT $1, id, session_version, CASE WHEN $3 AND mfa_enabled THEN now() END
     FROM users WHERE id = $2 AND NOT disabled`,
    [hashToken(token), userId, mfaPassed],
  );
  return token;
}

export function setSessionCookie(res, token) {
  res.cookie(SESSION_COOKIE, token, COOKIE_OPTIONS);
}

export function clearSessionCookie(res) {
  const { maxAge, ...options } = COOKIE_OPTIONS;
  res.clearCookie(SESSION_COOKIE, options);
}

// Log in: always a brand-new token (ASVS-SESS-01), set as the cookie.
export async function logIn(res, userId, options) {
  const token = await startSession(userId, options);
  setSessionCookie(res, token);
  return token;
}

// Sign this user out on every device: their old sessions stop matching session_version and are
// deleted. Used on password change, role change and account disable (ASVS-SESS-04).
export async function endAllSessions(userId) {
  await query('UPDATE users SET session_version = session_version + 1 WHERE id = $1', [userId]);
  await query('DELETE FROM sessions WHERE user_id = $1', [userId]);
}

export async function endSession(req, res) {
  if (req.sessionHash) await query('DELETE FROM sessions WHERE token_hash = $1', [req.sessionHash]);
  clearSessionCookie(res);
}

// Middleware: sets req.user for a valid session, or leaves it empty. Routes never trust anything
// else to say who the user is; requirePerm() answers 401 when req.user is empty.
export async function loadSession(req, res, next) {
  const token = readCookie(req, SESSION_COOKIE);
  // A real token is 43 base64url characters. Anything else is junk: don't even query for it.
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) return next();

  const tokenHash = hashToken(token);
  const { rows } = await query(
    `SELECT u.id, u.handle, u.role, u.role_version, u.mfa_enabled, u.stats_consent, u.mfa_skips, s.mfa_setup_skipped,
            u.password_hash IS NOT NULL AS has_password,
            u.birth_year_enc IS NULL AS no_birth_year,
            s.mfa_at IS NOT NULL AS mfa_passed,
            -- Step-up grace (routes/mfa.js requireRecentMfa): seconds left of the window that started
            -- with the last code typed in THIS session. 0 = none left, a code is needed again.
            GREATEST(0, ceil(extract(epoch FROM s.mfa_at + make_interval(mins => $4) - now())))::int AS step_up_left,
            (s.session_version = u.session_version AND NOT u.disabled) AS current,
            (s.created_at > now() - make_interval(hours => $2)
             AND s.last_seen_at > now() - make_interval(mins => $3)) AS fresh
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = $1`,
    [tokenHash, ABSOLUTE_HOURS, IDLE_MINUTES, STEP_UP_GRACE_MINUTES],
  );
  const row = rows[0];

  if (!row || !row.current || !row.fresh) {
    if (row) {
      await query('DELETE FROM sessions WHERE token_hash = $1', [tokenHash]);
      // Who it was is not logged: only that a session ended, and why.
      logSafe('session.ended', { requestId: req.id, reason: row.current ? 'timeout' : 'revoked' });
    }
    clearSessionCookie(res);
    return next();
  }

  // Idle timer: refresh at most once a minute, so reading the feed isn't a database write every time.
  await query(
    `UPDATE sessions SET last_seen_at = now() WHERE token_hash = $1 AND last_seen_at < now() - interval '1 minute'`,
    [tokenHash],
  );

  req.sessionHash = tokenHash;
  // PQ-ACIL Milestone B (backend/roleGrants.js): a Moderator or Admin keeps their powers only if their
  // role is backed by a valid dual-signed grant. With PQ_ENFORCE=enforce, an unsigned or tampered role
  // acts as 'sipper' for this request. Student roles and PQ_ENFORCE=off are unchanged.
  const role = await effectiveRole({ query }, { id: row.id, role: row.role, roleVersion: row.role_version }, req.id);
  req.user = {
    id: row.id,
    handle: row.handle,
    role,
    mfaEnabled: row.mfa_enabled,
    // Has THIS session passed the TOTP step (WP 3.1)? Always true or false, never missing: requirePerm
    // treats anything but true as "no", so a privileged role without MFA is refused (fail closed).
    mfaPassed: row.mfa_passed === true,
    // How many seconds this session may still do step-up actions without a new code (0 = none).
    stepUpSecondsLeft: row.mfa_passed === true ? Number(row.step_up_left) || 0 : 0,
    statsConsent: row.stats_consent,
    // MFA setup at sign-in (v10): skips left for this account, and whether THIS sign-in skipped.
    mfaSkipsLeft: Math.max(0, MFA_SKIPS - Number(row.mfa_skips)),
    mfaSetupSkipped: row.mfa_setup_skipped === true,
    signIn: row.has_password ? 'password' : 'google',
    // Students must fill in "About you" (birth year, 18+) before they can do anything else (WP 2.1).
    needsProfile: !row.has_password && row.no_birth_year,
  };
  next();
}

// Rotate the existing session without extending its absolute lifetime.
export async function rotateMfaSession(db, sessionHash) {
  const token = randomBytes(32).toString('base64url');
  const { rows } = await db.query(
    `UPDATE sessions AS s SET token_hash = $2, mfa_at = now()
     FROM users AS u WHERE s.token_hash = $1 AND s.user_id = u.id
       AND s.session_version = u.session_version AND NOT u.disabled AND u.mfa_enabled
     RETURNING s.user_id`,
    [sessionHash, hashToken(token)],
  );
  return rows.length ? token : null;
}

// Expired sessions are deleted once a day (cron route in backend/routes/cron.js).
export async function pruneSessions() {
  await query(
    `DELETE FROM sessions
     WHERE created_at < now() - make_interval(hours => $1) OR last_seen_at < now() - make_interval(mins => $2)`,
    [ABSOLUTE_HOURS, IDLE_MINUTES],
  );
}

// Start (remember = true) or end (remember = false) this session's step-up grace window.
// mfa_at stays set either way, so the session still counts as having passed MFA; ending the window
// just moves the time back past it, so the next account action asks for a code again.
export async function setStepUpWindow(sessionHash, remember) {
  await query(
    `UPDATE sessions SET mfa_at = CASE WHEN $2 THEN now() ELSE now() - make_interval(mins => $3) END
     WHERE token_hash = $1 AND mfa_at IS NOT NULL`,
    [sessionHash, remember, STEP_UP_GRACE_MINUTES + 1],
  );
}
