# TOTP MFA (WP 3.1)

Brief requirement 3. Code in `backend/mfa.js` (secrets, QR codes, checking a code) and
`backend/routes/mfa.js` (enrolment and the login step). Tests: `backend/mfa.test.js`, `backend/mfa-flow.test.js`.

## How it works

A secret is shared once between our server and the user's phone (as a QR code). After that, both work
out the same 6-digit code from the secret and the clock, new every 30 seconds (RFC 6238). The code
proves the person has the phone, so a stolen password or Google account alone is not enough.

| Step | Route | What happens |
|---|---|---|
| Set up | `POST /api/mfa/enrol` | A new secret, stored encrypted, shown once as a QR code. Not on yet. |
| Confirm | `POST /api/mfa/enrol/confirm` `{ code }` | The first valid code switches MFA on, rotates the session, and returns eight recovery codes. |
| Every login | `POST /api/mfa/verify` `{ code }` | After the password (Admin) or Google (students), until the code is right, every cup, moderation and admin route answers 403. |

- **Who must use it:** Verifier, Moderator and Admin (`MFA_ROLES`). Until their session passes the code,
  `requirePerm()` refuses their extra powers; reading, reacting and reporting stay open so they can set
  MFA up. Anyone else may turn it on in Account.
- **Per session:** a code typed on one device never unlocks another (`sessions.mfa_at`).
- **Window ±1 step:** a phone clock up to 30 seconds off still works.

## Security choices

- The secret is AES-256-GCM ciphertext at rest (`users.totp_secret_enc`) and is never logged; codes are
  never logged either (CLAUDE.md rules 4 and 6).
- Wrong codes are rate limited per IP and per account: 5 in a row, then 429 (a code has only a million values).
- Once MFA is on, the secret can't be replaced through the app (403), so a stolen session can't swap in
  another phone. An Admin can reset a student's MFA after identity verification and a fresh authenticator code.
- Fail closed: a session counts as "passed" only if `mfaPassed` is exactly `true`.
- The QR code is drawn on our server, never by an online QR service (which would see the secret).
- The label in the authenticator app is the handle, never the email.

## Hardening and recovery (WP 3.5)

- The database records the last accepted TOTP time step on the account. Concurrent requests cannot both use the same step. Completing MFA replaces the old session token without extending the session lifetime.
- Password changes, role changes, and student MFA resets require a fresh authenticator code on the action itself. Use the next code if you just signed in. Recovery codes can complete sign-in, while privileged changes require the authenticator.
- Save the eight recovery codes shown when enabling MFA. Each code works once and is stored as a bcrypt hash with a short lookup prefix. To replace the set, open **Account > Recovery codes** and enter a fresh authenticator code. The previous set is revoked.
- To recover a student's account after verifying their identity, use **Admin > Reset MFA** on the account. This clears the authenticator secret, revokes recovery codes and sessions, and adds an audit entry. Staff must enrol again before using privileged tools.
- Keep `data:` in the CSP image sources so the locally generated QR code can display.

## Step-up grace window ("Verified for 5 minutes")

Sensitive changes need an authenticator code (step-up). Asking for a new code on every click annoys
people and slows an Admin down in an incident, so after one code the same session gets a short window.

| Action | Needs |
|---|---|
| Change role, Disable, Sign out a user or a role, Reset MFA, grant / suspend posting | A code typed in **this session** in the last **5 minutes** (`requireRecentMfa`) |
| Change password, new recovery codes | **Always** a new code (`requireFreshMfa`): credential changes |

How it works: `sessions.mfa_at` already records the last TOTP check of a session. The session lookup
works out how many seconds are left of the 5 minutes after it (`stepUpSecondsLeft`). A step-up route
accepts a request without a code while that is above 0; a code, when sent, is always checked.

Why it is still safe:
- **Per session, never per account.** Another browser, or a cookie stolen before the code, gets nothing.
- **Fixed length.** 5 minutes from the code; actions don't extend it, so it can't be kept open forever.
  (GitHub's sudo mode uses 2 hours and extends with use; we chose shorter and fixed because these
  actions lock people out.) Login with MFA starts a window too, as on GitHub.
- **The user decides.** Unticking "Don't ask again for 5 minutes" sends `X-MFA-Remember: 0` and ends the
  window right after that action. **Lock** on the Verified chip (`POST /api/mfa/lock`) ends it any time.
  Logout, sign-out and role changes end the whole session.
- **Nothing else changes.** `requirePerm` still checks every request, every action is audited with who
  did it, and the step-up log line says whether a code or the window was used (`mfa.step-up`,
  `method: code | grace`).
- **No schema change:** ending the window just moves `mfa_at` back past the 5 minutes; it stays set, so
  the session still counts as having passed MFA.

Tests: `backend/stepup-grace.test.js`.

## Setting MFA up at sign-in, with 3 skips (schema v10)

Every account without MFA sees a **Two-step sign-in** screen after signing in (students see it after
"About you"). It offers **Set up MFA** and **Skip for now**.

- **Skip works for 3 sign-ins per account.** The screen says how many are left. After the third, Skip is
  gone and the app is blocked until MFA is on. The public feed, `/api/me`, logout and the MFA setup
  routes stay open, so they can always finish setting it up or sign out.
- **Skipping again in the same sign-in costs nothing.** The "skipped" mark is on the session
  (`sessions.mfa_setup_skipped`); a new sign-in shows the screen again.
- **The count is on the server** (`users.mfa_skips`, CHECK 0 to 3 in the database), so clearing the
  browser or using another device doesn't reset it. One `UPDATE ... WHERE mfa_skips < 3` checks and
  spends a skip, so two tabs at once can't both get the last one.
- **Moderator and Admin powers are unchanged.** They may skip the screen, but `requirePerm` still refuses
  their extra powers until MFA is on (fail closed). Skipping only means they can read, react and report.
- **After an Admin's Reset MFA there is no Skip.** The reset sets `mfa_skips` to 3, so the person must set
  up the new authenticator at the next sign-in (runbook scenario B).
- Existing accounts start with 3 skips when the database is upgraded to v10.

Server: `POST /api/mfa/skip` and the `requireMfaSetup` gate in `backend/routes/mfa.js`; `/api/me` gives
`mfaSetupPrompt` and `mfaSkipsLeft`. Screen: `MfaSetupPrompt` in `frontend/src/views/Mfa.jsx`.
Tests: `backend/mfa-skip.test.js`.

