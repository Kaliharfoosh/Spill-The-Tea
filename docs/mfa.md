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
