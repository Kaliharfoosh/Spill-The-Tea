# Accounts, sessions and cup flows (WP 2.1, 2.2, 2.5)

Owner: Habiba. Code: `backend/session.js`, `backend/google.js`, `backend/passwords.js`, `backend/csrf.js`,
`backend/routes/` (`account.js`, `auth.js`, `google.js`, `feed.js`, `cups.js`, `cron.js`).
Tests: `session`, `auth`, `google`, `profile`, `cups`, `csrf`, `cron` (`backend/*.test.js`).

Controls: ASVS-AUTH-01..04, SESS-01, SESS-02, SESS-04, AC-01..04, API-02, API-04, LOG-01, LOG-02.

## Who signs in how

| Who | How | Password stored? |
|---|---|---|
| Students (Sipper, Spiller, Witness, Verifier, Moderator) | **Sign in with Google** (OpenID Connect) | None. The database refuses one (`one_way_to_sign_in`) |
| Admin | Username + password (+ TOTP from WP 3.1) | bcrypt, cost 12 |

There is no student sign-up form. Google sign-in finds the account by `HMAC(PEPPER, "google:" + sub)` or
creates it as a Spiller with a random handle. Google sign-in avoids exposing whether a student is registered.

## Google sign-in, step by step

```
Browser                         Our API                                  Google
  | GET /api/auth/google          |                                         |
  |------------------------------>| make state, nonce, PKCE verifier        |
  |   302 to Google + cookie      | cookie __Host-oauth = AES-GCM(them)     |
  |<------------------------------|                                         |
  |---------------- sign in, choose account ------------------------------>|
  |<--------------- 302 /api/auth/google/callback?code&state ---------------|
  |------------------------------>| state == cookie's state?                |
  |                               | code + verifier ----------------------->|
  |                               |<----------------------- signed ID token |
  |                               | check signature, aud, iss, exp (library)|
  |                               | check nonce, email_verified (ours)      |
  |   302 / + __Host-sid cookie   | find or create the account              |
  |<------------------------------|                                         |
```

- **state** stops login CSRF (someone logging you into *their* account).
- **nonce** stops an old ID token from being replayed.
- **PKCE** makes a stolen code useless without the verifier, which never leaves our server.
- Scopes are `openid email` only. Stored: `email_enc` (AES-GCM), `email_hash` (blind index),
  `google_sub_hash` (HMAC). Never the name, photo or Google's raw id.
- Every failure looks the same: back to `/?signin=failed`, no session, one rate-limit failure.

## "About you" (first sign-in)

- **Birth year, required:** the app is 18+. Under 18 → refused, and the account just created is deleted.
- **"Include me in anonymised campus stats", unticked by default.** Only if ticked: faculty, year,
  gender. All stored encrypted. Withdrawing in Account erases the three fields (Law 151/2020).
- Until it is done, every cup route answers 403 (`requireProfile` in `backend/routes/account.js`).

## Sessions

- Random 256-bit token in the `__Host-sid` cookie: HttpOnly, Secure, SameSite=Strict, Path=/.
- The database stores only `SHA-256(token)`, so a copy of `sessions` can't log anyone in.
- Ends after **30 min idle**, **12 h** after login, on logout (row deleted), and when the user's
  `session_version` changes: password change, role change, account disabled.
- A new token at every login and after a password change (no session fixation).

## CSRF and CORS

Every POST, PUT, PATCH and DELETE must carry `X-Requested-With: spill-the-tea`, or it gets 403
(`backend/csrf.js`). HTML forms on other sites can't add custom headers, and we send no CORS headers,
so other sites' scripts can't either. `frontend/src/api.js` adds the header to every call.

## Cup flows

| Route | Who (permission) | Notes |
|---|---|---|
| `GET /api/posts` | anyone | served cups only, fuzzy times, `witnessed` count, your own reaction if logged in |
| `POST /api/cups` | Spiller (`cups:create`) | starts `brewing`; stored with `authorTag(user, cup)`, no user id |
| `GET /api/cups/mine` | Spiller (`cups:edit-own`) | recomputes the tag for each cup; the server stores no list of whose cups are whose |
| `PUT /api/cups/:id` | Spiller, own, **brewing only** | editing a served cup would skip moderation |
| `DELETE /api/cups/:id` | Spiller, own | |
| `POST /api/cups/:id/reactions` | everyone logged in | one per user per cup (HMAC tag); again = undo; Witness reactions marked `witnessed` |
| `POST /api/cups/:id/report` | everyone logged in | one per user per cup (HMAC tag), same reply every time |
| `POST /api/cups/:id/verdict` | Verifier | served cups only |
| `GET /api/queue` | Moderator | brewing cups and served cups with open reports |
| `POST /api/cups/:id/serve` / `drain` | Moderator | checked against the current status by `requirePerm` and by the `posts_guard` trigger |
| `POST /api/cups/:id/reports/resolve` | Moderator | |
| `POST /api/users/promote-witness` | Moderator, Admin | Sipper → Witness only; ends the user's sessions |

`requirePerm()` runs **before** input validation on every route, so a role without the permission gets
401/403 whatever it sends. Ownership failures (another Spiller's cup) get 403 and are logged without the user.

## What the logs never contain

Cup created / edited / deleted and report events carry **no actor**. Student logins carry no user id
(an exact login time next to a user id could be matched with when a cup appeared, threat I2). Moderator,
Verifier and Admin actions carry the actor's id, because they are not authorship.

## Setting it up

`.env` locally, Vercel environment variables live (never the repo): `DATA_KEY`, `PEPPER`, `DEMO_PASSWORD`,
`ADMIN_HANDLE`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `APP_URL`, `CRON_SECRET`. See `.env.example`.

## Not yet (later WPs)

- TOTP for Admin, Verifier and Moderator: WP 3.1 (Mayan), replay protection and step-up: WP 3.5.
- Audit log rows (`logAudit`): WP 2.4 (Mayan), extra events: WP 2.6.
- Cup content encrypted at rest: WP 3.2.
- Rate limit on cup creation per account (threat D4).
