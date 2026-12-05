# Team tasks

Each task lives in its own files, so the three of us can work in parallel without merge conflicts.

**How to work** (full rules in `CONTRIBUTING.md`)
1. Get the latest code into your branch: `git switch main && git pull`, then
   `git switch mayan` (or `moaaz` / `habiba`) and `git merge main`.
2. Make your changes and test them: `npm test`, `npm run build`, and try it with `npm run dev`.
3. Commit and push your branch. Vercel builds a preview of it.
4. Open a **Pull Request** into `main` and fill in the template. Without the `gh` CLI, use
   `https://github.com/Kaliharfoosh/Spill-The-Tea/pull/new/<your-branch>`.
5. Wait for CI to be green (`test` and `secrets`), explain the change to a teammate in two minutes,
   then merge it yourself. GitHub needs no approval, but `main` blocks direct and force pushes.
   Every merge to `main` deploys to the live site.
6. Add a line to `BUILD_LOG.md` for what you built.
7. Using Claude in WebStorm? Tell it: *"Do Task A from docs/TASKS.md"*. It already reads
   `docs/project-rules.md` for the project rules.

---

## Task A: Mayan, crypto module (branch: `mayan`)

Build the encryption and hashing helpers that the rest of the app will use. **Don't wire them into
routes yet**, Habiba does that when the login/posting flow is ready.

**Files**
- `backend/crypto.js`
- `backend/crypto.test.js`
- `scripts/gen-keys.js`
- `docs/crypto.md`
- `.env.example` (add two lines)

**`backend/crypto.js` exports**
| Function | Does |
|---|---|
| `encrypt(plaintext)` → `string` | AES-256-GCM with a fresh random 12-byte IV every call. Returns one string, `v1:<iv>:<authTag>:<ciphertext>` (base64 parts), so it fits in one `TEXT` column. |
| `decrypt(payload)` → `string` | Reverses it. Must **throw** if anything was tampered with (that's what the GCM auth tag is for). |
| `authorTag(userId, postId)` → hex | `HMAC-SHA256(PEPPER, "author:" + userId + ":" + postId)`, the anonymous ownership tag for posts. |
| `reporterTag(userId, postId)` → hex | Same idea with `"report:"` prefix, so a reporter can only report a post once but stays anonymous. |
| `safeEqual(a, b)` → bool | Constant-time comparison of two tags (`crypto.timingSafeEqual`). |

- Keys come from env vars: `DATA_KEY` (32 random bytes, base64) and `PEPPER` (32 random bytes, base64).
  Throw a clear error if either is missing or the wrong length. Never hard-code a key.
- Use only Node's built-in `node:crypto`, no extra packages.

**`scripts/gen-keys.js`**: prints a fresh `DATA_KEY=` and `PEPPER=` line to paste into `.env`.

**`.env.example`**: add empty `DATA_KEY=` and `PEPPER=` lines with a comment.

**Tests** (`backend/crypto.test.js`, run with `npm test`, uses built-in `node:test`):
- encrypt → decrypt returns the original text (including emoji and Arabic text)
- encrypting the same text twice gives **different** output (random IV)
- changing one character of the payload makes `decrypt` throw
- decrypting with a different `DATA_KEY` throws
- `authorTag` is the same for the same inputs, and different for a different post or user

**`docs/crypto.md`** (half a page, for the report): why GCM (confidentiality + integrity), why the IV
must be random and never reused, and **why HMAC with a secret pepper instead of a plain SHA-256** of
the user id. (Hint: there are only a few thousand student ids. How long would it take to hash them all?)

**Done when:** `npm test` passes and the PR is open.

**Status:** done, merged in PR #10 on 2 Dec 2026.

---

## Task A2: Mayan, next (branch: `mayan`)

Added 2 Dec 2026. None of this waits for the threat model (WP 1.1). Do them in this order. Full
details for each WP are in `docs/PLAN.html`.

**First:** `git switch mayan && git merge main`. Steps 2 and 3 use the `audit_log` table and the
`users.totp_secret_enc` / `users.last_totp_step` columns from schema v2 (WP 1.3, Habiba). Start them
once that is merged to `main`; Habiba will say when.

**1. Sign off the permission matrix (WP 1.2), about 1 hour, no code**
- Read `docs/permissions.md` and `backend/permissions.js`. Check each role differs from Sipper by
  one capability group, as in the proposal's role table, and that no role can unmask a poster.
- Agree or comment on the PR / in the team chat. Your sign-off is a Gate 1 item.

**2. TOTP MFA module (WP 3.1), standalone part first**

Files: `backend/mfa.js`, `backend/mfa.test.js`, `package.json` (`speakeasy`, `qrcode`)

| Function | Does |
|---|---|
| `newSecret(label)` → `{ secret, otpauthUrl }` | A fresh speakeasy secret and the `otpauth://` link for an authenticator app. |
| `qrDataUrl(otpauthUrl)` → `Promise<string>` | The QR code as a `data:image/png` URL for the enrol page. |
| `checkCode(secret, code)` → time step or `null` | Accepts a 6-digit code within ±1 step (30 s each). **Returns the time step it matched**, or `null`. |

- Store the secret only through `encrypt()` from `backend/crypto.js` (column `totp_secret_enc`);
  never log it or the codes (use `logSafe()`).
- Returning the time step matters: Habiba's WP 3.5 saves it in `last_totp_step` and refuses the same
  or an older step (replay protection). Don't add that yourself; just return the step.
- Tests: a code made from the secret passes; a wrong code, a 5- or 7-digit code, letters and a code
  two steps old fail; the step returned is the one that matched; a stored secret is `v1:…` ciphertext.
- **Wait for WP 2.1 (Habiba)** before the login step in `backend/auth.js` and the React MFA views.
  Those are the rest of WP 3.1: Verifier, Moderator and Admin can't use privileged routes until MFA is on.

**Done when (this part):** `npm test` is green with the new tests and the PR is open.

**3. Audit log helper (WP 2.4), backend part first**

Files: `backend/audit.js`, `backend/audit.test.js`

- `logAudit({ actorId, action, target, requestId })` inserts one row into `audit_log` with `query()`
  and `$1` placeholders. `target` is like `'user:12'` or `'cup:7'`.
- Use it for role changes, approve, hide, verdicts, account disables and MFA resets.
- **Privacy:** never record who wrote a cup, who reported it, codes, passwords or decrypted fields
  (project rules 1, 6 and 8). For a cup event, `target` is the cup and `actorId` is the Moderator,
  never the author. Add a test that refuses an action or target that isn't on an allowed list.
- **Wait for WP 2.1 (Habiba)** before `backend/routes/admin.js` and the admin and audit log pages.
  Habiba's WP 2.6 adds more events on top of `logAudit`, with a heads-up to you.

**Done when (this part):** `npm test` is green with the new tests and the PR is open.

**Also (small):**
- Review Habiba's WP 1.11 PR (GCM additional data and two keys); it changes your `crypto.js`.
- Draft report section 3b (about 220 words: AES-GCM, HMAC tags, TOTP); `docs/crypto.md` covers most of it.
- **Not** EXIF stripping yet: photo uploads are a stretch goal, and the plan recommends no uploads.

---

## Task B: Moaaz, k-anonymity + threat model (branch: `moaaz`)

**Files**
- `analytics/requirements.txt` (`pandas`)
- `analytics/make_sample.py`
- `analytics/k_anonymity.py`
- `analytics/README.md`
- `docs/threat-model.md`

**`analytics/make_sample.py`**: generates `analytics/stats_raw.csv` with ~300 **synthetic** rows
(no real data): `faculty, year, gender, age, post_count`. Make some faculties small (e.g. 3 people
in Pharmacy Y4) so that some rows are unique, which is the problem k-anonymity solves.
(Later we'll swap this for a real export from the app.)

**`analytics/k_anonymity.py`**
1. Load `stats_raw.csv`. Quasi-identifiers: `faculty, year, gender, age`.
2. Print **k before** = size of the smallest group sharing the same quasi-identifiers (expect k = 1).
3. Generalise: age → ranges (`18-20`, `21-23`, `24+`), year → `Y1-2` / `Y3-4`, faculties with
   fewer than k people → `Other`, post_count → bins (`0`, `1-5`, `6-20`, `20+`).
4. Suppress (drop) any groups still smaller than k.
5. Print **k after**, how many rows were suppressed, and save `analytics/stats_anonymised.csv`.
6. Take `k` as a command-line argument: `python k_anonymity.py --k 5`.

**`analytics/README.md`**: how to run it, plus a small before/after table you can paste into the report.

**`docs/threat-model.md`**: assets (poster identity, post content, passwords, MFA secrets),
attackers (curious admin, malicious student, database thief, network sniffer), and a **STRIDE
table** where every threat maps to the control that stops it (role checks in the API, MFA, AES-GCM,
HMAC author tags, TLS/HSTS, EXIF stripping, k-anonymity, fuzzy timestamps). Use the threats from
section 4 of the proposal as your starting list.

**Done when:** `python analytics/k_anonymity.py --k 5` prints k before/after, and the PR is open.

---

## Task C: Habiba (with Claude), login, roles and posting (branch: `habiba`)

- `backend/permissions.js`: the six-role permission matrix, plus `requirePerm()` middleware (WP 1.2, done)
- WP 2.1 accounts and sessions (done 3 Dec 2026): Google sign-in for students, Admin password login,
  `__Host-sid` sessions, "About you" with the 18+ rule and opt-in stats consent
- WP 2.2 cup flows (done 3 Dec 2026): posting (brewing), my cups, edit / delete own, reactions,
  witnessed reactions, reports, verdicts, moderation queue, promote Sipper to Witness
- WP 2.5 CSRF header and no CORS (done 3 Dec 2026)
- Then: wiring in Mayan's TOTP MFA (WP 3.1 login step, 3.5) and `crypto.js` for cup content (WP 3.2)
- Later: the "new cups served" banner, Spill Inspection console

**Heads-up to teammates (3 Dec 2026):**
- **Mayan:** `googleSubTag()` was added to `backend/crypto.js` (same pattern as `ipTag()`). For WP 3.1,
  `req.user` now has `mfaEnabled`, and `sessions.mfa_at` is free for your TOTP step. Cup and moderation
  events are already logged with `logSafe()` in `backend/routes/cups.js` (`cup.serve`, `cup.drain`,
  `cup.verdict`, `role.changed`, ...): your `logAudit` (WP 2.4) can be called right next to them.
- **Moaaz:** for the attack suite (WP 2.3), every write needs `X-Requested-With: spill-the-tea`;
  `backend/testApp.js` shows how tests create one logged-in user per role without Google
  (`makeUser(role)`), which is what `scripts/test-sessions.js` needs to do too. The Admin logs in at
  `POST /api/auth/admin/login` with `{ username, password }`.

---

## Task D: Habiba (with Claude), security standards hardening (branch: `habiba`)

Added 1 Dec 2026. We adopted our security standards (OWASP ASVS Level 2 + an OWASP/NIST spec) as
the baseline. Every control was checked against `docs/PLAN.html`; Habiba keeps the
control-by-control coverage table. **All added work is Habiba's**, so nobody else's task changes.
Full details for each work package (WP) are in `docs/PLAN.html`.

**Start now (they depend on nothing):**
- WP 1.5 Request IDs and safe errors (`backend/log.js`)
- WP 1.6 Security checks on every PR (`.github/workflows/security.yml`, PR template with a "Controls:" line)
- WP 1.7 Security headers on the React page too (`vercel.json`) and timeouts. Today only `/api` gets headers.
- WP 1.8 Input validation with `zod` (`backend/validate.js`, `backend/schemas.js`)

**With the schema (WP 1.3):**
- WP 1.9 Rate limiter stored in the database, IPs only as HMAC hashes
- WP 1.10 Database triggers for allowed status changes, append-only `audit_log`, restricted Neon role

**Inside Habiba's own WPs:** status-change checks in `requirePerm()` (1.2); `__Host-sid` cookie, password
rules, change-password route, session timeouts and revocation (2.1); CSRF header and no CORS (2.5).

**On top of teammates' work. Wait for their PR to merge and give them a heads-up before touching their files:**
| WP | Builds on | What |
|---|---|---|
| 1.11 | Mayan's crypto module (1.4) | GCM additional data per field; `IDENTITY_KEY` + `CONTENT_KEY` |
| 2.6 | Mayan's audit log (2.4) | Log logins, MFA, 403s, validation anomalies, exports; cup events never carry an actor |
| 2.7 | Moaaz's attack suite (2.3) | 413 / 415 / 429 / CSRF / smuggled-field checks, every role × route |
| 3.5 | Mayan's TOTP MFA (3.1) | Replay protection, step-up, 8 hashed recovery codes |
| 4.4 | Moaaz's k-anonymity (4.1, 4.2) | Homogeneity check; export Admin-only, 1 per hour, logged without filters |
| 5.5 | Moaaz's runbook (5.1) | Scenario C (key exposure) and D (k too low); rotate both keys |

**Throughout:** WP 6.6, keep the standards coverage table current as each WP merges.

**Teammates:** nothing to do differently, except Moaaz's WP 3.3 now puts CSP and Permissions-Policy in
`vercel.json` as well as `backend/app.js`.

---

## Coming next (after these merge)
- **Mayan:** the rest of WP 3.1 and 2.4 once WP 2.1 lands (see Task A2). EXIF stripping for photo
  uploads (`sharp`) only if the stretch slot opens.
- **Moaaz:** real stats export endpoint for the k-anonymity script, plus the contingency runbook
  (misconfigured role / leaked MFA secret)
- **Everyone:** `attack.sh` role tests, demo rehearsal, report sections
