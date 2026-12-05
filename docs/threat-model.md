# Spill The Tea: Threat Model & Risk Register

**WP 1.1 · Owner: Moaaz · Status: ready for review (done once §7 is ticked)**
Built from the proposal (section 4), `docs/PLAN.html` and the 2 Dec 2026 plan update in `BUILD_LOG.md` (students sign in with Google; only Admins have passwords; k-anonymity runs on real, consented sign-up data). Every threat below points to the work package (WP) that builds its control. The attack map in `docs/security-architecture.svg` shows the same layers.

> **Updated 5 Dec 2026:** four roles (Sipper, Spiller, Moderator, Admin; Witness and Verifier retired in schema v9), cups publish immediately, Campus stats readable by Moderators and Admins only (`stats:read`), one encryption key `DATA_KEY` (with `DATA_KEY_VERSION` for rotation).

---

## 1. Assets: what we protect

| ID | Asset | Where it lives | Protection |
|----|-------|----------------|------------|
| A1 | **Poster identity** (who wrote a cup) | Nowhere directly: `posts.author_tag` = `HMAC(PEPPER, user_id:post_id)` | No `user_id` on `posts`, no unmask route, times stored hourly |
| A2 | Post content | `posts.content_enc` | AES-256-GCM, `DATA_KEY` |
| A3 | Student email (from Google sign-in) | `users.email_enc` + `users.email_hash` (blind index) | AES-256-GCM, `DATA_KEY`; HMAC (`PEPPER`) for lookups |
| A4 | Student ID | `users.student_id_enc` | AES-256-GCM, `DATA_KEY` |
| A5 | Admin passwords (students have none) | `users` (bcrypt hash only) | bcrypt cost 12; a Google account can never become Admin |
| A6 | TOTP secrets and recovery codes | `users.totp_secret_enc`, `recovery_codes` | AES-256-GCM / bcrypt-hashed codes |
| A7 | Reporter and reactor identity | `reports.reporter_tag`, `reaction_marks` | HMAC tags, never an id |
| A8 | Keys and secrets | Vercel env vars, `.env` locally | Never in the DB or git; gitleaks in CI |
| A9 | Session tokens | `sessions` (hash only), `__Host-sid` cookie | HttpOnly, Secure, SameSite=Strict |
| A10 | Campus stats | `campus_stats` (anonymised only, built from real consented data) | k-anonymity, k ≥ 5; the loader re-checks k; readable by Moderators and Admins only (`stats:read`) |
| A11 | Google account link | Google account hash on `users` | Stored as a hash, never the raw Google id; scopes `openid email` only (no name, photo or birthday) |
| A12 | Birth year and opt-in "About you" data (faculty, year, gender) | `users`, encrypted | AES-256-GCM; faculty/year/gender can't exist without consent and are erased when consent is withdrawn (Law 151/2020) |
| A13 | Audit log | `audit_log` | Append-only by trigger; app DB role can't UPDATE/DELETE; cup events carry no actor and report events no reporter; Admin-only page |
| A14 | IP addresses | `rate_limits` (as `HMAC(PEPPER, "ip:" + ip)` only) | Never stored raw; old rows deleted, so the table can't map an IP to activity |

Poster identity (A1) is the main asset. The app exists to keep it secret, from Admins too.

---

## 2. Threat actors: who might attack

| ID | Actor | What they can reach | What they want |
|----|-------|---------------------|----------------|
| T1 | **Curious admin** | Admin console, audit log, inspect view | Find out who posted a cup |
| T2 | Escalating student | Their own account and the public API | A role they weren't given (moderate, read stats, admin) |
| T3 | Database thief | A full copy of the Neon database | Emails, content, authorship |
| T4 | Network sniffer | Traffic between the browser, Vercel and Neon | Cookies, passwords, content |
| T5 | Insider with env access | Vercel project, env vars, request logs | Keys, which allow decryption or tag brute force |
| T6 | Outside attacker | The public site | Defacement, account takeover, downtime |
| T7 | Stats re-identifier | The published Campus stats page | Work out which real student is in a group, and so their role |

T1 is the attacker the design is built against. T5 is limited to the three of us; see residual risks.

---

## 3. Rating scale

**Likelihood** 1 = unlikely · 2 = possible · 3 = likely (in a student app with a public URL)
**Impact** 1 = minor · 2 = harms one user or one feature · 3 = breaks the core promise (unmasking) or exposes many users
**Score** = likelihood × impact. **6–9 high**, 3–4 medium, 1–2 low.

---

## 4. STRIDE threat register

### S: Spoofing

| ID | Threat | Actor | Asset | L | I | Score | Control | WP |
|----|--------|-------|-------|---|---|-------|---------|----|
| S1 | Log in as an Admin with a stolen or guessed password, or as a Moderator through a hijacked Google account | T6, T2 | A5, all | 2 | 3 | **6** | Admins: bcrypt cost 12, 10k common-password list, rate limit + backoff. Everyone privileged: TOTP mandatory for Moderator and Admin, so a stolen Google login alone isn't enough | 2.1, 1.9, 3.1 |
| S1b | Forge or intercept the Google sign-in (stolen authorization code, login CSRF, forged ID token) | T6 | A3, A9 | 1 | 3 | 3 | OpenID Connect with PKCE, `state` and `nonce` checked, ID token issuer, audience and expiry verified on the server; scopes `openid email` only | 2.1 |
| S2 | Hijack a session by stealing the cookie | T4, T6 | A9 | 2 | 2 | 4 | `__Host-sid` HttpOnly + Secure + SameSite=Strict, only the token hash stored, new token on login/MFA/role change, 30 min idle / 12 h absolute | 2.1, 3.5 |
| S3 | Replay a TOTP code, or use a leaked MFA secret | T6 | A6 | 1 | 3 | 3 | Last accepted step stored, secret encrypted, step-up for sensitive actions; runbook B (reset MFA + revoke sessions) | 3.1, 3.5, 5.1, 5.2 |
| S4 | Find out which students have accounts (enumeration, timing) | T6 | A3 | 1 | 1 | 1 | No student sign-up form to probe (Google sign-in); Admin login gives the same error and runs a dummy bcrypt compare for unknown handles | 2.1 |

### T: Tampering

| ID | Threat | Actor | Asset | L | I | Score | Control | WP |
|----|--------|-------|-------|---|---|-------|---------|----|
| T-1 | Edit or swap ciphertext in the database | T3, T5 | A2–A4 | 1 | 2 | 2 | GCM auth tag; field name bound as AAD, so a transplanted value fails | 1.4, 1.11 |
| T-2 | Bring a drained cup back, or rewrite a published cup, by skipping moderation (request body or buggy route) | T2 | Moderation | 2 | 2 | 4 | Status transitions checked in `requirePerm()`; zod `.strict()`; DB trigger allows only legal moves | 1.2, 1.8, 1.10 |
| T-3 | CSRF: another site makes the browser send a write | T6 | All writes | 2 | 2 | 4 | SameSite=Strict + required `X-Requested-With` header; no CORS headers | 2.5 |
| T-4 | Stored XSS through cup content | T2, T6 | A9, all | 2 | 3 | **6** | React escaping, CI fails on dangerous sinks (incl. `javascript:` URLs), CSP `script-src 'self'` | 1.6, 3.3 |
| T-5 | SQL injection | T6 | All | 1 | 3 | 3 | Only parameterised `query(sql, params)`; input validation | 1.8 |
| T-6 | Clickjacking: our page framed invisibly | T6 | All writes | 1 | 2 | 2 | CSP `frame-ancestors 'none'` (replaces `X-Frame-Options`, which we don't send; checked live in `docs/tls.md` §3) | 1.7, 3.3 |

### R: Repudiation

| ID | Threat | Actor | Asset | L | I | Score | Control | WP |
|----|--------|-------|-------|---|---|-------|---------|----|
| R1 | An Admin or Moderator denies a role change, approval or hide, or edits the audit log to hide it | T1 | A13 | 2 | 2 | 4 | `logAudit` on every privileged action; append-only by trigger; app DB role can't UPDATE/DELETE `audit_log` | 2.4, 2.6, 1.10 |
| R2 | Failed logins and 403s leave no trace | T6, T2 | Detection | 2 | 2 | 4 | Audit coverage: login success/failure, MFA failures, every 403, validation anomalies | 2.6 |

### I: Information disclosure

| ID | Threat | Actor | Asset | L | I | Score | Control | WP |
|----|--------|-------|-------|---|---|-------|---------|----|
| I1 | **Admin looks up who posted a cup** | T1 | A1 | 2 | 3 | **6** | No `user_id` on `posts`; author tag is an HMAC with a secret pepper; no `unmask` permission or route; inspect view shows only tags | 1.2, 1.3, 3.2, 3.4 |
| I2 | **Timing correlation:** match a cup's exact time with who was logged in | T1 | A1 | 2 | 3 | **6** | `created_at` stored rounded to the hour; fuzzy labels to clients; inspect view hides session times | 1.3, 3.4 |
| I3 | Audit or server logs reveal the author, reporter or secrets | T1, T5 | A1, A7 | 2 | 3 | **6** | Cup events carry no actor; report events no reporter; `logSafe` drops secrets; safe errors | 1.5, 2.6 |
| I4 | Database thief reads emails, IDs, content, "About you" data | T3 | A2–A4, A6, A12 | 2 | 3 | **6** | AES-256-GCM at rest, keys only in env vars, separate identity and content keys | 1.4, 1.11, 3.2 |
| I5 | Sniffer reads traffic | T4 | All | 1 | 3 | 3 | HTTPS + HSTS (2 years); browser → Vercel TLS 1.3 (Vercel still allows 1.2 for old browsers); app → Neon TLS 1.3 only, certificate and hostname checked (`backend/tlsPolicy.js`) | 3.3 |
| I10 | **Harvest now, decrypt later:** traffic recorded today is decrypted years later by a quantum computer that breaks X25519 | T4 (well-funded, patient) | A1–A4, A9 | 1 | 3 | 3 | Hybrid post-quantum key exchange `X25519MLKEM768` (X25519 + ML-KEM-768, FIPS 203). Browser → Vercel: on by default (Vercel). App → Neon: the **only** group our client offers, so a classical fallback fails instead of connecting; each connection logs `db.tls.hybrid-verified`. Verified on Preview and Production, 4 Dec 2026 (`evidence/3.3-*-hybrid-tls.txt`). Certificates stay classical; that is fine, because forging a signature later can't decrypt a recording | 3.3 |
| I6 | Find out who reported or reacted to a cup | T1 | A7 | 2 | 2 | 4 | Reporter and reaction tags are HMACs, never ids | 1.4, 3.2 |
| I7 | Re-identify a real student from campus stats and learn their role (e.g. that they are a Spiller) | T1, T7 | A10, A12 | 2 | 3 | **6** | Role is the sensitive value; post counts are never exported, since that would link posts to people. Attributes opt-in and encrypted; only the anonymised table leaves the database; k ≥ 5, loader refuses files that fail, homogeneity check, one export per hour | 4.1, 4.2, 4.4 |
| I7b | "About you" data kept without consent, or not erased when consent is withdrawn | Us | A12 | 1 | 3 | 3 | The schema refuses faculty, year and gender without consent; withdrawing consent erases them (Law 151/2020) | 1.3, 4.2 |
| I8 | Third parties learn visitors' IPs (Google Fonts) | Google | Visitor IP | 3 | 1 | 3 | Self-hosted fonts | 1.7 |
| I9 | Error messages leak stack traces or DB details | T6 | Internals | 2 | 1 | 2 | Clients get only `{ error, requestId }` | 1.5 |

### D: Denial of service

| ID | Threat | Actor | Asset | L | I | Score | Control | WP |
|----|--------|-------|-------|---|---|-------|---------|----|
| D1 | Flood login, sign-up or MFA | T6 | Availability, A14 | 2 | 2 | 4 | Rate limit per IP (`x-real-ip`, HMAC-stored) and per account, backoff 1/5/15 min | 1.9 |
| D2 | Flood the public feed and use up Neon compute (denial of wallet) | T6 | Availability | 2 | 2 | 4 | Edge cache `s-maxage=15`, Vercel Firewall rule if the plan allows; runbook E | 1.9, 5.5 |
| D3 | Slow queries or huge bodies tie up functions | T6 | Availability | 1 | 2 | 2 | `statement_timeout` 5 s, `maxDuration` 10 s, 20 kb body limit | 1.7 |
| D4 | One Spiller floods the moderation queue | T2 | Moderation | 2 | 1 | 2 | Cup creation limit per account (e.g. 5 an hour) | 1.9 |
| D5 | Volumetric DDoS | T6 | Availability | 1 | 3 | 3 | **Not our code:** Vercel platform protection. Recorded as a residual risk | — |
| D6 | Google sign-in fails on demo day, so students can't log in | Google outage, network | Demo | 1 | 3 | 3 | Backup video recorded in Week 11; listed as a delivery risk in the plan | 6.1 |

### E: Elevation of privilege

| ID | Threat | Actor | Asset | L | I | Score | Control | WP |
|----|--------|-------|-------|---|---|-------|---------|----|
| E1 | A Sipper calls a Moderator or Admin endpoint directly | T2 | All | 3 | 3 | **9** | `requirePerm()` on every route, default deny (unknown perm → 403), attack suite for all four roles | 1.2, 2.3, 2.7 |
| E2 | A Moderator makes someone Admin, or an Admin changes roles without MFA | T1, T2 | All | 2 | 3 | **6** | Moderator can only move Sipper ↔ Spiller (grant or suspend posting); step-up TOTP for role changes; audited | 1.2, 2.4, 3.5 |
| E3 | Mass assignment: send `role` or `status` in a body | T2 | All | 2 | 2 | 4 | zod `.strict()` rejects unknown fields with 400 | 1.8 |
| E4 | IDOR: edit or delete another user's cup by changing the id | T2 | A2 | 2 | 2 | 4 | Ownership checked by recomputing the author tag | 2.2 |
| E5 | A misconfigured role reaches production | Us | All | 2 | 3 | **6** | Matrix unit test, attack suite on every PR; runbook A (rollback, revoke role sessions, review audit log) | 1.2, 2.3, 5.1 |
| E6 | A privileged route is used before MFA is set up | T2 | All | 2 | 3 | **6** | Moderator and Admin routes refused until MFA is on; the attack suite checks every one (`evidence/2.3-attack-suite.txt`) | 3.1 |

---

## 5. Highest risks

Score 6 or more: **E1 (9)**, then S1, T-4, I1, I2, I3, I4, I7, E2, E5, E6 (each 6). I7 rose from 4 to 6 because the stats now come from real students. The live demo shows E1 (Sipper → 403, `npm run attack` all PASS), I1 and I4 (inspect view shows only ciphertext and tags), and S1 (MFA login).

---

## 6. Residual risks: what is left after controls

| ID | Residual risk | Why we accept it |
|----|---------------|------------------|
| RR1 | Someone holding **both the database and `PEPPER`** could try every `user_id` to brute-force author tags, or every IPv4 address to reverse the IP tags in `rate_limits` | App admins have no env access, so the app-level promise holds. Only T5 could do this |
| RR2 | **Vercel request logs** keep IP and time per request, so someone with Vercel project access could match a cup's creation to a login | Vercel project access is limited to the three of us |
| RR3 | **Volumetric DDoS** | Stopped by Vercel's platform, not by our code. The report says so |
| RR4 | `PEPPER` can't be rotated without orphaning every ownership tag | Trade-off explained in the runbook (WP 5.2, scenario C) |
| RR5 | k-anonymity doesn't stop every background-knowledge attack, and the data is now real | Homogeneity is checked (WP 4.4); l-diversity is mentioned in the report but not built; attributes are opt-in |
| RR6 | Photo metadata (EXIF) | Controlled by **not having uploads**, unless the stretch goal is built |
| RR7 | Too few students opt in for k = 5, so most rows get suppressed | Listed as a delivery risk in the plan; the transform suppresses rather than publishes small groups |
| RR8 | Student authentication depends on Google | Google's account security is out of our control; TOTP still protects every privileged role |
| RR9 | A browser that only speaks TLS 1.2, or has no ML-KEM support, still gets classical key exchange from Vercel, so its traffic is not protected against I10 | Vercel controls the edge and keeps 1.2 for old clients; current Chrome, Firefox, Edge and Safari all offer the hybrid group. Our own hop (app → Neon) is hybrid-only |

---

## 6b. Not applicable: threats we don't have, and why

| Item | Why it doesn't apply |
|------|----------------------|
| SSRF (server-side request forgery) | The server never fetches a URL a user supplies. The only outbound call is Google's sign-in, to fixed Google addresses |
| JWT attacks (`alg: none`, weak signing keys, tokens that can't be revoked) | We use random session tokens stored (hashed) in the database, not JWTs. Google's ID token is verified once at sign-in by `google-auth-library` and never used as our session |
| Photo uploads (EXIF metadata, malicious files) | No uploads unless the stretch goal is built (see RR6) |
| Forgot-password email | Students have no password (Google sign-in) and the app sends no email. Admin passwords are reset by another Admin |
| Argon2id instead of bcrypt | bcrypt (cost 12) is allowed by our standards and was promised in the proposal; only Admin passwords exist |

## 7. Review

- [ ] Habiba: assets match schema v2 (WP 1.3); controls for 1.2, 1.5–1.10, 2.1 (Google sign-in), 2.5–2.7 are described correctly
- [ ] Mayan: crypto, MFA and audit rows (1.4, 2.4, 3.1, 5.2) are described correctly
- [ ] Every threat row points to a WP ✔ (D5 deliberately points to the platform)

**Done when:** both boxes above are ticked. This file is the source for report section 2 (Threat & risk context).
