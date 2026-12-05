<div align="center">

<img src="frontend/public/art/icon-cup.webp" alt="Spill The Tea logo" width="96" />

# Spill The Tea

**An anonymous campus confessions board where posts are public but their authors stay secret, even from the admins.**

A privacy-hardened full-stack web app built for the BUE Data Privacy module (26CSCN26H). It ships
**post-quantum cryptography in production**: hybrid ML-KEM TLS, ML-KEM sealed personal data and
dual-family ML-DSA + SLH-DSA signatures.

[![CI](https://github.com/Kaliharfoosh/Spill-The-Tea/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaliharfoosh/Spill-The-Tea/actions/workflows/ci.yml)
[![Live demo](https://img.shields.io/badge/live-spill--the--tea--jet.vercel.app-000?logo=vercel)](https://spill-the-tea-jet.vercel.app)
![Node 24](https://img.shields.io/badge/node-24.x-339933?logo=node.js&logoColor=white)
![React 19](https://img.shields.io/badge/react-19-61DAFB?logo=react&logoColor=black)
![OWASP ASVS L2](https://img.shields.io/badge/OWASP%20ASVS-Level%202-000?logo=owasp)
![Post-quantum](https://img.shields.io/badge/PQC-ML--KEM%20%C2%B7%20ML--DSA%20%C2%B7%20SLH--DSA-6f42c1)

[Live demo](https://spill-the-tea-jet.vercel.app) ·
[Security measures](#security-measures) ·
[Post-quantum cryptography](#post-quantum-cryptography) ·
[Screenshots](#screenshots) ·
[Run locally](#run-it-locally) ·
[Docs](docs/README.md)

<img src="docs/screenshots/01-feed-signed-out.webp" alt="The Spill The Tea feed, signed out" width="900" />

</div>

---

## Contents

- [What it is](#what-it-is)
- [Screenshots](#screenshots)
- [Security measures](#security-measures)
- [Post-quantum cryptography](#post-quantum-cryptography)
- [Architecture](#architecture)
- [Run it locally](#run-it-locally)
- [Tests and verification](#tests-and-verification)
- [Project layout](#project-layout)
- [Documentation](#documentation)
- [Contributing and security reports](#contributing-and-security-reports)
- [Team](#team)

## What it is

Students sign in with Google and post short anonymous "cups" of campus tea. Everyone can read them;
nobody can find out who wrote them:

- **No `user_id` on posts.** Authorship is an HMAC tag. Without the server's secret pepper it is a
  random-looking string, and the database has no table that maps it back to a person.
- **Encrypted at rest.** Post text and MFA secrets are AES-256-GCM. Students' personal details are
  sealed with **ML-KEM-768 to an offline key**, so even the running app can't read them back.
- **Four roles, least privilege.** Sipper → Spiller → Moderator → Admin. Every route goes through
  one permission matrix, and staff roles need TOTP MFA.

Built with React 19 + Vite on the front end, an Express 5 API running as a Vercel serverless
function, and PostgreSQL on Neon (or PGlite locally, so it runs with no setup).

## Screenshots

All screenshots come from the running app (local build with synthetic test accounts).

| | |
|---|---|
| <img src="docs/screenshots/02-feed-dark.webp" alt="Feed in dark mode" /> | <img src="docs/screenshots/04-doxxing-guard.webp" alt="Doxxing guard refusing a post that contains a phone number and a handle" /> |
| **Feed (dark mode).** Posting as an app-assigned handle, never a real name. | **Doxxing guard.** The server refuses posts that contain phone numbers, emails, IDs or social handles. |
| <img src="docs/screenshots/05-mfa-code.webp" alt="TOTP code prompt at sign-in" /> | <img src="docs/screenshots/06-mfa-required.webp" alt="Moderator told to set up MFA before using moderation tools" /> |
| **TOTP MFA at sign-in.** RFC 6238 codes, replay-protected, with recovery codes. | **MFA is enforced by role.** A Moderator without MFA gets no moderation tools until it's set up. |
| <img src="docs/screenshots/07-moderator-reports.webp" alt="Moderator reports queue" /> | <img src="docs/screenshots/08-campus-stats-k-anonymity.webp" alt="Campus stats page with k-anonymous groups" /> |
| **Moderation queue.** Moderators see how many reports a cup has, never who reported it. | **Campus stats (k = 5).** Opt-in demographics, generalised offline so no row is one person. |
| <img src="docs/screenshots/09-admin-accounts.webp" alt="Admin accounts and incident tools" /> | <img src="docs/screenshots/10-admin-audit-log.webp" alt="Hash-chained audit log" /> |
| **Admin incident tools.** Role changes need a fresh MFA code (5-minute step-up window). | **Audit log.** Append-only, hash-chained, with signed checkpoints. |

<p align="center">
  <img src="docs/screenshots/11-admin-inspect-ml-kem.webp" alt="Admin Inspect view showing ML-KEM-768 envelopes and AES-256-GCM ciphertext" width="760" />
  <br />
  <sub><b>Admin "Inspect stored data".</b> Rows exactly as the database stores them: <code>birth_year_enc</code> holds
  <b>ML-KEM-768 + HKDF-SHA384 envelopes</b> and post text is <code>v1:</code> AES-256-GCM ciphertext. Nothing here is
  decrypted, not even for the Admin.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/03-feed-mobile.webp" alt="Feed on a phone" width="260" />
  <br /><sub>Responsive on mobile.</sub>
</p>

## Security measures

The baseline is **OWASP ASVS Level 2** plus the module brief. Each control below points to the code
that implements it and to the evidence that proves it.

### Identity, authentication and sessions

| Control | How | Code | Evidence |
|---|---|---|---|
| Student sign-in | Google OpenID Connect with PKCE (S256), `state` and `nonce`; only `openid email` scopes | `backend/google.js` | `backend/google.test.js` |
| Staff sign-in | Username + bcrypt password, 12-64 chars, common-password blocklist | `backend/passwords.js` | `backend/auth.test.js` |
| Multi-factor auth | TOTP (RFC 6238) with QR enrolment, one-time recovery codes, code-replay protection | `backend/mfa.js`, `routes/mfa.js` | [evidence/3.5](evidence/3.5-mfa-hardening-tests.txt), [four-role-mfa.md](evidence/four-role-mfa.md) |
| Step-up MFA | Role changes, disabling accounts, MFA resets and sign-out tools need a code from the last 5 minutes | `requireRecentMfa` | `backend/stepup-grace.test.js` |
| Sessions | Random token in a `__Host-sid` cookie (Secure, HttpOnly, SameSite=Strict); only its SHA-256 hash is stored; 30 min idle / 12 h absolute | `backend/session.js` | `backend/session.test.js` |
| Brute-force limits | Database-backed rate limits on login and every write (they work across serverless instances) | `backend/rateLimit.js` | `backend/rateLimit.test.js`, `throttle.test.js` |

### Authorization

| Control | How | Code | Evidence |
|---|---|---|---|
| RBAC | One permission matrix; `requirePerm()` on every route, never only in the UI | `backend/permissions.js` | `backend/rbac.test.js`, [attack suite](evidence/2.3-attack-suite.txt) |
| MFA gate | Moderator and Admin powers return `403 mfa-required` until MFA is set up and passed | `backend/permissions.js` | `backend/mfa-flow.test.js` |
| Signed role grants | Every staff role is a **dual-signed (ML-DSA-65 + SLH-DSA)** grant, checked on each request; a role edited straight in the database is refused | `backend/roleGrants.js`, `backend/pq/` | [privilege-escalation test](evidence/pq-signatures/privilege-escalation-test.txt) |
| Database least privilege | The app connects as a restricted role; triggers make the audit log append-only | `backend/db/schema.js` | [db-roles.md](docs/db-roles.md) |

### Data protection

| Data | Protection | Code |
|---|---|---|
| Post text, TOTP secrets | AES-256-GCM, random 96-bit IV, versioned `v1:` format for key rotation | `backend/crypto.js` |
| Who wrote / reported / reacted | HMAC-SHA256 tags with a secret `PEPPER`; no identity mapping table exists | `backend/crypto.js` |
| Email, student ID, birth year, faculty, year, gender | **Sealed with ML-KEM-768 to an offline public key.** The app can write them but never read them | `backend/pq/accountSeal.js` |
| Campus statistics | Opt-in, generalised and **k-anonymised (k = 5)** offline in Python, then re-checked before loading | `analytics/k_anonymity.py`, `backend/stats.js` |
| Old data | Daily retention clean-up job (`/api/cron/prune`) | `backend/retention.js` |
| Key rotation | Re-encrypt everything under a new `DATA_KEY` version while the app keeps running (old and new values can be mixed) | `scripts/rotate-data-key.js`, [key-rotation.md](docs/key-rotation.md) |

### Web and transport security

| Control | How | Code |
|---|---|---|
| HTTPS everywhere | HTTP → HTTPS `308`, HSTS for 2 years with `includeSubDomains` | `vercel.json` |
| Security headers | Strict CSP (`script-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`), `nosniff`, `no-referrer`, locked-down Permissions-Policy, `no-store` on the API | `backend/securityHeaders.js`, `vercel.json` |
| CSRF | Custom `X-Requested-With` header required on every write; no CORS on the API | `backend/csrf.js` |
| Input validation | JSON only, 20 KB body limit, strict Zod schemas (unknown fields rejected) | `backend/schemas.js`, `backend/validate.js` |
| Database in transit | **TLS 1.3 only, hybrid `X25519MLKEM768` only**, certificate and hostname verified | `backend/tlsPolicy.js` |
| Safe errors and logs | Generic error messages with a request ID; no secrets or personal data in logs | `backend/log.js` |

### Detection, response and supply chain

| Control | How | Where |
|---|---|---|
| Tamper-evident audit log | Append-only, SHA-384 hash chain, signed Merkle checkpoints committed to git | `backend/auditChain.js`, `audit-checkpoints/` |
| Honeytokens | Fake Admin account, fake post and decoy paths raise an alarm and block the IP | `backend/honeytokens.js` |
| Doxxing guard | Refuses posts with phone numbers, emails, ID numbers or handles | `backend/doxxing.js` |
| Incident runbook | Eight scenarios (A-H): misconfigured role, leaked MFA secret, leaked key, flood attack, tampered audit log, tripped honeytoken. Includes Egypt's Law 151/2020 breach steps | [docs/runbook.md](docs/runbook.md) |
| Threat model | STRIDE register with residual risks | [docs/threat-model.md](docs/threat-model.md) |
| CI gates | Tests, `npm audit`, production build and **gitleaks** secret scanning on every PR; `main` is protected | `.github/workflows/ci.yml` |
| DAST | OWASP ZAP baseline scan of the live site; every accepted finding has a written reason | `.github/workflows/zap-baseline.yml`, `.zap/rules.tsv` |

## Post-quantum cryptography

### Why now: the NSA's push to quantum-resistant crypto

A large enough quantum computer running Shor's algorithm would break RSA and elliptic-curve
cryptography, which protect almost all key exchange and digital signatures today. The risk is not only
in the future. An attacker can **record encrypted traffic today and decrypt it later** ("harvest now,
decrypt later"), so data that has to stay secret for years needs quantum-resistant protection now.

Governments are treating this as urgent:

- **NIST** published the first post-quantum standards in August 2024: **FIPS 203 (ML-KEM)**,
  **FIPS 204 (ML-DSA)** and **FIPS 205 (SLH-DSA)**. This project uses all three.
- **The NSA** released the **Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)** and is
  moving every US National Security System to it. The goal is **quantum resistance across all
  National Security Systems by 2035**, and the deadlines for each kind of system are already set:

| System type (NSA CNSA 2.0) | Support and prefer PQC by | Use PQC only by |
|---|---|---|
| Software and firmware signing | 2025 | 2030 |
| **Web browsers, servers and cloud services** | **2025** | **2033** |
| Traditional networking equipment (VPNs, routers) | 2026 | 2030 |
| Operating systems | 2027 | 2033 |
| All National Security Systems | | **2035** |

Spill The Tea is a web app on cloud services, the category the NSA expects to support and prefer
quantum-resistant algorithms **from 2025**. It already does.

### What we built: post-quantum protection at three layers

| Layer | Algorithm (NIST standard) | What it protects | Code / doc |
|---|---|---|---|
| **In transit** | Hybrid **X25519MLKEM768** key exchange in TLS 1.3 (X25519 + ML-KEM-768, FIPS 203) | Browser → Vercel, and **app → Neon Postgres, where it is enforced: any other group is refused** | `backend/tlsPolicy.js`, [tls.md](docs/tls.md), [pq-experiment.md](docs/pq-experiment.md) |
| **At rest** | **ML-KEM-768 + HKDF-SHA384 + AES-256-GCM** envelopes to an **offline** key | Students' personal details. The server holds only the public key, so a full breach of the backend *and* the database still can't read them | `backend/pq/accountSeal.js`, [pq-kem-audit.md](docs/pq-kem-audit.md) |
| **Authorization integrity** | **ML-DSA-65 (FIPS 204) + SLH-DSA-SHA2-192s (FIPS 205)**, both required (2-of-2) | Staff role grants and audit-log checkpoints. An attacker has to break lattice *and* hash-based cryptography, or steal both keys | `backend/pq/dualSign.js`, [pq-signatures.md](docs/pq-signatures.md) |

Everything uses Node.js 24's built-in `node:crypto` (OpenSSL 3.5). There is no third-party PQ library.

### Proof it works

**In the app.** The Admin Inspect screenshot [above](#screenshots) shows the stored ML-KEM envelopes.

**On the wire.** Chrome's own network log shows every connection to the live site negotiating the hybrid group:

<img src="evidence/report-2026-12-05/figures/fig-chrome-netlog.png" alt="Chrome NetLog showing TLS 1.3 with X25519MLKEM768 for every connection" width="820" />

**What it costs.** About 1.2 KB more per handshake and no measurable time cost:

<img src="evidence/3.3-pq-bench-chart.png" alt="Benchmark: hybrid PQ TLS adds about 1.2 KB per handshake and no measurable latency" width="820" />

<details>
<summary><b>Architecture: post-quantum protection on each hop</b></summary>

<img src="evidence/report-2026-12-05/figures/fig-pqc-architecture.png" alt="Serverless architecture with post-quantum protection on each hop" />

</details>

### Honest scope

- The **TLS certificates are still classical** (RSA). Browsers and certificate authorities don't issue
  post-quantum certificates yet, so only the key exchange is post-quantum. That covers the
  "harvest now, decrypt later" risk, but not real-time impersonation by a future quantum attacker.
- Post text uses **AES-256-GCM**, which is already considered quantum-resistant. Grover's algorithm
  only halves its effective strength, leaving 128 bits.
- We use the **NIST security level 3** parameter sets (ML-KEM-768, ML-DSA-65), the same ones browsers
  ship by default. CNSA 2.0 itself requires level 5 (ML-KEM-1024, ML-DSA-87) for national security
  systems. Moving up to level 5 changes the parameter sets, not the design.

## Architecture

<img src="docs/security-architecture.png" alt="Security architecture diagram" width="900" />

```
Browser (React SPA) ──HTTPS, HSTS, CSP──▶ Vercel edge ──▶ /api/* serverless function (Express 5)
                                                             │ requestId → headers → honeytokens → CSRF
                                                             │ → JSON + Zod → session → MFA → requirePerm
                                                             ▼ TLS 1.3, X25519MLKEM768 only
                                                      PostgreSQL (Neon) │ PGlite locally
Offline: Python k-anonymity job → campus_stats      Offline: ML-KEM private key (never on the server)
```

The browser never talks to the database, and every access check happens in the API. The full
one-page walkthrough is in [docs/architecture.md](docs/architecture.md).

## Run it locally

Requires **Node.js 24** (for ML-KEM / ML-DSA in `node:crypto`) and optionally Python 3 for the
analytics script.

```bash
npm install
npm run dev
```

Open <http://localhost:5173>. With no `.env` the app uses a built-in local Postgres (PGlite) with demo
posts, so no database setup is needed.

<details>
<summary><b>Signing in locally</b></summary>

Copy `.env.example` to `.env` and fill in:

- `DATA_KEY` and `PEPPER`: `node scripts/gen-keys.js` prints both
- `DEMO_PASSWORD` for the first Admin (username `admin`, 12-64 characters)
- `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` for student sign-in (a Google OAuth client with
  `http://localhost:5173/api/auth/google/callback` as an authorised redirect URI)
- a local ML-KEM account key: `npm run pq-kem -- keys local` (the private key is written outside the repo)

How sign-in, sessions and roles work: [docs/accounts.md](docs/accounts.md).

</details>

<details>
<summary><b>Deploying (Vercel + Neon)</b></summary>

1. Import the repo in Vercel (framework Vite, detected from `vercel.json`).
2. **Storage → Create Database → Neon** and connect it. This adds `DATABASE_URL`. Redeploy.
3. Tables and demo data are created on the first request.
4. Every merge to `main` deploys production; pull requests get preview deployments.
5. Secrets (database URL, keys) live only in Vercel's environment variables, never in this repo.

</details>

## Tests and verification

```bash
npm test                                      # unit + integration tests (Node test runner)
npm run verify                                # 17 report verification checks (V-PQC / V-ASVS)
python -m unittest discover analytics/tests   # k-anonymity script
npm run attack                                # live attack suite: RBAC, CSRF, sessions
npm run tls-check                             # hybrid post-quantum TLS to the database
npm run build                                 # production build
```

Last full run (5 Dec 2026): **465 tests, 463 passed, 2 skipped, 0 failed**. The tests cover RBAC, MFA,
sessions, CSRF, headers and CSP, crypto, schema rules and every PQ module.
They run against an in-memory database, so they never touch `./.pglite` or Neon. What each
verification ID proves is listed in [docs/verification-checklist.md](docs/verification-checklist.md),
and saved outputs are in [evidence/](evidence/README.md).

## Project layout

```
api/                 Vercel serverless entry (wraps the Express app)
backend/             Express API: permissions, sessions, MFA, crypto, audit, honeytokens (+ tests)
  routes/            feed, account, auth, google, mfa, cups, witness, stats, admin, cron
  pq/                ML-KEM account sealing, ML-DSA + SLH-DSA dual signatures
  db/                connection (Neon / PGlite), schema, migrations, seed
frontend/            React 19 app (Vite): App.jsx, api.js, views/
analytics/           Python k-anonymity job and tests
scripts/             Operator tools: keys, rotation, restore check, attack suites, TLS / PQ benchmarks
tests/               verification/ (report checks) and performance/ (k6)
keys/                Public keys only (PQ signing, ML-KEM account keys per environment)
audit-checkpoints/   Signed audit-log checkpoints
docs/                Architecture, security design, PQC, runbook, screenshots
evidence/            Command output, benchmarks and figures behind the report
```

## Documentation

| Topic | Docs |
|---|---|
| Overview | [architecture.md](docs/architecture.md) · [project-rules.md](docs/project-rules.md) · [threat-model.md](docs/threat-model.md) |
| Access | [permissions.md](docs/permissions.md) · [accounts.md](docs/accounts.md) · [mfa.md](docs/mfa.md) · [db-roles.md](docs/db-roles.md) |
| Cryptography | [crypto.md](docs/crypto.md) · [data-model.md](docs/data-model.md) · [key-rotation.md](docs/key-rotation.md) · [tls.md](docs/tls.md) |
| Post-quantum | [pq-experiment.md](docs/pq-experiment.md) · [pq-kem-audit.md](docs/pq-kem-audit.md) · [pq-signatures.md](docs/pq-signatures.md) · [tls-pqc-plan.html](docs/tls-pqc-plan.html) |
| Operations | [runbook.md](docs/runbook.md) · [continuity.md](docs/continuity.md) · [verification-checklist.md](docs/verification-checklist.md) |
| History | [BUILD_LOG.md](BUILD_LOG.md): who built what, and why |

## Contributing and security reports

Work on your own branch and open a pull request. `main` is protected, and CI (`test` + `secrets`)
must pass before merging. See [CONTRIBUTING.md](CONTRIBUTING.md).

Found a vulnerability? Please report it privately as described in [SECURITY.md](SECURITY.md) instead
of opening a public issue.

## Team

Built by **Habiba Mohamed Harfoosh**, **Mayan Tamer Nassar** and **Moaaz Mohamed Saeed** for the
Data Privacy module (26CSCN26H) at the British University in Egypt.

<sub>References: NSA, <a href="https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF">Announcing the Commercial National Security Algorithm Suite 2.0</a> (2022) ·
NIST <a href="https://csrc.nist.gov/pubs/fips/203/final">FIPS 203</a>, <a href="https://csrc.nist.gov/pubs/fips/204/final">FIPS 204</a>, <a href="https://csrc.nist.gov/pubs/fips/205/final">FIPS 205</a> (2024).</sub>
