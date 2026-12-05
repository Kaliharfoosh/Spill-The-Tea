# Architecture overview

One-page map of how Spill The Tea fits together. Detailed docs are linked from each section; the
diagram is [security-architecture.svg](security-architecture.svg).

**Core privacy property:** cups (posts) are public, but who wrote them is secret, even from Admins.

## 1. Layers

```
 Browser (React SPA, Vite build)              frontend/
   │  HTTPS only (HSTS, CSP, no-referrer)       vercel.json headers for the page
   ▼
 Vercel edge (fra1)
   ├─ static files  → frontend/dist
   └─ /api/*        → one serverless function  api/index.js  (wraps the Express app)
                         │
                         ▼
 Express API                                    backend/app.js
   requestId → securityHeaders → honeytoken IP block → CSRF header → JSON-only + Zod
   → session (__Host-sid) → public routes → profile → MFA step → role routes → 404 → safe errors
                         │  TLS 1.3, hybrid X25519MLKEM768, verified certificate
                         ▼
 PostgreSQL: Neon (production/preview)  |  PGlite (local, no setup)     backend/db/
                         ▲
 Offline Python job: k-anonymity        analytics/k_anonymity.py → campus_stats table
```

The browser never talks to the database. Every access check happens in the API, never only in the UI.

## 2. Repository layout

| Folder | Role |
|---|---|
| `frontend/` | React app. `src/App.jsx` picks screens by role; `src/api.js` adds the CSRF header to every write; `src/views/` holds one file per screen. |
| `api/` | `index.js`, the Vercel serverless entry. Must stay at the repo root. |
| `backend/` | Express API. Cross-cutting modules at the top level, `routes/` per feature, `db/` for connection, schema, migrations and seed, `pq/` for post-quantum crypto. Tests sit next to the code (`*.test.js`). |
| `analytics/` | Python k-anonymity script and its unit tests. |
| `scripts/` | Operator tools: key generation, key rotation, migrations, restore check, attack suites, TLS check, PQ benchmarks, verification. |
| `tests/` | Cross-cutting suites: `verification/` (report checklist V-PQC/V-ASVS) and `performance/` (k6). |
| `keys/` | Public keys only (PQ signing and ML-KEM account keys per environment). Private keys never enter the repo. |
| `audit-checkpoints/` | Signed checkpoints of the hash-chained audit log. |
| `docs/` | Design, security and operations docs ([index](README.md)). |
| `evidence/` | Screenshots and command output used in the report ([index](../evidence/README.md)). |
| `.github/` | CI (tests, npm audit, build, gitleaks) and a manual ZAP baseline scan. |

## 3. Roles (RBAC)

Four roles, enforced by `requirePerm()` in `backend/permissions.js` on every route
([permissions.md](permissions.md)):

| Role | Can do | MFA |
|---|---|---|
| Sipper | Read, react, "I saw this", report | Optional |
| Spiller | + publish and delete own cups | Optional |
| Moderator | + review reports, drain cups, grant/revoke posting, Campus Stats | Required |
| Admin | + manage accounts and sessions, reset student MFA, inspect encrypted rows, audit log | Required |

Role grants are dual-signed (ML-DSA-65 + SLH-DSA) and checked on every request, so a role edited
directly in the database is refused ([pq-signatures.md](pq-signatures.md)).

## 4. Authentication

| Who | How | Doc |
|---|---|---|
| Students | Google OpenID Connect (PKCE, state, nonce) | [accounts.md](accounts.md) |
| Staff | Username + bcrypt password, common-password list | [accounts.md](accounts.md) |
| Everyone with MFA | TOTP (RFC 6238) with QR enrolment, recovery codes, step-up for sensitive actions | [mfa.md](mfa.md) |

Sessions: random token in a `__Host-sid` cookie, only its hash stored; 30 min idle / 12 h absolute.
Rate limits on login and writes.

## 5. Data protection

| Data | Protection | Code |
|---|---|---|
| Cup text, TOTP secrets | AES-256-GCM with `DATA_KEY`, random 96-bit IV, `v1:` key version for rotation | `backend/crypto.js` |
| Who wrote / reported / reacted | HMAC-SHA256 tags with `PEPPER`, no `user_id` on posts | `backend/crypto.js` |
| Account details (email, student ID, birth year, faculty, year, gender) | Sealed with ML-KEM-768 to an **offline** key; the running app cannot decrypt them | `backend/pq/accountSeal.js` |
| Data in transit | HTTPS (HSTS) to the browser; TLS 1.3 with hybrid post-quantum key exchange to Neon | `backend/tlsPolicy.js`, [tls.md](tls.md) |
| Campus statistics | k-anonymised offline, then loaded back into `campus_stats` | `analytics/`, `scripts/load-stats.js` |
| Old data | Daily clean-up cron (`/api/cron/prune`) | `backend/retention.js` |

Details: [crypto.md](crypto.md), [data-model.md](data-model.md), [pq-kem-audit.md](pq-kem-audit.md),
[key-rotation.md](key-rotation.md).

## 6. Detection and response

- **Audit log:** append-only, hash-chained, with signed checkpoints (`backend/audit.js`, `auditChain.js`).
- **Safe logging:** request IDs, no secrets or personal data in logs or error replies (`backend/log.js`).
- **Honeytokens:** fake Admin, fake cup, decoy paths that raise alarms and block the IP (`backend/honeytokens.js`).
- **Doxxing guard:** refuses cups containing phone numbers, emails, IDs or handles (`backend/doxxing.js`).
- **Runbook tools:** sign out a whole role, reset MFA, inspect, rotate keys, restore check
  ([runbook.md](runbook.md), [continuity.md](continuity.md)).

## 7. How a request flows (example: Moderator drains a cup)

1. Browser sends `POST /api/...` with the `__Host-sid` cookie and `X-Requested-With` header.
2. Vercel routes it to `api/index.js`; Express adds a request ID and security headers.
3. CSRF header and JSON body are checked; the body is validated with Zod.
4. The session is loaded; the user's signed role grant is verified.
5. MFA step must be complete; `requirePerm('queue:...')` checks the role. A Spiller gets 403 here.
6. The action runs in Postgres over TLS; an audit row is chained onto the log.
7. The reply carries only safe fields; failures return a generic message and the request ID.

## 8. Testing and verification

| Command | What it proves |
|---|---|
| `npm test` | 465 unit/integration tests (RBAC, MFA, crypto, sessions, CSRF, headers, schema, PQ) |
| `npm run verify` | 17 report checks (`tests/verification/`, IDs in [verification-checklist.md](verification-checklist.md)) |
| `python -m unittest discover analytics/tests` | k-anonymity script |
| `npm run attack` | Live attack suite against routes and sessions |
| `npm run tls-check` | Hybrid TLS to the database |
| CI (`.github/workflows/ci.yml`) | Tests, `npm audit`, build, gitleaks on every PR |
