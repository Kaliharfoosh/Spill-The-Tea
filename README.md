# 🫖 Spill The Tea

[![CI](https://github.com/Kaliharfoosh/Spill-The-Tea/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaliharfoosh/Spill-The-Tea/actions/workflows/ci.yml)

An anonymous campus "tea" and confessions board, built as a privacy-hardened mini-application
for the BUE Data Privacy module (26CSCN26H).

**Core privacy property:** posts are public, but who wrote them is secret, even from admins.

**Live:** https://spill-the-tea-jet.vercel.app

## Run it locally

Requires Node.js 20 or newer.

```bash
npm install
npm run dev
```

Open http://localhost:5173. With no `.env`, the app uses a built-in local Postgres (PGlite)
with demo data, so no database setup is needed.

To sign in locally, copy `.env.example` to `.env` and fill in:

- `DATA_KEY` and `PEPPER` (`node scripts/gen-keys.js` prints both),
- `DEMO_PASSWORD` for the first Admin (username `admin`, 12-64 characters),
- `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` for student sign-in (a Google Cloud OAuth client with
  `http://localhost:5173/api/auth/google/callback` as an authorised redirect URI).

How sign-in, sessions and roles work: [docs/accounts.md](docs/accounts.md).
To use the real cloud database instead, fill in `DATABASE_URL` as well.

## Deploy (Vercel + Neon)

1. Import this GitHub repo in Vercel (framework: Vite, detected from `vercel.json`).
2. In the Vercel project: **Storage → Create Database → Neon** (free plan) and connect it.
   This adds `DATABASE_URL` to the project automatically. Then redeploy.
3. Tables and demo data are created automatically on the first request.
4. Every merge to `main` redeploys production automatically; pull requests get preview deploys.
5. Secrets (database URL, keys) are added only in Vercel's environment-variable settings, never in
   files in this repo.

## Contributing

Work on your own branch and open a pull request; `main` is protected and CI (`test` + `secrets`)
must be green before merging. See [CONTRIBUTING.md](CONTRIBUTING.md). Found a security problem?
See [SECURITY.md](SECURITY.md); please don't open a public issue.

## Architecture

See [docs/architecture.md](docs/architecture.md) for the one-page overview (layers, roles,
encryption, request flow) and [docs/README.md](docs/README.md) for every design and operations doc.

## Tests

```bash
npm test                                      # unit + integration tests (Node test runner)
npm run verify                                # report verification checks (tests/verification)
python -m unittest discover analytics/tests   # k-anonymity script
npm run build                                 # production build of the React app
```

## Project layout

```
.github/
  workflows/ci.yml         CI on every PR and push to main: tests, npm audit, build, gitleaks
  workflows/zap-baseline.yml  Manual passive ZAP scan of the live site
  pull_request_template.md PR checklist (privacy rules, controls, build log)
.zap/rules.tsv             Accepted ZAP findings, each with a reason
api/index.js               Vercel serverless entry (wraps the Express app); must stay in api/
vercel.json                Vercel build, security headers for the page, daily clean-up cron
backend/
  app.js                   Express API: middleware order and route mounting
  routes/                  feed (public), account, auth, google, mfa, cups, witness, stats, admin, cron
  permissions.js           The permission matrix and requirePerm() (every access check)
  session.js               __Host-sid sessions: hashed tokens, 30 min idle / 12 h absolute
  csrf.js                  X-Requested-With header required on every write (CSRF)
  google.js                Google OpenID Connect sign-in (PKCE, state, nonce)
  passwords.js             Staff password rules and bcrypt
  mfa.js                   TOTP MFA: secrets, QR codes, checking codes (routes in routes/mfa.js)
  crypto.js                AES-256-GCM encryption and HMAC tags (DATA_KEY, PEPPER)
  audit.js, auditChain.js  Append-only, hash-chained audit log with signed checkpoints
  roleGrants.js            Dual-signed (post-quantum) role grants
  honeytokens.js           Breach tripwires: fake Admin, fake cup, decoy paths
  doxxing.js               Refuses cups containing personal details
  rateLimit.js, retention.js, validate.js, schemas.js, log.js, securityHeaders.js, tlsPolicy.js
  pq/                      ML-KEM account sealing, ML-DSA + SLH-DSA dual signatures
  db/                      connection (Neon / PGlite), schema (v13), migrations, seed
  server.js                Local dev server (npm run dev); Vercel uses api/index.js instead
  *.test.js                Tests next to the code they test
frontend/
  index.html, vite.config.js
  src/                     React app: App.jsx (screens by role), api.js (fetch + CSRF header), views/
analytics/                 k-anonymity script (Python) and its tests
scripts/                   Operator tools: keys, rotation, migrations, restore check, attacks, TLS, PQ, verify
tests/                     verification/ (report checks) and performance/ (k6)
keys/                      Public keys only (PQ signing, ML-KEM account key per environment)
audit-checkpoints/         Signed audit-log checkpoints
docs/                      Architecture, security design, PQ, runbook and continuity (index: docs/README.md)
evidence/                  Screenshots, command output and benchmarks for the report
CLAUDE.md                  Project rules (also read by Claude Code)
CONTRIBUTING.md            Branch, pull request and CI workflow
SECURITY.md                How to report a vulnerability privately
BUILD_LOG.md               Who built what, and why
```

## Team
Habiba Mohamed Harfoosh · Mayan Tamer Nassar · Moaaz Mohamed Saeed
