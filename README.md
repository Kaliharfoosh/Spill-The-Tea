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

## Project layout

```
.github/
  workflows/ci.yml         CI on every PR and push to main: tests, npm audit, build, gitleaks
  workflows/zap-baseline.yml  Manual passive ZAP scan of the live site
  pull_request_template.md PR checklist (privacy rules, controls, build log)
.zap/rules.tsv             Accepted ZAP findings, each with a reason
api/index.js               Vercel serverless entry (wraps the Express app); must stay in api/
vercel.json                Vercel build, security headers for the page, 10 s function limit
backend/
  app.js                   Express API: middleware order and route mounting
  routes/                  feed (public), account + auth + google (sign-in), cups (WP 2.2), admin (WP 2.4), cron
  permissions.js           The permission matrix and requirePerm() (every access check)
  session.js               __Host-sid sessions: hashed tokens, 30 min idle / 12 h absolute
  csrf.js                  X-Requested-With header required on every write (CSRF)
  google.js                Google OpenID Connect sign-in (PKCE, state, nonce)
  passwords.js             Admin password rules and bcrypt
  mfa.js                   TOTP MFA: secrets, QR codes, checking codes (routes in routes/mfa.js)
  audit.js                 Audit log: logAudit()/audit() for Admin, Moderator and Verifier actions (append-only table)
  server.js                Local dev server (npm run dev); Vercel uses api/index.js instead
  log.js                   Safe logging (logSafe), request IDs, generic error replies
  securityHeaders.js       Security headers for API answers (the page gets the same via vercel.json)
  *.test.js                Tests (npm test, Node's built-in test runner)
  db/connection.js         Neon (production) / PGlite (local) database connection
  db/schema.js             Tables
  db/seed.js               Demo cups (empty database only) and the first Admin (from DEMO_PASSWORD)
frontend/
  index.html               Page shell
  vite.config.js           Vite config; proxies /api to the local API on :3001
  src/                     React app: App.jsx (screens by role), api.js (fetch + CSRF header), views/
docs/                      Delivery plan (PLAN.html), team task briefs (TASKS.md)
evidence/                  Screenshots and command output for the report
CLAUDE.md                  Project rules (also read by Claude Code)
CONTRIBUTING.md            Branch, pull request and CI workflow
SECURITY.md                How to report a vulnerability privately
BUILD_LOG.md               Who built what, and why
```

## Team
Habiba Mohamed Harfoosh · Mayan Tamer Nassar · Moaaz Mohamed Saeed
