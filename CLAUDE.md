# Spill The Tea - project rules for Claude

Anonymous campus tea / confessions board for the BUE Data Privacy module (26CSCN26H, Option 1:
Secure & Privacy-Hardened Mini-Application). Team: Habiba Harfoosh, Mayan Nassar, Moaaz Saeed.
Every team member must be able to explain every part, so keep code simple, commented where
the *security reason* isn't obvious, and add a line to BUILD_LOG.md for each milestone.

## Stack
- React 19 + Vite (`frontend/`), Express 5 API (`backend/app.js`), served on Vercel via `api/index.js`.
- Database: Neon Postgres in production (`DATABASE_URL`, TLS required). Locally, if
  `DATABASE_URL` is empty, PGlite (Postgres in WASM, `./.pglite`) is used automatically.
- Schema lives in `backend/db/schema.js`, demo data in `backend/db/seed.js`. Use only `query(sql, params)`
  from `backend/db/connection.js` with `$1` placeholders: never build SQL with string concatenation.
  Changing the schema: bump `SCHEMA_VERSION` and write an upgrade for existing databases. The reset
  command is for disposable demo data. See `docs/data-model.md`.
- Run locally: `npm run dev` (web on :5173, API on :3001).
- Input: every route checks its params, query and body with `validate()` (`backend/validate.js`) and a
  schema from `backend/schemas.js`, and reads only `req.valid`, never `req.body`. Unknown fields get 400;
  write requests with a non-JSON body get 415.
- Security headers live in `backend/securityHeaders.js` (API) and the `headers` block of `vercel.json`
  (React page). Change both together; `backend/headers.test.js` fails if they differ.
- Timeouts: Postgres `statement_timeout` 5 s (`poolOptions` in `backend/db/connection.js`) must stay
  below Vercel's `maxDuration` 10 s. PGlite ignores `statement_timeout`; CI proves it on real Postgres.

## Git & CI (adopted 2026-12-01)
1. **Never commit or push without asking first, every time.** Make the changes, then ask
   "Shall I commit and push this?" and only commit after a clear yes for *that* change. A yes to the
   work is not a yes to committing, even when a plan step says "commit and push".
2. **Never commit straight to `main`.** Work on the person's branch (`habiba`, `mayan`, `moaaz`) and
   open a pull request. `gh` is not installed: push, then give the link
   `https://github.com/Kaliharfoosh/Spill-The-Tea/pull/new/<branch>`.
3. **One change per commit**, short imperative messages ("Add login rate limit").
4. Never print or commit secrets: not in a commit, PR, log, evidence file or chat.
5. Behaviour changes come with tests; run `npm test` and `npm run build` before saying work is done.
6. CI (`.github/workflows/ci.yml`) must be green before merging: jobs `test` (install, tests,
   `npm audit --audit-level=high`, dangerous-sink check, build) and `secrets` (gitleaks, full history).
   Never set `DATABASE_URL` in CI; tests run on PGlite. The `protect-main` ruleset needs 0 approvals.
7. Workflow, PR template and policy: `CONTRIBUTING.md`, `.github/pull_request_template.md`, `SECURITY.md`.

## Privacy & security rules (non-negotiable)
1. **Cups use app-generated public pseudonyms.** `posts.author_handle` holds the assigned handle
   so moderators can suspend posting from a cup. Cups and their APIs must keep real identity fields
   and account IDs private. Ownership = `HMAC-SHA256(PEPPER, "author:" + user_id + ":" + post_id)`
   via `authorTag()` in `backend/crypto.js`; report and reaction tags use their own prefixes
   (`report:`, `reaction:`) so they never match the author tag.
2. **Access control is enforced in the API**, via the permission matrix in `backend/permissions.js`
   and a `requirePerm()` middleware on every route. Hiding a button in React is never the check.
3. Roles: sipper, spiller, witness, verifier, moderator, admin. No role has an `unmask` permission.
4. Sensitive fields (user email/student ID, post content, TOTP secrets) are AES-256-GCM encrypted
   at rest; keys come from env vars, never from the database or the repo.
5. Passwords: bcrypt, cost factor >= 12, minimum length 12. MFA: TOTP (speakeasy + qrcode), with
   replay protection, step-up before sensitive changes, and hashed single-use recovery codes.
6. Never log post authors, reporter identities, passwords, codes or decrypted sensitive data. Log only
   through `logSafe()` from `backend/log.js` (it redacts those fields and strips newlines), never with
   `console.*` directly. Errors reach clients only as `{ error, requestId }` via `errorHandler`.
7. Never expose exact post timestamps to clients; use the fuzzy time labels.
8. Reports store a hashed reporter tag, never a reporter id.
9. Secrets only in `.env` / Vercel env vars. `.env` is git-ignored.

## Theme vocabulary
Posts are "cups". New cups start `served` (published). Moderators can move them to `drained` (hidden).
`brewing` is retained for legacy unpublished drafts.
Verifier verdicts: `steeped` (confirmed) / `weak` (unverified). Reactions: hot ☕, cold 🧊, more 🫖.
The standards below use the plain words (`pending`, `approved`, `hidden`, `Confirmed`, `Unverified`);
in code always use the theme words. The spec's `flagged` state is not modelled yet: decide as a team
before adding it (new status value, or a separate flag on a served cup).

## Security baseline
We follow **OWASP ASVS Level 2**. When implementing or reviewing, cite the control ID you apply
(e.g. `ASVS-AC-02`, `ASVS-SESS-02`) in code comments where the reason isn't obvious, in the pull
request's "Controls:" line and in BUILD_LOG.md. If a standard and the rules above differ, the stricter
one wins. Work added for the standards is in `docs/PLAN.html` and `docs/TASKS.md` (Task D), all owned
by Habiba, who keeps the standards coverage table.
