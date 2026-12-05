# Dual-family post-quantum signatures: implementation plan (adapted to the code)

Spill The Tea · Post-Quantum Access Control and Artifact Integrity Layer (PQ-ACIL)
Owner: Habiba. Written 5 December 2026 against branch `habiba` (schema v10, four roles).

This replaces the first draft (`Spill_the_Tea_PQ_Implementation_Plan.docx`), which was written before
anyone had looked at the repository. Section 13 lists every change from that draft and the reason.

**Objective.** Protect the records that decide who has extra powers (Moderator and Admin role
grants) and the audit log, using signatures from two unrelated families of mathematics:

| Family | Algorithm | Standard | Hard problem |
|---|---|---|---|
| Lattice | ML-DSA-65 | NIST FIPS 204 | Module learning-with-errors |
| Hash-based | SLH-DSA-SHA2-192s | NIST FIPS 205 | Only the security of SHA-2 |

An artifact is accepted only if **both** signatures are valid (2 of 2, never "either"). A forger then
has to break two unrelated problems. This protects against one algorithm being broken. It does
**not** protect against a thief who copies both private keys (see section 3).

Both algorithms are built into Node's `node:crypto` (Node 24.16, OpenSSL 3.5.6). No npm package is added.

## 1. Where it sits in the app

| Layer | What exists today | What this plan adds |
|---|---|---|
| React (`frontend/`) | Sipper, Spiller, Moderator, Admin views | Milestone D: Admin integrity card |
| Transport | Hybrid TLS 1.3 `X25519MLKEM768` (WP 3.3) | Nothing |
| Express API (`backend/app.js`) | `loadSession` reads `users.role` on every request | Milestone B: Moderator/Admin role must match a dual-signed grant |
| Access control (`backend/permissions.js`) | Fixed permission matrix in code, `requirePerm()` on every route | Nothing: the matrix is code, guarded by git, CI and `protect-main` |
| Neon / PGlite | `users.role`, append-only `audit_log` (WP 1.10) | Milestone B: `role_grants`; Milestone C: hash-chained `audit_log` |
| Outside Neon | Git repository | Pinned public keys (`keys/`), signed audit checkpoints (`audit-checkpoints/`) |

## 2. Milestones and order

| Milestone | Days | Changes the app? | Status |
|---|---|---|---|
| **A. Standalone proof of concept** | 1–3 | Only one read-only field in `/api/health` | **Done 5 Dec** (Vercel preview checked) |
| **B. Signed role grants** | 4–8 | Yes: schema v11, role change route, session check | **Enforced in production 5 Dec** (`PQ_ENFORCE=enforce`, 3 staff grants) |
| **C. Tamper-evident audit log** | 9–10 | Yes: schema v12 columns, `logAudit`, scripts | **Live 5 Dec** (chain always on; production checkpoint 1 in git) |
| D. Dashboard, Vercel benchmark, write-up | 11–14 | Admin page only | Optional |

B and C are worth doing only if the five brief requirements, the report draft (Week 11) and the
demo are on track. A on its own already gives measured evidence for report section 3.

## 3. Key management (applies to every milestone)

- **Private keys** live only in `.env` (git-ignored) or Vercel environment variables:
  `PQ_MLDSA_PRIVATE_KEY`, `PQ_SLHDSA_PRIVATE_KEY` (base64 PKCS#8). Never in Neon, git, logs, chat or
  screenshots. `npm run pq-keys -- <env>` creates them.
- **Separate keys per environment**: `local`, `preview`, `production` (from `VERCEL_ENV`). Each signed
  artifact names its environment, so a preview artifact is refused in production (PQ-13).
- **Public keys are pinned outside the database**, in `keys/pq-public.<env>.json`, committed to git
  and deployed with the code. Someone who can write to Neon cannot add a trusted key.
  `keys/pq-public.local.json` is git-ignored because each developer has their own local keys.
- **Key IDs** are the first 16 hex characters of SHA-256 over the public key, recomputed when the file
  is loaded, so a key can't be relabelled.
- **Rotation and revocation**: running `pq-keys` again adds a new active pair; `--revoke <keyId>` marks
  a key revoked. Revoked keys are refused (PQ-14).
- **Honest limit**: in Milestone B the server signs role grants during the request, so both private
  keys sit in the same Vercel environment. "Independent signing environments" are not possible on
  our Hobby plan without a second service. Two families protect against a broken algorithm, not a
  stolen environment. If a key leaks: `docs/runbook.md` scenario F (new pair, revoke both old key IDs
  in `keys/`, deploy, `pq-bootstrap --resign` after checking the list).

## 4. Milestone A: standalone proof of concept (built)

| Step | File | What it does |
|---|---|---|
| A1 | `backend/pq/canonical.js` | Deterministic JSON (RFC 8785 subset): sorted keys, no whitespace, integers only, refuses `undefined`, decimals, broken Unicode, non-plain objects |
| A2 | `backend/pq/dualSign.js` | Builds the signed body (context, suite, environment, type, subject, version, key IDs, payload), signs it with both algorithms, verifies with the 2-of-2 rule, loads the trust file and private keys, reports runtime support |
| A3 | `scripts/gen-pq-keys.js` (`npm run pq-keys`) | New key pair per family for one environment; prints the private keys as `.env` lines, writes the public keys to `keys/pq-public.<env>.json`; `--revoke` |
| A4 | `scripts/pq-signature-poc.js` (`npm run pq-poc`) | Runs the attack table below with throwaway keys and prints ACCEPT / REJECT |
| A5 | `scripts/pq-signature-bench.js` (`npm run pq-sig-bench`) | Ed25519 vs ML-DSA-65 vs SLH-DSA-SHA2-192s vs dual: key generation, sign, verify (median, mean, standard deviation, p95) and sizes; optional CSV |
| A6 | `backend/pq/canonical.test.js`, `backend/pq/dualSign.test.js` | Unit tests for every Milestone A experiment; keys made fresh on each run, so CI needs no secret |
| A7 | `/api/health` gains `pq: { "ml-dsa-65": true, "slh-dsa-sha2-192s": true }` | Lets us prove on a Vercel preview that the runtime has both algorithms. No version numbers are shown |

Explainer for the viva: `docs/pq-signatures.md`. Evidence: `evidence/pq-signatures/`.

**Vercel runtime checked (5 Dec):** the `habiba` preview (`dpl_2B9sCke3pvjRzWXRpkStj7XTNsAg`, commit `90f2ef2`, `fra1`)
answered `/api/health` with `"pq":{"ml-dsa-65":true,"slh-dsa-sha2-192s":true}`. Risk R5 is closed.
Evidence: `evidence/pq-signatures/vercel-runtime.txt`. Milestone A is complete.

## 5. Milestone B: signed role grants (built)

Matches the code as it is today:

- Roles: `sipper`, `spiller`, `moderator`, `admin` (`ROLES` in `backend/permissions.js`).
- The only route that can grant or remove Moderator is `POST /api/users/:id/role` (`backend/routes/admin.js`).
  **No one is ever made Admin in the app**: the Admin is seeded, and a database check keeps it that way.
  The Moderator routes `grant-posting` / `revoke-posting` only move students between Sipper and Spiller,
  so they are not signed.
- `loadSession` (`backend/session.js`) reads `users.role` on every request.

What was built:

| Part | Where | What it does |
|---|---|---|
| Schema v11 | `backend/db/schema.js` (`ROLE_GRANTS`), `backend/db/migrate-v11.js`, `scripts/migrate-db.js` | `users.role_version`; `role_grants (user_id, version, role, artifact JSONB, created_at)`, primary key `(user_id, version)`. A trigger refuses UPDATE, TRUNCATE, and DELETE while the user exists (account deletion still cascades). `spill_app` gets only SELECT and INSERT on it |
| Signing | `recordGrant()` in `backend/roleGrants.js`, called from the Admin role route and `seedAdmin()` | Same transaction as the `UPDATE users`: if signing fails, the role change is rolled back (500) |
| Version numbers | Admin route and bootstrap | Next version = 1 + the larger of `users.role_version` and the newest grant, so rewinding `role_version` can't cause a clash |
| Checking | `effectiveRole()` in `backend/roleGrants.js`, called by `loadSession` | For a Moderator/Admin, the NEWEST grant must verify (both families, env, type, subject) and match `users.role` and `users.role_version`. If not: `pq.grant.invalid` log (warn); with `enforce`, the request acts as **sipper** |
| Switch | `PQ_ENFORCE` env var | empty/`off` = nothing signed or checked (CI, laptops without keys); `monitor` = sign and check, only log; `enforce` = deny. Any other value counts as `enforce` |
| Trusted keys on Vercel | `vercel.json` `"includeFiles": "keys/**"` | Ships `keys/pq-public.<env>.json` with the function. `PQ_TRUST_DIR` overrides it in tests only (ignored when `NODE_ENV=production`) |
| Bootstrap | `npm run pq-bootstrap -- --env <env> (--dry-run \| --yes) [--resign]` | Signs a first grant for Moderators/Admins with **no** grant (from before v11). Accounts whose grants FAIL are listed as `SKIPPED`, not signed, because that is what tampering looks like. `--resign` only after a key rotation |
| Runbook | `docs/runbook.md` scenario F | Tampering, one or both keys leaked, lockout (switch to `monitor`) |

**Rollout.** Checked 5 Dec: Vercel's `DATABASE_URL` (from the Neon integration) is set for **Production and
Preview together**, so previews use the production database. Until Preview has its own Neon branch, roll
out on **production only**. Never run the bootstrap with preview keys against this database: the grants
would say `env: preview`, a production server would refuse them, and every Moderator and the Admin
would lose their powers once `enforce` is on.

1. Schema v11 (with the merge): run the migration as the owner,
   `node --env-file-if-exists=.env scripts/migrate-db.js --yes`, and merge straight after. The app refuses
   the other version, so the site is down between the two steps, as with v10.
2. `npm run pq-keys -- production`: put the two printed lines into Vercel (**Production only**), commit
   `keys/pq-public.production.json` and merge it.
3. Set `PQ_ENFORCE=monitor` in Vercel (Production) and redeploy.
4. With the same keys in your local `.env` and the owner `DATABASE_URL`:
   `npm run pq-bootstrap -- --env production --dry-run`, check the list is exactly the real staff, then `--yes`.
   Remove the private keys and the owner string from your `.env` afterwards.
5. Check the Vercel logs show no `pq.grant.invalid`, then set `PQ_ENFORCE=enforce` and redeploy.
6. Demo: make a Sipper a Moderator directly in the Neon SQL editor and show the queue still refuses them.

Previews keep `PQ_ENFORCE` unset, so they neither sign nor check. Because they share the database,
**change roles only on the production site**: a role change made on a preview raises `role_version`
without a grant, and production would then refuse that account (fix: change the role again on production). If Preview later gets its own Neon branch
(the Neon integration can create one per preview), repeat steps 2–5 there with `preview` keys first.

Cost (measured in the tests): about 0.5 s of SLH-DSA signing per role change, and well under 1 ms of
verification per Moderator/Admin request (one indexed query plus two signature checks).

## 6. Milestone C: tamper-evident audit log (built)

**Why it matters more than planned.** The live app connects to Neon as the database **owner**: the
restricted `spill_app` role was never created (team decision, 5 Dec, `docs/db-roles.md`). An owner can
switch off the append-only trigger, edit or delete audit rows and switch it back on. Milestone C makes
that detectable without trusting the database.

- **Schema v12** (`backend/db/migrate-v12.js`): `audit_log.prev_hash` and `audit_log.hash`, SHA-384 in
  hex (a CHECK allows nothing else). Rows from before v12 keep NULL: the trigger stops anyone filling
  them in, and the chain starts at the first new row. Nothing new about people is stored.
- **Hash chain** (`backend/auditChain.js`, used by `logAudit`): one transaction takes
  `pg_advisory_xact_lock(7332)`, reads the newest hash, and inserts the row with
  `hash = SHA-384(canonical { v, prev_hash, at, actor_id, action, target, request_id })`. The time is set
  in JS because it is hashed. The lock means two writes at once can't fork the chain (tested with 12
  parallel writes), and committed rows always form an unbroken prefix.
- **Signed checkpoints** (`npm run audit-checkpoint -- --env <env>`): an RFC 6962-style Merkle root over
  **every** row so far (old unchained rows included), signed with both algorithms as type
  `audit-checkpoint`, subject `audit_log`, version = checkpoint number. Written to
  `audit-checkpoints/<env>-<n>.json` and committed: git is the copy outside Neon (PQ-12). A broken chain
  is refused, so a checkpoint never blesses tampering. Local checkpoints are git-ignored.
- **Verify** (`npm run verify-artifacts -- --env <env>`): in a READ ONLY, REPEATABLE READ transaction,
  checks the chain, then each checkpoint's two signatures against `keys/pq-public.<env>.json` and its
  count, root and chain head against the rows now (PQ-11, PQ-12). Needs no private key. Exit code 4 =
  tampering (runbook scenario G).
- **Demo:** `npm run audit-poc` runs eight attacks on an in-memory database
  (`evidence/pq-signatures/audit-chain-proof.txt`).

| Attack (as owner, trigger switched off) | Caught by |
|---|---|
| Edit a row | Its hash (chain) and the checkpoint root |
| Edit a row and recompute every hash after it | Checkpoint root and chain head |
| Delete rows (middle, end, or old unchained rows) | Checkpoint count and root |
| Insert a fake row into the signed part | Chain links |
| Write a new checkpoint for the edited log | Not signed by a pinned key (PQ-07) |
| Delete or rewrite rows **newer than the last checkpoint** | **Not caught** if the hashes are recomputed |
| Append a fake but well-formed new row | **Not caught**: the app appends rows the same way |

The last two rows are the honest limits: checkpoint often (the runbook says daily and before every
demo). Production checkpoints need the production signing keys, which exist only after the rollout in
section 5.

## 7. Milestone D: dashboard and evaluation (optional)

Admin-only card on the existing Admin page: suite, active key IDs, environment, number of grants
verified or failed, audit-chain status. No private key and no identity data. Benchmarks on a Vercel
preview (cold and warm). Runbook scenario F drill. Report write-up.

## 8. Experiments

| ID | Experiment | Expected | Milestone |
|---|---|---|---|
| PQ-01 | Authentic artifact | Accepted | A |
| PQ-02 | Sipper changed to Moderator directly in the test database | Rejected (acts as Sipper) | B, tested |
| PQ-03 | ~~Modify the permission matrix~~ | Dropped: the matrix is code, not data | n/a |
| PQ-04 | Remove the ML-DSA signature | Rejected | A |
| PQ-05 | Remove the SLH-DSA signature | Rejected | A |
| PQ-06 | Corrupt both signatures | Rejected | A |
| PQ-07 | Sign with an untrusted key | Rejected | A |
| PQ-08 | Replay an older valid grant | Rejected (version) | A (check), B (database), tested |
| PQ-09 | Only the ML-DSA key compromised | Forgery rejected | A |
| PQ-10 | Only the SLH-DSA key compromised | Forgery rejected | A |
| PQ-11 | Edit an old audit row | Detected | C |
| PQ-12 | Delete audit rows | Detected against the git checkpoint | C |
| PQ-13 | Preview artifact used in production | Rejected | A |
| PQ-14 | Key revoked | Rejected | A |
| PQ-15 | Algorithm downgrade (one family, or a different suite) | Rejected | A |
| PQ-16 | Two role changes at once | Consistent state | B, tested |

Plus in A: a payload edited after signing (Sipper → Admin), and the two signatures swapped.

## 9. Files (adapted to the repo layout)

```
backend/pq/canonical.js          backend/pq/canonical.test.js
backend/pq/dualSign.js           backend/pq/dualSign.test.js
scripts/gen-pq-keys.js           npm run pq-keys -- <local|preview|production>
scripts/pq-signature-poc.js      npm run pq-poc
scripts/pq-signature-bench.js    npm run pq-sig-bench -- [rounds] [out.csv]
keys/pq-public.<env>.json        pinned public keys (local one git-ignored)
docs/pq-signatures-plan.md       this plan
docs/pq-signatures.md            explainer for the viva
backend/roleGrants.js            signed role grants (B)
backend/auditChain.js            hash chain, Merkle root, checkpoints (C)
backend/auditCheckpoints.js      checkpoint files in audit-checkpoints/
scripts/audit-checkpoint.js      npm run audit-checkpoint -- --env <env>
scripts/verify-artifacts.js      npm run verify-artifacts -- --env <env>
scripts/audit-chain-poc.js       npm run audit-poc
audit-checkpoints/<env>-<n>.json signed checkpoints (local ones git-ignored)
evidence/pq-signatures/          PoC output, benchmarks, Vercel runtime check
```

Tests sit next to the code as `*.test.js` and run with `npm test` (`node --test`), like the rest of the repo.

## 10. Git

Work on `habiba` and open a pull request into `main`, like every other change (docs/project-rules.md, CONTRIBUTING.md).
Never commit or push without asking first. One change per commit, short imperative messages, e.g.
"Add dual-family signature proof of concept".

## 11. Risks (likelihood × impact, 1–5 each)

| # | Risk | Before | Mitigation | After |
|---|---|---|---|---|
| R1 | Not finished before the Week 11 draft and Week 12 submission | 16 | A first; B only if on track; C and D optional | 8 |
| R2 | A member can't explain it in the individual discussion | 16 | Small modules, `docs/pq-signatures.md`, everyone runs `npm run pq-poc` | 8 |
| R3 | A bug locks out every Moderator and Admin | 15 | `PQ_ENFORCE=monitor` first, preview first, bootstrap script | 8 |
| R4 | Flaw in our own dual-signature format | 15 | Everything bound in the signed body; the experiments in section 8 | 5 |
| R5 | Vercel's Node lacks an algorithm | 10 | `/api/health` check on preview (A7): passed 5 Dec | 0 (closed) |
| R6 | Both private keys stolen from one Vercel environment | 10 | Per-environment keys, never in Neon or git, revocation | 8 |
| R7 | Concurrent audit writes fork the chain | 9 | Advisory lock in the transaction | 3 |
| R8 | Seed, reset and existing tests break | 9 | Throwaway test keys; signing skipped when no keys are set | 3 |
| R9 | A full database restore brings back old grants | 8 | Git checkpoints; recorded as a remaining risk | 6 |
| R10 | Signed role history conflicts with deletion and retention | 8 | Only user id and role; `ON DELETE CASCADE` | 4 |
| R11 | Latency and storage | 4 | Role changes are rare | 2 |

Total 120 → 55 (R5 closed after the preview check). Threats reduced: a role edited directly in Neon (10 → 5) and audit rows edited after
the trigger is dropped (8 → 4).

## 12. References

- NIST FIPS 204, ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
- NIST FIPS 205, SLH-DSA: https://csrc.nist.gov/pubs/fips/205/final
- NIST FIPS 203, ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
- RFC 8785, JSON Canonicalization Scheme: https://www.rfc-editor.org/rfc/rfc8785.html
- Node.js crypto API: https://nodejs.org/api/crypto.html
- OWASP ASVS: https://owasp.org/www-project-application-security-verification-standard/

## 13. Changes from the first draft

| Draft said | Changed to | Why |
|---|---|---|
| Schema version 9 | Next migration is v11 | The code is at `SCHEMA_VERSION = 10` |
| `lib/security/...`, `tests/security/` | `backend/pq/`, tests next to the code | Repo convention; `node --test` already finds them |
| Sign Admin role assignments | Sign only the seeded Admin's first grant | The app never makes anyone Admin |
| Sign the ACM matrix and "security configurations" | Dropped | The matrix is a code constant guarded by git and CI; a key on the same server proves nothing; configurations were undefined |
| `signing_key_registry` and `artifact_signatures` tables | Public keys in `keys/*.json`; both signatures in one `role_grants` row | Trusted keys must not be editable in the database; simpler |
| Independent signing environments | Per-environment keys, with the limit stated | Signing happens in Vercel requests; no second service |
| Checkpoints "stored independently" | Committed to git under `evidence/` | Nothing outside Neon was set up to hold them |
| Full RFC 8785 | Subset: integers only | Avoids number-formatting rules we don't need |
| Branch `feature/pq-dual-family-signatures` | Branch `habiba` + pull request | Team git rules |
| Four roles "Spiller / Sipper / Moderator / Admin" | Same | Already correct |
