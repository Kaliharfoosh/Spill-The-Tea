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
| Outside Neon | Git repository | Pinned public keys (`keys/`), signed audit checkpoints (`evidence/`) |

## 2. Milestones and order

| Milestone | Days | Changes the app? | Status |
|---|---|---|---|
| **A. Standalone proof of concept** | 1–3 | Only one read-only field in `/api/health` | **Done 5 Dec** (Vercel preview checked) |
| B. Signed role grants | 4–8 | Yes: schema v11, role change route, session check | Not started; decide after A on preview |
| C. Tamper-evident audit log | 9–10 | Yes: schema v11/v12 columns, scripts | Not started |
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
  stolen environment. If one key leaks: runbook scenario E (to be written in Milestone B): generate a
  new pair, revoke the old key ID in `keys/`, deploy, re-sign the current grants.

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

## 5. Milestone B: signed role grants (planned)

Matches the code as it is today:

- Roles: `sipper`, `spiller`, `moderator`, `admin` (`ROLES` in `backend/permissions.js`).
- The only route that changes a role is `POST /api/users/:id/role` (`backend/routes/admin.js`), and it
  can only move users between student roles. **No one is ever made Admin in the app**: the Admin is
  seeded, and a database check keeps it that way.
- `loadSession` (`backend/session.js`) reads `users.role` on every request.

Steps:

1. Schema v11 plus `backend/db/migrate-v11.js` (same pattern as v10, under `pg_advisory_xact_lock(7331)`):
   - `users.role_version INTEGER NOT NULL DEFAULT 0`
   - `role_grants (id, user_id → users ON DELETE CASCADE, role, version, env, body JSONB, sig_mldsa, sig_slhdsa, created_at)`,
     unique `(user_id, version)`.

   One table holds both signatures; the plan's separate `artifact_signatures` and `signing_key_registry`
   tables are dropped (keys are pinned in git, section 3).
2. `POST /api/users/:id/role`: inside one `db.transaction()`, `UPDATE users ... role_version = role_version + 1`,
   build the grant `{ type: 'role-grant', subject: 'user:<id>', version, payload: { role } }`, sign it,
   and insert it. If signing fails, the role change rolls back.
3. Session check: when `users.role` is `moderator` or `admin`, load the newest grant and verify it
   (both signatures, environment, `version === users.role_version`, `payload.role === users.role`).
   If anything fails, the request gets **Sipper powers only**, never the unsigned role, and
   `logSafe('pq.grant.invalid')` plus an audit row record it. `PQ_ENFORCE=monitor` only logs (first
   deploy); `PQ_ENFORCE=enforce` blocks.
4. `scripts/pq-bootstrap.js`: signs a first grant for the seeded Admin and every existing Moderator.
   `db-reset` and `seed.js` sign too when keys are present.
5. Tests: PQ-02 (set `role = 'moderator'` straight in the database: no powers), PQ-08 (copy an older
   valid grant back: refused by version), PQ-16 (two role changes at once: one wins, and its grant
   matches). The existing RBAC, admin and attack tests stay green.

Cost: about 0.5 s of SLH-DSA signing per role change (more on Vercel's CPU, still well under the 10 s
limit) and about 0.6 ms of verifying per Moderator/Admin request.

## 6. Milestone C: tamper-evident audit log (planned)

- Add `prev_hash` and `hash` (SHA-384) to `audit_log`. Each hash is calculated **inside the INSERT**,
  because the append-only trigger refuses UPDATE, and under `pg_advisory_xact_lock` so two writes at
  once can't fork the chain. The hashed fields are the existing ones (time, actor, action, target,
  request ID). Nothing new about people is stored.
- `scripts/audit-checkpoint.js`: builds a Merkle root over rows `from..to`, signs it with both
  algorithms, and writes it to `evidence/pq-signatures/checkpoints/<n>.json`. Committing that file
  to git puts the checkpoint outside Neon (PQ-12: deleted rows are detected against it).
- `scripts/verify-artifacts.js`: checks the chain and every checkpoint (PQ-11, PQ-12).

## 7. Milestone D: dashboard and evaluation (optional)

Admin-only card on the existing Admin page: suite, active key IDs, environment, number of grants
verified or failed, audit-chain status. No private key and no identity data. Benchmarks on a Vercel
preview (cold and warm). Runbook scenario E. Report write-up.

## 8. Experiments

| ID | Experiment | Expected | Milestone |
|---|---|---|---|
| PQ-01 | Authentic artifact | Accepted | A |
| PQ-02 | Sipper changed to Moderator directly in the test database | Rejected | B |
| PQ-03 | ~~Modify the permission matrix~~ | Dropped: the matrix is code, not data | n/a |
| PQ-04 | Remove the ML-DSA signature | Rejected | A |
| PQ-05 | Remove the SLH-DSA signature | Rejected | A |
| PQ-06 | Corrupt both signatures | Rejected | A |
| PQ-07 | Sign with an untrusted key | Rejected | A |
| PQ-08 | Replay an older valid grant | Rejected (version) | A (check), B (database) |
| PQ-09 | Only the ML-DSA key compromised | Forgery rejected | A |
| PQ-10 | Only the SLH-DSA key compromised | Forgery rejected | A |
| PQ-11 | Edit an old audit row | Detected | C |
| PQ-12 | Delete audit rows | Detected against the git checkpoint | C |
| PQ-13 | Preview artifact used in production | Rejected | A |
| PQ-14 | Key revoked | Rejected | A |
| PQ-15 | Algorithm downgrade (one family, or a different suite) | Rejected | A |
| PQ-16 | Two role changes at once | Consistent state | B |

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
evidence/pq-signatures/          PoC output, benchmarks, Vercel runtime check
```

Tests sit next to the code as `*.test.js` and run with `npm test` (`node --test`), like the rest of the repo.

## 10. Git

Work on `habiba` and open a pull request into `main`, like every other change (CLAUDE.md, CONTRIBUTING.md).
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
