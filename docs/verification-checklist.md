# Verification & Test Checklist (PQC, transport, storage, ASVS L2, serverless performance)

Spill The Tea, BUE Data Privacy 26CSCN26H. Written 5 Dec 2026. Each row has an ID you can cite in the
report, the command that runs it, what PASS looks like and the result of the last run. Evidence files are
under `evidence/verification/2026-12-05/` and `evidence/performance/2026-12-05-pq-coldwarm/`.

**What each test proves, and what it doesn't.** This app's post-quantum key exchange is
`X25519MLKEM768` *inside TLS 1.3* (app → Neon, forced by `backend/tlsPolicy.js`). There is no
application-level KEM: data at rest is AES-256-GCM with keys from env vars. PQ signatures are
ML-DSA-65 **and** SLH-DSA-SHA2-192s (2-of-2) over role grants and audit checkpoints. The tests follow
the system as it was built. Where the brief or a template asks for something we did not build, that is
listed under "Not built" at the end.

**Test runner.** The project uses Node's built-in `node:test` (the same `test` / `assert` style as
Vitest), so the suite runs in the existing CI with no new dependency.

---

## How to run everything (PowerShell, from `SpillTheTea/`)

```powershell
npm run verify
```
```powershell
npm test
```
```powershell
npm run verify-live -- -NeonHost <your-neon-host>
```
```powershell
npm run pq-coldwarm -- 5 evidence/performance/<date>-pq-coldwarm
```

- `npm run verify`: the 17 automated tests below (part 1 + part 2, about 3 s, offline). `npm test` runs them as well, along with the other ~400 tests, and so does CI.
- `verify-live`: read-only checks against the deployed site and Neon (part 3, needs the internet).
- `scripts/verify-at-rest.sql`: paste into the Neon SQL Editor (part 4, read-only SELECTs).
- `pq-coldwarm`: cold vs warm benchmark and bundle footprint (part 5).

Save the console output (or the files the scripts write) as evidence. Never paste `DATABASE_URL` anywhere.

---

## Part 1: PQC and symmetric crypto (`tests/verification/pqc.test.js`)

| ID | Test | PASS criteria | FAIL means | Last run |
|---|---|---|---|---|
| V-PQC-01 | ML-KEM-768 encapsulate → decapsulate round trip | Both sides get the same 32-byte secret; ciphertext is exactly 1088 B (FIPS 203) | KEM broken or the wrong parameter set | PASS |
| V-PQC-02 | Hybrid combination: X25519 ECDH + ML-KEM-768 | Client and server derive the same 64-byte `mlkem_ss ‖ x25519_ss`. Changing either half changes it | Hybrid secret not reproducible | PASS |
| V-PQC-03 | Tampered ML-KEM ciphertext (bit flip at bytes 0, 1, 500, 1087) | Decapsulation returns a *different* secret (implicit rejection, so the TLS Finished check fails) | A forged ciphertext would yield the real key | PASS |
| V-PQC-04 | Freshness: 200 encapsulations | 400 distinct secrets and ciphertexts | Randomness failure | PASS |
| V-PQC-05 | Real TLS 1.3 handshake on loopback with `databaseTlsOptions()` | Options are exactly `{rejectUnauthorized:true, minVersion:'TLSv1.3', ecdhCurve:'X25519MLKEM768'}`; handshake authorised, `TLSv1.3`, an AEAD suite | DB client would not use hybrid PQ TLS | PASS |
| V-PQC-06 | Downgrade attempts | Classical-only client vs PQ-only server refused. Our client vs a TLS 1.2 server refused. Our client vs a classical-only TLS 1.3 server refused | The DB link could silently fall back to non-PQ or TLS 1.2 | PASS |
| V-PQC-07 | Untrusted certificate over the hybrid group | Refused (`SELF_SIGNED…` / `UNABLE_TO_VERIFY…`) | MITM possible despite PQ KEX | PASS |
| V-PQC-08 | ML-DSA-65 + SLH-DSA dual signature, bit flips at the start/middle/end of each signature, and role changed `moderator → admin` in the signed body | Authentic artifact verifies. Signature sizes are 3309 B / 16224 B. Each flip fails *that* family's check. The escalated body fails both | Forged or escalated role grants would be accepted | PASS |
| V-PQC-09 | AES-256-GCM IV uniqueness: 10,000 encryptions of the same plaintext | 10,000 distinct 12-byte IVs and ciphertexts; 16-byte tag; `v1:` key-version prefix | IV reuse (GCM key-recovery risk) | PASS |
| V-PQC-10 | AES-GCM tamper: bit flips in IV, tag and ciphertext; tag cut to 8 B; unknown key version | Every case throws a generic `DecryptionError` that never echoes the input | Tampered data would decrypt, or the error leaks data | PASS |

V-PQC-05 to 07 create a throwaway certificate with the `openssl` CLI (any version, because the handshake runs in
Node's bundled OpenSSL 3.5.6). If `openssl` is missing, those three tests report SKIP, not FAIL.
Deeper existing suites: `backend/pq/dualSign.test.js` (24 tests, PQ-01…PQ-16), `npm run pq-poc` (15 attacks),
`backend/crypto.test.js`, `backend/db/tls.test.js`.

## Part 2: OWASP ASVS L2 integration tests (`tests/verification/asvs.test.js`)

These run against the real Express app over HTTP, with an in-memory PGlite database seeded with the real schema.

| ID | Control | Test | PASS criteria | Last run |
|---|---|---|---|---|
| V-ASVS-01 | ASVS-HDR-01/02 | `/api/health`, `/api/posts` and a 404 | HSTS `max-age` ≥ 31536000 + `includeSubDomains`; `nosniff`; CSP has `default-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`, `base-uri 'none'`, and no `unsafe-inline`/`unsafe-eval` in `script-src`; `Cache-Control: no-store`; no `X-Powered-By` | PASS |
| V-ASVS-02 | ASVS-HDR-02 | `vercel.json` page headers vs API headers | Identical to `SECURITY_HEADERS` | PASS |
| V-ASVS-03 | ASVS-VAL-01, AC-04, API-01 | Zod on `POST /api/cups` | Valid cup → 201. Extra fields (`status`, `author_tag`, `role`) → 400. Wrong type, missing field or over-length content → 400. `text/plain` body → 415. Error body is only `{error, requestId}` | PASS |
| V-ASVS-04 | ASVS-VAL-01, baseline rule 2 | 5 SQLi payloads in the path param, the cup body and the login | Path param → 400 (never reaches SQL). As cup content, stored and returned literally. Login → 401. Row counts change only by the cups added | PASS |
| V-ASVS-05 | ASVS-AUTH-03, API-03 | 6 failed admin logins from one IP | `401 ×5`, then `429` with `Retry-After` > 0 | PASS |
| V-ASVS-06 | ASVS-AC-02 (IDOR/BOLA) | Spiller B deletes or edits Spiller A's cup | DELETE → 403, PUT → 403/404, cup still in DB. Owner's DELETE → 204 (control) | PASS |
| V-ASVS-07 | ASVS-AC-01/03, API-04 | Lower roles on higher routes, plus a missing CSRF header | Anonymous create → 401. Sipper create → 403. Spiller → queue/admin 403. Moderator → `/admin/users`, `/admin/inspect` 403. No `X-Requested-With` → 403 | PASS |

Evidence: `evidence/verification/2026-12-05/verify.txt` (17/17). The full suite on 5 Dec 2026: 419 tests, 417 pass,
0 fail, 2 skipped. The 2 skipped tests need a throwaway real Postgres, which CI provides.

## Part 3: Transport, live (`scripts/verify-live.ps1`)

| ID | Check | Command (OpenSSL ≥ 3.5) | PASS criteria | Last run |
|---|---|---|---|---|
| V-TLS-01 | Vercel hybrid PQ | `openssl s_client -connect spill-the-tea-jet.vercel.app:443 -servername spill-the-tea-jet.vercel.app -tls1_3 -groups X25519MLKEM768 -brief` | `Protocol version: TLSv1.3`, `Negotiated TLS1.3 group: X25519MLKEM768`, `Verification: OK` | PASS (via `tls-check`) |
| V-TLS-02 | Vercel refuses old TLS | same with `-tls1_1` | Handshake fails | (needs OpenSSL 3.5 CLI) |
| V-TLS-03 | Neon hybrid PQ | `openssl s_client -starttls postgres -connect <neon-host>:5432 -servername <neon-host> -tls1_3 -groups X25519MLKEM768 -brief` | As V-TLS-01 | PASS (via `tls-check`: `TLSv1.3 X25519MLKEM768`) |
| V-TLS-04 | Neon with a classical client (info) | same with `-groups X25519` | Informational: Neon still accepts classical clients. Our *client* refuses them (V-PQC-06) | n/a |
| V-LIVE-01 | Headers on the deployed site | `GET /` and `/api/health` | Same criteria as V-ASVS-01 | PASS |
| V-LIVE-02/03 | Access control, live | anonymous `GET /api/admin/users`, `POST /api/cups` | 401 | PASS |
| V-LIVE-04 | SQLi in path, live | `DELETE /api/cups/1%20OR%201=1` | 400 or 401, never 2xx/500 | PASS (401) |

Windows note: Git for Windows ships OpenSSL 1.1.1, which cannot offer `X25519MLKEM768`. The script detects this
and falls back to `npm run tls-check`, which does the same "offer only the hybrid group" handshake with
Node's OpenSSL 3.5.6. To run the CLI commands themselves, use OpenSSL 3.5+ (for example WSL with a recent Ubuntu).
Observed and outside our control (informational, from `tls-check`): Vercel still accepts TLS 1.2 and classical
X25519 for old browsers.

## Part 4: Storage on Neon (`scripts/verify-at-rest.sql`, read-only)

| ID | Query | PASS criteria | Status |
|---|---|---|---|
| V-DB-01 | `pg_stat_ssl` for this session | `ssl = t`, `version = TLSv1.3` (the group isn't visible server-side, so V-TLS-03 covers it) | Run on Neon |
| V-DB-02 | Regex over `email_enc`, `student_id_enc`, `totp_secret_enc`, `content_enc` | `not_encrypted = 0` for every field (format `v<n>:<12-B IV>:<16-B tag>:<ct>`) | Verified on PGlite; run on Neon |
| V-DB-03 | Newest 5 cups as stored | Screenshot shows ciphertext and an HMAC tag, with no author/user column | Run on Neon (demo screenshot) |
| V-DB-04 | Duplicate (key version, IV) pairs | 0 rows | Verified on PGlite; run on Neon |
| V-DB-05a | RLS status | **Expected: RLS off on all tables, 0 policies.** We did not build RLS (see below) | Documents a design choice |
| V-DB-05b/c | `spill_app` privileges, current login | Today on Neon: **known gap**. `spill_app` doesn't exist there and the app connects as the owner (`docs/db-roles.md`). Passes on CI Postgres (`backend/db/roles.test.js`) | Gap: report it honestly |

## Part 5: Serverless performance and bundle (`npm run pq-coldwarm`, `verify-live` latency)

Local run, 5 Dec 2026: Node 24.16.0, OpenSSL 3.5.6, Windows x64, 5 cold processes
(`evidence/performance/2026-12-05-pq-coldwarm/pq-coldwarm.{md,csv,json}`).

| ID | Metric | Result |
|---|---|---|
| V-PERF-01 | New Node process: spawn → crypto modules loaded → exit | ~44 ms (module import alone: ~4 ms) |
| V-PERF-02 | Per operation, cold first call vs warm median (ms) | ML-KEM-768 encaps 0.05 / 0.02 · decaps 0.10 / 0.03 · ML-DSA-65 sign 0.32 / 0.47, verify 0.22 / 0.10 · SLH-DSA sign 482 / 486, verify 0.49 / 0.42 · dual-sign grant 486 / 488 · AES-GCM encrypt 0.22 / 0.01 |
| V-PERF-02 | Memory | RSS 43 MB; +3 MB during PQ work; heap 6 MB |
| V-PERF-02 | Bundle | PQ library: **0 KB** (built into `node:crypto`); `keys/` trust stores 3 KB. The largest dependency is `zod` (6 MB unpacked; Vercel traces only the files that are imported) |
| V-PERF-03 | Vercel `/api/health`, 5 sequential requests (`latency.csv`) | Total 212–225 ms, TLS handshake done at ~127–142 ms (client → fra1). None of these was a cold start. For a cold sample, run once after ≥ 15 min idle: the first request includes the per-instance `pqSupport()` key generation (~50 ms) |

How to read it: ML-KEM and ML-DSA cost well under 1 ms, far below network latency, so the PQ cost on a request
is negligible. The only expensive operation is SLH-DSA signing (~0.5 s). It runs only when an Admin changes a
role or a checkpoint is made, never on a normal request, and it stays well inside the 10 s `maxDuration`.
Cold/warm ratios above 1 come from first-call JIT and OpenSSL setup, not from the algorithms themselves.
Existing TLS handshake byte and latency data: `evidence/3.3-pq-bench.txt` (+1,176 B / +1,088 B, no measurable latency).

---

## Not built (requested by the template, stated honestly)

| Item | Status | What we have instead |
|---|---|---|
| Application-level `X25519 + ML-KEM-768` key exchange wrapping data keys | Not built | Hybrid KEM is used where the harvest-now-decrypt-later risk is, in TLS 1.3 on the app → Neon link (V-PQC-05/06, V-TLS-03). Data keys come from Vercel env vars |
| PostgreSQL Row-Level Security | Not built | Per-user isolation in the API (`requirePerm`, HMAC ownership tags, V-ASVS-06/07); append-only triggers; signed role grants. RLS would need a DB role per request, which doesn't fit a pooled serverless connection. Any change is a team decision |
| `spill_app` least-privilege login on Neon | Built and tested, **not deployed** | `docs/db-roles.md`; V-DB-05b passes on CI Postgres |
| Vitest | Not used | `node:test`, already in CI, with the same assertions |
| Live rate-limit test on production | Deliberately not run | It would lock out the shared NAT IP. Covered offline by V-ASVS-05 and `backend/rateLimit.test.js` |
