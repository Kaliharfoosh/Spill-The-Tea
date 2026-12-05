# Evidence

Proof for the report's technical appendix and the demo. Save files here as you finish each work package.

- Screenshots: name them `<WP>-<what>.png`, e.g. `3.1-mfa-login.png`, `3.4-ciphertext-in-db.png`.
- Command output: paste into a `.txt` file, e.g. `2.3-attack-sh-output.txt`, `3.3-curl-headers.txt`.

Never save real passwords, keys, TOTP secrets or decrypted personal data here: this repository is public.

## What is here

| Path | Proves |
|---|---|
| `1.6-security-checks.txt` | Early security checks (headers, dependencies) |
| `2.3-attack-suite.txt` | Attack suite against routes and sessions (RBAC, CSRF, sessions) |
| `3.1-*`, `four-role-mfa.md` | TOTP MFA in the login flow, for every role |
| `3.2-cup-encryption-tests.txt` | Cup text encrypted at rest (AES-256-GCM) |
| `3.3-*` | TLS in transit, hybrid post-quantum TLS to Neon, benchmarks |
| `3.5-mfa-hardening-tests.txt` | MFA replay protection, step-up, recovery codes |
| `4.2-campus-stats-access.txt` | k-anonymised Campus Stats and who can read them |
| `default-posting-tests.txt`, `instant-posting-tests.txt` | Posting rules per role |
| `feed-desktop.png`, `account-mobile.png` | Screenshots of the running app |
| `pq-kem-*`, `pq-signatures/` | ML-KEM account sealing and dual-signature proofs |
| `verification/2026-12-05/` | `npm run verify` and `verify-live` results (17/17) |
| `performance/` | k6 load test and PQ cold/warm timings |
| `report-2026-12-05/` | Command output and figures used in the technical report (with the scripts that made them) |
