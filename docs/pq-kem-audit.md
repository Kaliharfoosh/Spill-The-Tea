# PQ compartmentalized key management: Day 1 audit and Days 2-3 proof of concept

Mayan's plan: *Post-Quantum Compartmentalized Key Management and Permission-Aware Envelope Encryption
for Privacy-Preserving Serverless Applications* (ML-KEM-768 + HKDF-SHA384 + AES-256-GCM, integrated
with the access-control matrix). This file is the plan's **Day 1 audit** of the real repository and
the record of the **Days 2-3 local proof of concept**.

**Status: proof of concept on synthetic data.** Nothing in the app uses it yet. No production data,
key, table, deployment or Neon branch was touched. The next stages need the team's approval first
(plan section 7, "deployment gates").

How this fits with the team's other post-quantum work:

| Layer | Work | Owner |
| --- | --- | --- |
| Transport | Hybrid TLS `X25519MLKEM768` (WP 3.3, `docs/tls.md`, `docs/pq-experiment.md`) | Habiba |
| Authorization integrity | Dual-family ML-DSA + SLH-DSA signatures on role grants and audit checkpoints (`docs/pq-signatures.md`) | Habiba |
| **Data at rest (this plan)** | **ML-KEM-768 envelope encryption with compartment keys** | **Mayan** |

## 1. Day 1 audit: what the code does today

### Encrypted fields and who decrypts them

All of them use `backend/crypto.js`: AES-256-GCM, one key `DATA_KEY` (versioned `v1:iv:tag:ct`,
rotated with `scripts/rotate-data-key.js`). This is the plan's **model A** baseline.

| Table.column | Written by | Decrypted by the running app? |
| --- | --- | --- |
| `users.email_enc` | `routes/google.js` (first sign-in) | **No** |
| `users.student_id_enc` | not written by any route today | **No** |
| `users.birth_year_enc` | `routes/account.js` (About you) | **No** (only `IS NULL` is checked) |
| `users.faculty_enc`, `study_year_enc`, `gender_enc` | `routes/account.js` (stats consent) | **No** (Campus stats come from the anonymised file, `scripts/load-stats.js`) |
| `users.totp_secret_enc` | `mfa.js` (enrolment) | **Yes**, at every staff sign-in and step-up (`mfa.js`) |
| `posts.content_enc` | `routes/cups.js` | **Yes**: `readableCups()` in `routes/feed.js`, used by the feed, My cups and the moderation queue |
| Google sign-in flow cookie | `google.js` | **Yes**, on the callback (short-lived, not stored) |

Only the maintenance scripts decrypt the account fields: `scripts/check-restore.js` (counts which
values decrypt after a restore; prints none) and `scripts/rotate-data-key.js`.

### Other keys

- `PEPPER`: HMAC-SHA256 for the anonymous tags (author, reporter, reaction, witness, IP, Google id,
  email blind index). Tags are one-way; there is **no identity mapping table** to protect.
- `PQ_MLDSA_PRIVATE_KEY`, `PQ_SLHDSA_PRIVATE_KEY`: Habiba's signature keys. Public keys are pinned in
  git (`keys/pq-public.<env>.json`), outside the database.

### Roles and permissions (`backend/permissions.js`)

Four roles: Sipper, Spiller, Moderator, Admin (no Verifier). Moderators and the Admin need MFA. No
permission lets anyone read another person's decrypted account fields: `data:inspect` shows raw
ciphertext only, and `inspect.js` doesn't even import `decrypt()`. Role changes are dual-signed
grants (schema v11), so a "signed authorization state" already exists for Days 8-9.

### Runtime

`package.json` requires Node 24.x and CI uses Node 24. ML-KEM-768 is built into `node:crypto` from
Node 24.7 (OpenSSL 3.5): `generateKeyPairSync('ml-kem-768')`, `crypto.encapsulate()`,
`crypto.decapsulate()`. Checked on Node 24.22.3 / OpenSSL 3.5.9: 1,088-byte ciphertext, 32-byte
secret, and a changed ciphertext gives a different secret without an error (implicit rejection).
No third-party post-quantum library is needed. **Still to check:** the same calls inside a Vercel
function (Preview), as was done for the signatures.

## 2. Findings that change the plan

1. **Account details are write-only, so the main backend never needs their private key.** This is
   the strongest case for the design: the app can seal email, student ID, birth year, faculty, year
   and gender with the **account compartment's public key only**. The private key lives somewhere
   the app is not (offline, or a separate restricted service for a data-subject request or a
   restore check). Then even a full compromise of the backend **and** the database can't read them.
   Today the same `DATA_KEY` that the feed needs every second also opens every email.
2. **Cup text is public once served.** The feed decrypts it for every reader, so ML-KEM adds no
   access control there; a content compartment only limits the blast radius (a leaked content key
   doesn't open account data). Its private key must stay on the backend. Second priority.
3. **The TOTP secret is decrypted at every staff sign-in**, so its key must stay on the backend.
   Keep it on `DATA_KEY` (or a backend-held compartment later); an offline key would lock staff out.
4. **Reports hold nothing confidential** (`post_id`, `reporter_tag`, `resolved`; no reason text, no
   evidence), and the audit log has no secret fields. The plan's *Moderation* and *Audit*
   compartments would have nothing to protect. Following the plan's own rule ("don't create data
   to support this design") and data minimisation, they are left out until such data exists.
5. **No identity mapping exists** (tags are one-way HMACs): the *Identity* compartment stays empty,
   as the plan says.
6. **The registry's trust root can follow the signature work:** pin the KEM public key ids in git
   (`keys/pq-kem-public.<env>.json`), deployed with the code, never trusted from the database.

### Compartments, adjusted to the real data

| Compartment | Values | Who holds the private key | Priority |
| --- | --- | --- | --- |
| Account | email, student ID, birth year, faculty, study year, gender | Nobody online: offline / restricted service | 1 |
| Content | cup text | The backend (the feed needs it) | 2 |
| Auth (TOTP) | `totp_secret_enc` | The backend; stays on `DATA_KEY` for now | Later |
| Moderation, Audit, Identity | nothing confidential stored today | — | Not needed |

### Access-control matrix for decryption (actual roles)

| Resource | Sipper / Spiller | Moderator | Admin | Running backend |
| --- | --- | --- | --- | --- |
| Own account fields | Deny (never shown back) | Deny | Deny | **Encrypt only** (public key) |
| Other users' account fields | Deny | Deny | Deny (ciphertext only, `data:inspect`) | Encrypt only |
| Served cup text | Read | Read (incl. the reported ones in the queue) | Read | Decrypt (content key) |
| Unpublished cup text (brewing, drained) | Own only (My cups) | Deny | Deny | Decrypt (content key) |
| Raw keys | Deny | Deny | Deny | Public keys only, plus the content key |

A data-subject request or a restore check would use the offline account key under the incident
procedure (runbook), never a route in the app. There is no generic decrypt endpoint.

## 3. Days 2-3: the proof of concept

Files:

- `backend/pq/kemEnvelope.js`: `seal()`, `open()`, `rewrap()`, `generateCompartmentKey()`,
  `KeyRegistry` (pinned key ids). Only `node:crypto`, plus `canonicalize()` from the signature work.
- `backend/pq/kemEnvelope.test.js`: 15 tests (skipped, not failed, on a Node without ML-KEM).
- `scripts/pq-kem-poc.js` (`npm run pq-kem-poc`): synthetic records, blast radius, cost.

### Envelope

| Field | Bytes | Meaning |
| --- | --- | --- |
| `v`, `suite` | | `1`, `MLKEM768-HKDFSHA384-A256GCM`; anything else is refused |
| `env`, `compartment`, `resource`, `keyId` | | the context, e.g. `local`, `account`, `users/42/email` |
| `kem` | 1,088 | ML-KEM-768 ciphertext (fresh encapsulation per value) |
| `salt` | 32 | HKDF-SHA384 salt |
| `wrapIv`, `wrapped`, `wrapTag` | 12, 32, 16 | the DEK wrapped with the KEK (AES-256-GCM) |
| `iv`, `ct`, `tag` | 12, n, 16 | the value encrypted with the DEK (AES-256-GCM) |

- KEK = HKDF-SHA384(shared secret, salt, info = label + canonical context **with** key id).
- The data's GCM additional data is the canonical context **without** the key id; the wrap's
  includes it. So a rotation rewraps the 32-byte DEK and never re-encrypts the value.
- `open()` takes the expected resource, compartment and environment from the **caller** (the row it
  read, the service it is), never from the envelope alone.
- One `EnvelopeError('envelope rejected')` for every failure; nothing secret in errors or logs; DEKs,
  KEKs and shared secrets are zeroed after use.

### Plan section 6 tests: covered now

| Plan test | Expected | Test |
| --- | --- | --- |
| Database export | No plaintext without keys | `database export…` |
| Wrong KEM key / modified ciphertext | Unwrap or decryption fails | `wrong key…` (×3), `modified bytes…` (all 8 binary fields, first and last KEM byte) |
| Swap envelopes between resources | Context mismatch rejected | `swapped envelopes…`, `context substitution…` |
| Compromise one DEK | Only its resource exposed | `compromise one DEK…` + PoC blast radius |
| Compromise one compartment key | Other compartments safe | PoC blast radius |
| Public-key substitution | Registry rejects it | `registry…` (substituted, unpinned, revoked, two active) |
| Rotation | Records recoverable | `key rotation rewraps the DEK only…` |

Later stages: unauthorized/cross-compartment requests and stale or replayed permissions (Days 8-9,
model D), interrupted migration (Days 6-7 and 10-11), permission tampering (with the signed grants).

### Example run (sandbox, not the evidence run)

`npm run pq-kem-poc -- 5` on Node 24.22.3 / OpenSSL 3.5.9, Intel Xeon 2.3 GHz, 600 synthetic values
(200 users × email + student ID, 200 cups). Run it again on the machine you report from and keep
that output and CSV as the evidence.

| Stolen key | Values it opens |
| --- | --- |
| A: `DATA_KEY` | 600 / 600 (100%) |
| B: the AES master wrapping key | 600 / 600 (100%) |
| B: one DEK | 1 / 600 (0.2%) |
| C: account compartment private key | 400 / 600 (66.7%, the account values only) |
| C: content compartment private key | 200 / 600 (33.3%, the cups only) |
| C: every public key (what the encrypting server holds) | 0 / 600 |

| Model | Seal median (p95) µs | Open median (p95) µs | Stored bytes per value |
| --- | --- | --- | --- |
| A one key | 6.8 (8.8) | 7.5 (9.0) | 92 (text form) |
| B DEK + AES master | 10.2 (12.2) | 5.2 (6.3) | 122 |
| C DEK + ML-KEM-768 | 39.2 (64.4) | 47.1 (72.1) | 1,258 |

ML-KEM-768 itself: key generation 31 µs, encapsulation 18 µs, decapsulation 26 µs (medians).

**Reading it:** ML-KEM costs about 40 µs more per value, far below one database round trip
(about 56 ms from a laptop, 1-2 ms inside Frankfurt; `docs/pq-experiment.md`). The real cost is
storage: about 1.2 KB more per value, mostly the KEM ciphertext, so about 7 KB per user for six
account fields. One envelope per user (all six fields under one DEK) would cut that to about 1.2 KB
per user; that is a Days 6-7 design choice.

## 4. Limits, stated honestly

- AES-256 is already considered quantum-resistant; what ML-KEM adds is **public-key**
  encapsulation, which makes "encrypt-only" servers and per-compartment private keys possible.
  It is not access control by itself.
- A stolen compartment private key opens every envelope ever sealed to it; rewrapping later can't
  undo that. Rotation limits the future, not the past.
- Values the backend must read (cup text, TOTP secrets) are only as safe as the backend.
- The PoC runs in one process. Separate key holders (Days 4-5), the database layout (Days 6-7), the
  permission gateway (Days 8-9) and registry authentication (Days 10-11) are not built yet.
- The numbers above come from a cloud sandbox CPU; they are an example, not the reported evidence.

## 5. Next steps (plan days, adjusted)

| Days | Step | Gate |
| --- | --- | --- |
| 4-5 | **Done** (section 6): offline account key, encrypt-only app path, offline tool | Team agreed: offline key on one laptop |
| 6-7 | **Done** (section 7): schema v13, the six account columns hold only account envelopes; sign-up and About you seal with the public key; existing values converted by the migration | Habiba agreed; roll out on a Neon branch + Preview first (section 7) |
| 8-9 | Offline tool reads the sealed columns from a database export (restore check, data-subject request); permission check with the signed role state | Moaaz reviews against the threat model |
| 10-11 | Registry signed with the dual-signature manifest; rotation (`rewrap()`) and recovery drill | |
| 12-13 | Evaluation on Preview (Vercel runtime check first), report section | Approval before any production change |

## 6. Days 4-5: the offline account key

**Decision:** the account compartment's private key lives **offline**, on the laptop of one team
member, encrypted with a passphrase. It is never on Vercel, in Neon, in git or in the app. A second
copy of the encrypted file is kept somewhere safe (USB stick or password manager), because without
it sealed account data can't be read again.

| Part | File | What it can do |
| --- | --- | --- |
| App (encrypt only) | `backend/pq/accountSeal.js` | `sealAccountField(userId, field, value)` for the six account fields, with the active public key from `keys/pq-kem-public.<env>.json`. Imports `seal()` only. |
| Public keys (trust root) | `keys/pq-kem-public.<env>.json` | In git and deployed with the code (`vercel.json` already ships `keys/**`); local file git-ignored. A key whose id isn't its hash, a wrong suite/env/status, or no active key stops sealing. |
| Private key file | `~/.spill-the-tea/pq-kem-account.<env>.private.json` | ML-KEM private key encrypted with AES-256-GCM under scrypt(passphrase) (N = 2^17, r = 8, p = 1); the header is the GCM additional data. Refused inside the project folder; never overwritten. |
| Offline tool | `scripts/pq-kem-offline.js` (`npm run pq-kem`) | `keys`, `sample`, `check` (counts only), `show` (one user, for a data-subject request). |

```
npm run pq-kem -- keys local                                   # passphrase typed, not shown
npm run pq-kem -- sample local evidence/pq-kem-sample.jsonl 20  # needs only the public key
npm run pq-kem -- check local evidence/pq-kem-sample.jsonl      # "120 of 120 values open"
npm run pq-kem -- show local evidence/pq-kem-sample.jsonl --user 3
```

Tests (`backend/pq/kemOffline.test.js`, 8): seal with the pinned public key and open only with the
offline key; only the six fields; a substituted, wrong-suite, wrong-env, wrong-compartment, revoked
or missing trust file stops sealing; **no app file imports `open`, `rewrap`, `decapsulate` or the
offline tool** (checked on every file under `backend/`, comments ignored; adding such an import to a
route makes it fail); the key file refuses a wrong passphrase, a changed header or ciphertext and
weaker KDF settings; the tool end to end, including a value moved to another user being refused.

What this does **not** do yet: no route calls `sealAccountField()` (Days 6-7, schema change), and
the tool reads a file of sealed values, not the database (Days 8-9).

## References

NIST FIPS 203 (ML-KEM), FIPS 197 (AES), SP 800-38D (GCM), SP 800-57 Part 1 Rev. 5 (key management),
RFC 5869 (HKDF), RFC 8785 (JSON canonicalization), Node.js `crypto` documentation.

## 7. Days 6-7: account details sealed in the database (schema v13)

Agreed with Habiba (schema owner) before building. **No new table or column**: the six account
columns keep their names and TEXT type; what they hold changes.

| | Before (v12) | After (v13) |
| --- | --- | --- |
| `users.email_enc`, `student_id_enc`, `birth_year_enc`, `faculty_enc`, `study_year_enc`, `gender_enc` | `v1:iv:tag:ct` under `DATA_KEY` (the app could decrypt) | ML-KEM account envelope for `users/<id>/<field>` (only the offline key can open it) |
| Written by | `encrypt()` | `sealAccountField()` (public key only): sign-up (`routes/google.js`), About you and the stats choice (`routes/account.js`) |
| Database rule | none | `account_fields_are_envelopes`: `account_envelope_ok()` accepts only an account envelope for **this row and this column**, or NULL. Plain text, old ciphertext, and an envelope copied from another user or column are refused by Postgres itself |
| TOTP secret, cup text | `DATA_KEY` | unchanged (`DATA_KEY`) |

- Sign-up takes the new user's id from the sequence first, because the email envelope is bound to
  `users/<id>/email`.
- The existing rules still work unchanged: stats fields only with consent (withdrawing erases them),
  and "About you" done = birth year not NULL. They only test for NULL.
- **Tools:** Admin Inspect counts envelopes as encrypted; `check-restore.js` lists them separately
  as "well-formed envelopes" (it never has the offline key; open them with `npm run pq-kem -- check`);
  `rotate-data-key.js` leaves them alone (they don't use `DATA_KEY`).
- **Tests:** every test process makes a throw-away account key pair (`testApp.js`, `PQ_KEM_TRUST_DIR`,
  test-only and ignored in production). New: the database refuses 7 kinds of wrong value; the
  migration seals 8 old values that then open to the same text, refuses without `--env`, refuses a
  missing public key before touching anything, and rolls back completely if one value can't be read;
  Inspect, restore check, rotation, sign-up and About you updated to the new format.

### The migration (`backend/db/migrate-v13.js`)

`node --env-file=.env scripts/migrate-db.js --yes --env <local|preview|production>`

In one transaction: decrypt each old value with `DATA_KEY`, seal it with the **public** key of the
named environment, add the rule (which checks every row), rewrite the table, record v13. Any error
rolls back everything. It never needs the private key. `--env` is required on purpose: run from a
laptop against Neon, the process itself would say "local" and seal production data to the local key.

### Rollout (each environment once; Preview before Production)

1. **Key:** `npm run pq-kem -- keys preview` (later `production`) on the key holder's laptop.
   Commit `keys/pq-kem-public.preview.json`; keep the encrypted private key file and a backup copy.
2. **Code:** merge to `main`, so the deployment ships the public key file (`vercel.json` already
   includes `keys/**`). Until step 3 the new code refuses the v12 database (the usual version check),
   so do steps 2-3 together in a quiet moment, as with every schema change.
3. **Database:** take a Neon branch/backup, then run the migration with `--env preview` (or
   `production`) against that database, with that environment's `DATA_KEY` in `.env`.
4. **Check:** sign in on the site; Admin Inspect shows `notEncrypted: 0` and envelopes in the six
   columns; `npm run pq-kem -- check` on an export (Days 8-9) opens them with the offline key.

**Undo:** restore the Neon branch/backup from step 3 and redeploy the previous version.

**Every developer, once:** `npm run pq-kem -- keys local` (a local key pair), then
`node --env-file=.env scripts/migrate-db.js --yes --env local` (or `npm run db:reset`). Without a local
public key, signing in locally stops with "no account public key for local".

### Honest limits

- The app can no longer read a student's email, ID, birth year, faculty, year or gender, by design.
  A future feature that needs one (e.g. emailing a student) needs a different design.
- Backups and Neon's history from **before** the migration still hold the old `DATA_KEY` ciphertext of
  these fields until they expire. Rotating `DATA_KEY` afterwards (runbook scenario C) limits that.
- The database rule checks the envelope's shape and binding, not its cryptography (that needs the
  private key); `open()` checks the rest.
- Storage: about 1.7 KB per field instead of about 90 bytes (about 10 KB per user at most).
