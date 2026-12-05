# Data model (schema v7)

Owner: Habiba. Code: `backend/db/schema.js`. Tests: `backend/db/schema.test.js`.
Status: **schema v7** adds public pseudonyms for immediately published cups. Ownership continues to use an HMAC.

Later versions: v8 adds `witness_marks`, v9 retires the Witness and Verifier roles, and **v10** adds
`users.mfa_skips` (how many sign-ins skipped the MFA setup screen, 0 to 3) and `sessions.mfa_setup_skipped`
(this sign-in skipped it). **v11** adds `users.role_version` and the append-only `role_grants` table:
one dual-signed record per Admin role change, so a Moderator/Admin role edited by hand in the database
gives no powers (`backend/roleGrants.js`, `docs/pq-signatures-plan.md` section 5). **v12** adds
`audit_log.prev_hash` and `audit_log.hash` (SHA-384): each new audit row is chained to the one before,
and signed checkpoints in `audit-checkpoints/` detect edits and deletions (`backend/auditChain.js`,
section 6 of the same plan). Upgrade an existing database with `node --env-file-if-exists=.env scripts/migrate-db.js --yes`.

## Diagram

GitHub draws this diagram automatically. Note the gap: **no line joins `users` to `posts`,
`reports` or `reaction_marks`.** Those rows carry HMAC tags instead of user ids.

```mermaid
erDiagram
    users ||--o{ sessions : "signs in"
    users ||--o{ recovery_codes : "MFA backup"
    posts ||--o{ reactions : "totals"
    posts ||--o{ reaction_marks : "one per user (tag)"
    posts ||--o{ witness_marks : "I saw this, one per user (tag)"
    posts ||--o{ reports : "one per user (tag)"

    users {
        int id PK
        text handle "unique, a-z 0-9 _"
        text role "six roles"
        text email_enc "AES-GCM"
        text email_hash "blind index, unique"
        text student_id_enc "AES-GCM"
        text google_sub_hash "students only, unique"
        text password_hash "Admins only, bcrypt"
        text birth_year_enc "18+ rule"
        bool stats_consent "opt-in"
        text faculty_enc "only with consent"
        text study_year_enc "only with consent"
        text gender_enc "only with consent"
        text totp_secret_enc "AES-GCM"
        bigint last_totp_step "replay protection"
        int session_version "sign out everywhere"
        bool disabled
    }
    posts {
        int id PK
        text content_enc "AES-256-GCM"
        text author_tag "HMAC, unique"
        text author_handle "public pseudonym, nullable for old cups"
        text status "brewing served drained"
        text verdict "steeped weak"
        timestamptz created_at "rounded to the hour, never sent"
    }
    reactions {
        int post_id FK
        text kind "hot cold more"
        int count
    }
    reaction_marks {
        text reaction_tag PK "HMAC(user, cup)"
        int post_id FK
        text kind
        bool witnessed "a Witness reacted; never who"
    }
    witness_marks {
        text witness_tag PK "HMAC(user, cup); no user id, no time"
        int post_id FK
    }
    reports {
        int id PK
        int post_id FK
        text reporter_tag "HMAC, never a user id"
        bool resolved
    }
    sessions {
        text token_hash PK "SHA-256 of the cookie"
        int user_id FK
        int session_version
        timestamptz mfa_at "step-up"
        timestamptz last_seen_at "30 min idle"
    }
    recovery_codes {
        int id PK
        int user_id FK
        text code_hash "bcrypt"
        timestamptz used_at "single use"
    }
    rate_limits {
        text key PK "HMAC of IP, never raw"
        int failures
        timestamptz blocked_until
    }
    audit_log {
        bigint id PK
        timestamptz at
        int actor_id "no FK on purpose"
        text action
        text target
        text prev_hash "v12, SHA-384 of the row before"
        text hash "v12, SHA-384 of this row"
    }
    campus_stats {
        text age_band
        text faculty
        text study_year
        text gender
        text role
        int students "k-anonymous groups only"
    }
```

## Rules the database enforces itself

Even a buggy route can't break these, because Postgres refuses the row.

| Rule | How | Why |
|---|---|---|
| Publish under a pseudonym | `posts` keeps the public handle for new cups and has no account ID column | The feed exposes the assigned handle. Reporter and reactor identities stay private. |
| Students have no password | `one_way_to_sign_in`: non-Admins have a Google link and no password; Admins have a password and no Google link | No student password can be stored or leaked; a Google account can't become Admin |
| One account per email / Google account | `UNIQUE` on the blind indexes `email_hash`, `google_sub_hash` | AES-GCM gives different ciphertext each time, so uniqueness has to use an HMAC |
| Stats data only with consent | `stats_only_with_consent`, `consent_has_a_date` | Withdrawing consent must erase faculty, year and gender (Law 151/2020, data minimisation) |
| MFA needs a secret | `mfa_needs_a_secret` | An "MFA on" account always has something to check codes against |
| No verdict on a brewing cup | `no_verdict_while_brewing` | Verdicts are for served cups |
| Published cups can be hidden | `POST /api/cups` publishes with `author_handle` and `author_tag`. Moderators can move `served → drained`. The database prevents a drained cup from returning. | Cup creation supplies the public pseudonym on the server. Reports drive post-publication moderation. |
| Cup times are rounded to the hour | `posts_guard` sets `created_at` to `date_trunc('hour', …)` on insert and refuses later changes | Someone with the database can't match a cup's exact time against who was online (threat I2) |
| A cup's author tag never changes | `posts_guard` | Ownership can't be moved to someone else |
| The audit log is append-only | Triggers `audit_log_no_change`, `audit_log_no_truncate`; the app role (when set up, `docs/db-roles.md`) also has no UPDATE/DELETE grant | Nobody can quietly remove a record of what an Admin or Moderator did (threat R1, ASVS-LOG-02) |
| Changes to the audit log are detected | v12 hash chain on every row, dual-signed Merkle checkpoints in git, `npm run verify-artifacts` | Even the database owner, who can switch the triggers off, can't rewrite the log unnoticed |
| One report / one reaction per user per cup | `UNIQUE (post_id, reporter_tag)`, `reaction_tag` primary key | Stops spam without storing who reported or reacted |
| Plain handles | `handle ~ '^[a-z0-9_]{3,32}$'` | Nothing that can break a page or a log line |

Things that are deliberately **not** stored:
- no exact time on reports, so a report can't be matched to who was online;
- no session tokens, only their SHA-256, so a stolen copy of `sessions` can't be used to log in;
- no recovery codes, only bcrypt hashes;
- no raw IP addresses in `rate_limits`;
- no Google name, photo or birthday.

## Assets (from the threat model)

IDs A1–A10, A4b and A4c are from `docs/threat-model.md` (draft). A13 and A14 are in the schema but not yet
in the threat model; they are raised in the review for Moaaz. "Now" is schema v3; "later" names the WP that adds it.

| ID | Asset | Where it lives | Protection |
|---|---|---|---|
| A1 | Cup ownership and attribution | `posts.author_tag` proves ownership; `posts.author_handle` shows the app-assigned pseudonym | Tag and pseudonym are immutable. Feed and reports APIs omit account identifiers and private identity fields. |
| A2 | Cup content | `posts.content_enc` | AES-256-GCM with `DATA_KEY`. The public feed reads only served cups. Owners and moderators can read cups that pass their existing access checks. |
| A3 | Student email | `users.email_enc`, `users.email_hash` | AES-256-GCM (`DATA_KEY`; two keys pending WP 1.11); HMAC blind index for uniqueness |
| A4 | Student ID | `users.student_id_enc` | AES-256-GCM |
| A5 | Admin password | `users.password_hash` | bcrypt; Admins only, `one_way_to_sign_in` forbids it for students |
| A6 | TOTP secrets, recovery codes | `users.totp_secret_enc`, `users.last_totp_step`, `recovery_codes.code_hash` | AES-256-GCM; replay step stored; bcrypt-hashed single-use codes |
| A7 | Reporter and reactor identity | `reports.reporter_tag`, `reaction_marks.reaction_tag`, `witness_marks.witness_tag` | HMAC tags, never ids; reports and witness marks have no timestamp |
| A8 | Keys (`DATA_KEY`, `PEPPER`) | Vercel env vars, `.env` | Never in the database or git |
| A9 | Session tokens | `sessions.token_hash` | Only the SHA-256 is stored; `session_version` signs a user out everywhere |
| A10 | Campus stats | `campus_stats` | Only k-anonymous groups are loaded (WP 4.2) |
| A4b | Google account link | `users.google_sub_hash` | HMAC, unique; never Google's name, photo or birthday |
| A4c | "About you": birth year, faculty, year, gender | `users.birth_year_enc`, `faculty_enc`, `study_year_enc`, `gender_enc`, `stats_consent`, `stats_consent_at` | AES-256-GCM; the last three only with consent, erased when it is withdrawn (`stats_only_with_consent`) |
| A13 | Audit log | `audit_log` | Append-only triggers, no UPDATE/DELETE grant for the app role; never records authors, reporters, codes or decrypted data |
| A14 | Client IP addresses | `rate_limits.key` | Only HMAC(PEPPER, "ip:" + ip) is stored (WP 1.9) |

## Upgrade an existing v4, v5 or v6 database

Use the existing app's `DATA_KEY` and `PEPPER`. For Neon, use the database owner's connection string as
`DATABASE_URL`. For local PGlite, stop the dev server first and leave `DATABASE_URL` unset.

```powershell
node --env-file-if-exists=.env scripts/migrate-db.js --yes
```

Coordinate the upgrade with deployment of the v7 app. From v4, the first migration encrypts existing
cup bodies and rewrites the posts table. Backups and snapshots taken under v4 can still contain
plaintext. The v6 migration gives posting access to active Google accounts that were Sippers by
default. It preserves disabled accounts, privileged roles and posting restrictions recorded in the
audit log. Upgraded accounts sign in again to pick up their new role. Each migration is atomic and
can be retried. The v7 migration adds `posts.author_handle` without backfilling older cups. Older
published cups remain anonymous and existing unpublished drafts stay private.

The app initializes v7 automatically on an empty database. The reset script is for disposable demo
data only.

## How long cups are kept

| Action | What happens in the database |
|---|---|
| Spiller deletes their own cup | `DELETE FROM posts`: the row is gone, with its reactions, reaction marks, witness marks and reports (`ON DELETE CASCADE`). Not written to the audit log. |
| Moderator drains a cup | `status = 'drained'`: hidden from the feed, but the encrypted row stays until the retention rule below removes it. |
| Cup is older than 3 days | Deleted by the daily cron (`backend/retention.js`, 03:00 UTC), drained or not. Cups with an **open report** are kept until a Moderator drains them or resolves the report. |

Because `created_at` is rounded down to the hour and the cron runs once a day, a cup lasts between
3 and about 4 days. The cron logs only how many cups it deleted. Deleted rows can still exist for a
short time in Neon's point-in-time-restore history, so "deleted" means gone from the live database.
If every cup has expired, the next server start puts the demo cups back (`seed()` fills an empty
`posts` table).

## Still to come

| What | Where |
|---|---|
| `posts.flagged` | after the team decides between a flag and a fourth status |
| Assets A13–A14 added to the threat model | WP 1.1 review (Moaaz) |
