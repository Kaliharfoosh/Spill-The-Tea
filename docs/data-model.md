# Data model (WP 1.3, 1.10, 2.2, schema v4)

Owner: Habiba. Code: `backend/db/schema.js`. Tests: `backend/db/schema.test.js`.
Status: **schema v4 done** (v4 adds `reaction_marks.witnessed`, WP 2.2), assets mapped from Moaaz's threat model draft (WP 1.1, `docs/threat-model.md`).

## Diagram

GitHub draws this diagram automatically. Note the gap: **no line joins `users` to `posts`,
`reports` or `reaction_marks`.** Those rows carry HMAC tags instead of user ids.

```mermaid
erDiagram
    users ||--o{ sessions : "signs in"
    users ||--o{ recovery_codes : "MFA backup"
    posts ||--o{ reactions : "totals"
    posts ||--o{ reaction_marks : "one per user (tag)"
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
        text content "content_enc in WP 3.2"
        text author_tag "HMAC, unique"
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
| No link from a cup to a person | `posts` has no `user_id`; reports and reactions store HMAC tags; no foreign key from them to `users` | CLAUDE.md rule 1: nobody can unmask a poster, admins included |
| Students have no password | `one_way_to_sign_in`: non-Admins have a Google link and no password; Admins have a password and no Google link | No student password can be stored or leaked; a Google account can't become Admin |
| One account per email / Google account | `UNIQUE` on the blind indexes `email_hash`, `google_sub_hash` | AES-GCM gives different ciphertext each time, so uniqueness has to use an HMAC |
| Stats data only with consent | `stats_only_with_consent`, `consent_has_a_date` | Withdrawing consent must erase faculty, year and gender (Law 151/2020, data minimisation) |
| MFA needs a secret | `mfa_needs_a_secret` | An "MFA on" account always has something to check codes against |
| No verdict on a brewing cup | `no_verdict_while_brewing` | Verdicts are for served cups |
| Cups go through moderation | Trigger `posts_guard` (WP 1.10): a new cup starts `brewing` with no verdict; status moves only `brewing → served / drained` and `served → drained`; verdicts change only on a served cup | A buggy route or SQL typed by hand can't serve a cup that skipped the queue or bring back a drained one (threat T-2). `requirePerm()` checks the same rules first |
| Cup times are rounded to the hour | `posts_guard` sets `created_at` to `date_trunc('hour', …)` on insert and refuses later changes | Someone with the database can't match a cup's exact time against who was online (threat I2) |
| A cup's author tag never changes | `posts_guard` | Ownership can't be moved to someone else |
| The audit log is append-only | Triggers `audit_log_no_change`, `audit_log_no_truncate`; the app role also has no UPDATE/DELETE grant | Nobody can quietly remove a record of what an Admin or Moderator did (threat R1, ASVS-LOG-02) |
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
| A1 | Poster identity | Nowhere. `posts.author_tag` = `authorTag()`: HMAC(PEPPER, "author:" + user_id + ":" + post_id) | No `user_id` on `posts`, no foreign key to `users`, no unmask permission; time rounded to the hour; tag can't change |
| A2 | Cup content | `posts.content` | Now: plain text, shown only when served. Later: `content_enc`, AES-256-GCM (WP 3.2) |
| A3 | Student email | `users.email_enc`, `users.email_hash` | AES-256-GCM (`DATA_KEY`; two keys pending WP 1.11); HMAC blind index for uniqueness |
| A4 | Student ID | `users.student_id_enc` | AES-256-GCM |
| A5 | Admin password | `users.password_hash` | bcrypt; Admins only, `one_way_to_sign_in` forbids it for students |
| A6 | TOTP secrets, recovery codes | `users.totp_secret_enc`, `users.last_totp_step`, `recovery_codes.code_hash` | AES-256-GCM; replay step stored; bcrypt-hashed single-use codes |
| A7 | Reporter and reactor identity | `reports.reporter_tag`, `reaction_marks.reaction_tag` | HMAC tags, never ids; reports have no timestamp |
| A8 | Keys (`DATA_KEY`, `PEPPER`) | Vercel env vars, `.env` | Never in the database or git |
| A9 | Session tokens | `sessions.token_hash` | Only the SHA-256 is stored; `session_version` signs a user out everywhere |
| A10 | Campus stats | `campus_stats` | Only k-anonymous groups are loaded (WP 4.2) |
| A4b | Google account link | `users.google_sub_hash` | HMAC, unique; never Google's name, photo or birthday |
| A4c | "About you": birth year, faculty, year, gender | `users.birth_year_enc`, `faculty_enc`, `study_year_enc`, `gender_enc`, `stats_consent`, `stats_consent_at` | AES-256-GCM; the last three only with consent, erased when it is withdrawn (`stats_only_with_consent`) |
| A13 | Audit log | `audit_log` | Append-only triggers, no UPDATE/DELETE grant for the app role; never records authors, reporters, codes or decrypted data |
| A14 | Client IP addresses | `rate_limits.key` | Only HMAC(PEPPER, "ip:" + ip) is stored (WP 1.9) |

## Changing the schema: reset, don't migrate

Neon holds **demo data only**, so we don't write migrations. Tables use `CREATE TABLE IF NOT EXISTS`,
which never updates a table that already exists. So when `schema.js` changes, `SCHEMA_VERSION` goes up
and an older database is **refused at start-up** with a message, rather than half working.

To reset:

1. Local PGlite: `npm run db:reset -- --yes`, then `npm run dev`. (Deleting the `.pglite` folder works too.)
2. Neon, once, right after the PR that changes the schema is merged: put the Neon **owner** connection
   string in `DATABASE_URL` in your `.env`, run `npm run db:reset -- --yes`, then remove it from
   `.env` again. The reset drops the tables and rebuilds them with the demo cups, and re-applies the
   restricted app role's grants (`docs/db-roles.md`). Until then the live site refuses to start,
   because its database is on the old version.

The app itself builds tables only in an **empty** database. Once a schema is in place it never runs
`CREATE`, which is what lets it connect to Neon as a role that can't create or drop anything.

**v4 (WP 2.2) is the last demo-data reset:** Google sign-in is now live code, so reset Neon to v4 *before*
anyone signs up for real. **Once real students have signed up, never reset Neon.** From then on, schema changes
need a written migration.

## Still to come

| What | Where |
|---|---|
| `posts.content` → `content_enc`, filled through the crypto module | WP 3.2 (needs Mayan's WP 1.4) |
| `posts.flagged` | after the team decides between a flag and a fourth status |
| Assets A13–A14 added to the threat model | WP 1.1 review (Moaaz) |
