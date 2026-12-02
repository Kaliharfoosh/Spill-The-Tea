# Data model (WP 1.3, schema v2)

Owner: Habiba. Code: `backend/db/schema.js`. Tests: `backend/db/schema.test.js`.
Status: **schema done; asset list waiting for Moaaz's threat model (WP 1.1)**.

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
        timestamptz created_at "never sent to clients"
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
| No verdict on a brewing cup | `no_verdict_while_brewing` | Verdicts are for served cups (WP 1.10's trigger adds the full rule) |
| One report / one reaction per user per cup | `UNIQUE (post_id, reporter_tag)`, `reaction_tag` primary key | Stops spam without storing who reported or reacted |
| Plain handles | `handle ~ '^[a-z0-9_]{3,32}$'` | Nothing that can break a page or a log line |

Things that are deliberately **not** stored:
- no exact time on reports, so a report can't be matched to who was online;
- no session tokens, only their SHA-256, so a stolen copy of `sessions` can't be used to log in;
- no recovery codes, only bcrypt hashes;
- no raw IP addresses in `rate_limits`;
- no Google name, photo or birthday.

## Assets (from the threat model)

> **Waiting for WP 1.1.** Moaaz's threat model will list the assets. Each one will be mapped here to
> the table and column that holds it and how it is protected (encrypted, hashed, tag, not stored).
> Until then, the plan's draft list is: poster identity, cup content, student email and ID, Google
> account id, sign-up attributes, Admin passwords, TOTP secrets, reporter identity, encryption keys.

| Asset | Where it lives | Protection |
|---|---|---|
| *to fill in from WP 1.1* | | |

## Changing the schema: reset, don't migrate

Neon holds **demo data only**, so we don't write migrations. Tables use `CREATE TABLE IF NOT EXISTS`,
which never updates a table that already exists. So when `schema.js` changes, `SCHEMA_VERSION` goes up
and an older database is **refused at start-up** with a message, rather than half working.

To reset:

1. Local PGlite: `npm run db:reset -- --yes`, then `npm run dev`. (Deleting the `.pglite` folder works too.)
2. Neon, once, after the PR that changes the schema is merged: put the Neon connection string in
   `DATABASE_URL` in your `.env`, run `npm run db:reset -- --yes`, then remove it from `.env` again.
   The next request to the site rebuilds the tables and the demo cups.

**Once real students have signed up (WP 2.1 onwards), never reset Neon.** From then on, schema changes
need a written migration.

## Still to come

| What | Where |
|---|---|
| `posts.content` → `content_enc`, filled through the crypto module | WP 3.2 (needs Mayan's WP 1.4) |
| `posts.flagged` | after the team decides between a flag and a fourth status |
| Trigger for allowed status changes, append-only `audit_log`, restricted Neon role | WP 1.10 |
| The seeded Admin (bcrypt hash of `DEMO_PASSWORD`) | WP 2.1 |
| Asset table above | WP 1.1 |
