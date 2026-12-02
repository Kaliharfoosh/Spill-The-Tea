// Database schema, version 2 (WP 1.3). Kept as a JS string (not a .sql file) so Vercel bundles it
// with the serverless function automatically. Diagram and reasons: docs/data-model.md.
//
// Privacy notes (see CLAUDE.md):
// - posts has NO user_id column, and nothing else links a cup to a person. Authorship is an HMAC
//   tag (author_tag) that proves "this is yours" to its writer but can't be reversed, admins included.
// - Reports and reactions store HMAC tags too, never a user id: one report / one reaction per user
//   per cup, without recording who.
// - Columns ending in _enc hold AES-256-GCM ciphertext ("v1:iv:tag:ct", Mayan's crypto module,
//   WP 1.4); columns ending in _hash hold HMAC blind indexes. Nothing in this file encrypts: the
//   routes do (WP 3.2).
// - posts.content is still plain text: it becomes content_enc in WP 3.2, when the crypto module
//   exists. Renaming it earlier would give a column called "encrypted" that holds plain text.
// - Not here yet: posts.flagged (team decision pending), the status-change and append-only
//   triggers and the restricted database role (WP 1.10).
//
// Tables are created with IF NOT EXISTS, which never changes a table that is already there. So a
// database still on an older version is refused at start-up (checkSchemaVersion) instead of half
// working. Neon only holds demo data, so we reset rather than migrate: `npm run db:reset -- --yes`.

export const SCHEMA_VERSION = 2;

export const SCHEMA = `
CREATE TABLE IF NOT EXISTS schema_version (
  version INTEGER PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS users (
  id                  SERIAL PRIMARY KEY,
  -- Admins choose a username; students get a random handle at first sign-in (WP 2.1).
  handle              TEXT UNIQUE NOT NULL CHECK (handle ~ '^[a-z0-9_]{3,32}$'),
  role                TEXT NOT NULL DEFAULT 'sipper'
                      CHECK (role IN ('sipper','spiller','witness','verifier','moderator','admin')),

  -- Identity: encrypted, with blind indexes so the database can still enforce uniqueness.
  email_enc           TEXT,
  email_hash          TEXT UNIQUE,            -- HMAC of the lower-cased email
  student_id_enc      TEXT,
  google_sub_hash     TEXT UNIQUE,            -- HMAC of Google's account id; students only
  password_hash       TEXT,                   -- bcrypt; Admins only
  password_changed_at TIMESTAMPTZ,

  -- "About you" (WP 2.1). Birth year enforces the 18+ rule. Faculty, year and gender exist only
  -- for students who opted in to anonymised campus stats.
  birth_year_enc      TEXT,
  stats_consent       BOOLEAN NOT NULL DEFAULT false,
  stats_consent_at    TIMESTAMPTZ,
  faculty_enc         TEXT,
  study_year_enc      TEXT,
  gender_enc          TEXT,

  -- MFA (WP 3.1, 3.5).
  totp_secret_enc     TEXT,
  mfa_enabled         BOOLEAN NOT NULL DEFAULT false,
  last_totp_step      BIGINT,                 -- replay protection: a code's time step is accepted once

  session_version     INTEGER NOT NULL DEFAULT 0,  -- bump to sign a user out everywhere
  disabled            BOOLEAN NOT NULL DEFAULT false,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),

  -- Every account is EITHER a student who signs in with Google and has no password, OR an Admin
  -- with a password and no Google link. So no student password can ever be stored or leaked.
  CONSTRAINT one_way_to_sign_in CHECK (
    (role <> 'admin' AND google_sub_hash IS NOT NULL AND password_hash IS NULL)
    OR (role = 'admin' AND google_sub_hash IS NULL AND password_hash IS NOT NULL)
  ),
  -- Stats attributes only with consent, and consent always has a date. Withdrawing consent means
  -- erasing the three fields in the same update, or the database refuses it (Law 151/2020).
  CONSTRAINT stats_only_with_consent CHECK (
    stats_consent OR (faculty_enc IS NULL AND study_year_enc IS NULL AND gender_enc IS NULL)
  ),
  CONSTRAINT consent_has_a_date CHECK (stats_consent = (stats_consent_at IS NOT NULL)),
  -- An MFA-enabled account always has a secret to check codes against.
  CONSTRAINT mfa_needs_a_secret CHECK (NOT mfa_enabled OR totp_secret_enc IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS posts (
  id          SERIAL PRIMARY KEY,
  content     TEXT NOT NULL,                  -- becomes content_enc in WP 3.2
  author_tag  TEXT UNIQUE,                    -- HMAC(PEPPER, user_id:post_id); empty for seed cups
  status      TEXT NOT NULL DEFAULT 'brewing'
              CHECK (status IN ('brewing','served','drained')),
  verdict     TEXT CHECK (verdict IN ('steeped','weak')),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),  -- never sent to clients; fuzzy labels only
  -- A cup still brewing can't carry a verdict. (A served cup that is later drained keeps its
  -- verdict. WP 1.10's trigger also stops verdicts being given to anything but served cups.)
  CONSTRAINT no_verdict_while_brewing CHECK (verdict IS NULL OR status <> 'brewing')
);
CREATE INDEX IF NOT EXISTS posts_feed_idx ON posts (status, created_at DESC);

-- Reaction totals shown on each cup.
CREATE TABLE IF NOT EXISTS reactions (
  post_id  INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  kind     TEXT NOT NULL CHECK (kind IN ('hot','cold','more')),
  count    INTEGER NOT NULL DEFAULT 0 CHECK (count >= 0),
  PRIMARY KEY (post_id, kind)
);

-- One mark per user per cup, so nobody can spam reactions. The tag is HMAC(user, cup): the same
-- user always gets the same tag on a cup, but the tag can't be turned back into the user.
CREATE TABLE IF NOT EXISTS reaction_marks (
  reaction_tag  TEXT PRIMARY KEY,
  post_id       INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  kind          TEXT NOT NULL CHECK (kind IN ('hot','cold','more'))
);

-- Reports: a hashed reporter tag, never a reporter id (CLAUDE.md rule 8). No timestamp either,
-- so the time of a report can't be matched against who was online.
CREATE TABLE IF NOT EXISTS reports (
  id            SERIAL PRIMARY KEY,
  post_id       INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  reporter_tag  TEXT NOT NULL,
  resolved      BOOLEAN NOT NULL DEFAULT false,
  UNIQUE (post_id, reporter_tag)              -- one report per user per cup
);

-- Login sessions. Only the SHA-256 of the cookie token is stored, so a copy of this table can't be
-- used to log in. Stored in the database because Vercel functions share no memory (WP 2.1).
CREATE TABLE IF NOT EXISTS sessions (
  token_hash       TEXT PRIMARY KEY,
  user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  session_version  INTEGER NOT NULL,          -- must match users.session_version to be valid
  mfa_at           TIMESTAMPTZ,               -- last TOTP check, for step-up (WP 3.5)
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),  -- 12-hour absolute timeout
  last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now()   -- 30-minute idle timeout
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions (user_id);

-- MFA recovery codes: bcrypt hashes only; each code is shown once at enrolment (WP 3.5).
CREATE TABLE IF NOT EXISTS recovery_codes (
  id         SERIAL PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash  TEXT NOT NULL,
  used_at    TIMESTAMPTZ                      -- set once; a used code never works again
);
CREATE INDEX IF NOT EXISTS recovery_codes_user_idx ON recovery_codes (user_id);

-- Rate limits (WP 1.9). The key holds HMAC(PEPPER, "ip:" + ip) or an account id, never a raw IP.
CREATE TABLE IF NOT EXISTS rate_limits (
  key            TEXT PRIMARY KEY,
  failures       INTEGER NOT NULL DEFAULT 0 CHECK (failures >= 0),
  blocked_until  TIMESTAMPTZ,
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()  -- old rows are deleted
);

-- Admin actions (WP 2.4, 2.6). actor_id has no foreign key on purpose: the log must not change when
-- a user changes, and WP 1.10 makes this table append-only. Cup events never carry an actor who
-- wrote the cup, and nothing here records authorship, reporters, codes or decrypted data.
CREATE TABLE IF NOT EXISTS audit_log (
  id          BIGSERIAL PRIMARY KEY,
  at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor_id    INTEGER,                        -- the Admin or Moderator who acted, or empty
  action      TEXT NOT NULL CHECK (char_length(action) <= 64),
  target      TEXT CHECK (char_length(target) <= 64),  -- e.g. 'user:12' or 'cup:7'
  request_id  TEXT
);

-- Anonymised campus stats (WP 4.2): only generalised groups that passed the k-anonymity check
-- are loaded, never the raw export. Moaaz may adjust these columns in WP 4.2.
CREATE TABLE IF NOT EXISTS campus_stats (
  age_band    TEXT NOT NULL,                  -- e.g. '18-20'
  faculty     TEXT NOT NULL,                  -- small faculties become 'Other'
  study_year  TEXT NOT NULL,                  -- e.g. 'Y1-2'
  gender      TEXT NOT NULL,
  role        TEXT NOT NULL,
  students    INTEGER NOT NULL CHECK (students > 0),
  PRIMARY KEY (age_band, faculty, study_year, gender, role)
);

INSERT INTO schema_version (version) VALUES (${SCHEMA_VERSION}) ON CONFLICT DO NOTHING;
`;

// Drops every table, for `npm run db:reset`. Demo data only: real sign-ups must never be reset.
export const RESET = `
DROP TABLE IF EXISTS campus_stats, audit_log, rate_limits, recovery_codes, sessions, reports,
  reaction_marks, reactions, posts, users, schema_version CASCADE;
`;

// Run BEFORE applying SCHEMA. An empty database is fine (SCHEMA creates everything). A database
// built by an older version of this file is refused with instructions, because IF NOT EXISTS would
// leave its old tables in place and the app would fail later in confusing ways.
export async function checkSchemaVersion(db) {
  const { rows } = await db.query(
    `SELECT to_regclass('public.users') IS NOT NULL AS has_users,
            to_regclass('public.schema_version') IS NOT NULL AS has_version`,
  );
  if (!rows[0].has_users) return;

  let version = 1; // version 1 had no schema_version table
  if (rows[0].has_version) {
    const result = await db.query('SELECT max(version) AS version FROM schema_version');
    version = result.rows[0].version ?? 1;
  }
  if (version !== SCHEMA_VERSION) {
    throw new Error(
      `Database has schema v${version} but the code needs v${SCHEMA_VERSION}. ` +
        'It holds demo data only, so reset it: npm run db:reset -- --yes (see docs/data-model.md)',
    );
  }
}
