// Database schema, version 4 (WP 1.3, 1.10, 2.2). Kept as a JS string (not a .sql file) so Vercel bundles it
// with the serverless function automatically. Diagram and reasons: docs/data-model.md.
//
// Privacy notes (see docs/project-rules.md):
// - posts has NO user_id column, and nothing else links a cup to a person. Authorship is an HMAC
//   tag (author_tag) that proves "this is yours" to its writer but can't be reversed, admins included.
// - Reports and reactions store HMAC tags too, never a user id: one report / one reaction per user
//   per cup, without recording who.
// - Columns ending in _enc hold AES-256-GCM ciphertext ("v1:iv:tag:ct", Mayan's crypto module,
//   WP 1.4); columns ending in _hash hold HMAC blind indexes. Nothing in this file encrypts: the
//   routes do (WP 3.2).
// - Cup bodies are AES-256-GCM ciphertext in posts.content_enc (WP 3.2).
// - Cup times are stored rounded down to the hour (threat I2, timing correlation), by trigger.
// - WP 1.10: triggers allow only legal cup status changes and keep audit_log append-only, even for
//   SQL typed by hand. On Neon the app connects as a restricted role (docs/db-roles.md).
// - Not here yet: posts.flagged (team decision pending).
//
// Tables are created with IF NOT EXISTS, which never changes a table that is already there. So a
// database still on an older version is refused at start-up (checkSchemaVersion) instead of half
// working. Neon only holds demo data, so we reset rather than migrate: `npm run db:reset -- --yes`.
// The app builds tables only in an EMPTY database; after that it never runs CREATE, so on Neon it can
// connect as a role that isn't allowed to create or drop anything.

// v3: cup times rounded to the hour; status-change and append-only triggers; app role grants.
// v4: reaction_marks.witnessed, so a Witness's reaction counts as "I saw this happen" (WP 2.2).
// v8: witness_marks, so any logged-in user can mark a cup "I saw this" (migration: migrate-v8.js).
// v10: users.mfa_skips and sessions.mfa_setup_skipped: MFA setup can be skipped at sign-in 3 times.
// v11: users.role_version and role_grants: dual-signed role grants (PQ-ACIL Milestone B, migrate-v11.js).
export const SCHEMA_VERSION = 13;

// Shared by SCHEMA (new databases) and MIGRATE_V8 (existing ones), so both build the same table.
export const WITNESS_MARKS = `
-- "I saw this" marks (v8): any logged-in user can say a cup's event really happened. One mark per user
-- per cup, as an HMAC tag (witnessTag), never a user id, and no timestamp, so nobody can tell who
-- witnessed what or when. Separate from reactions: you can react hot AND say you saw it.
CREATE TABLE IF NOT EXISTS witness_marks (
  witness_tag  TEXT PRIMARY KEY,
  post_id      INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS witness_marks_post_idx ON witness_marks (post_id);
`;

// Shared by SCHEMA (new databases) and MIGRATE_V11 (existing ones). Plain SQL that also runs inside the
// migration's DO block, so the function body uses its own dollar tag ($rg$), not $$.
export const ROLE_GRANTS = `
-- Signed role grants (v11, PQ-ACIL Milestone B, docs/pq-signatures-plan.md section 5). Each row is one
-- record "user N has role R at version V", signed with ML-DSA-65 AND SLH-DSA-SHA2-192s
-- (backend/roleGrants.js). A Moderator or Admin gets their powers only if their NEWEST grant verifies
-- and matches users.role and users.role_version, so editing users.role by hand gives nothing.
-- The private keys are never in the database; the trusted public keys are in git (keys/).
CREATE TABLE IF NOT EXISTS role_grants (
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  version     INTEGER NOT NULL CHECK (version >= 1),
  role        TEXT NOT NULL CHECK (role IN ('sipper','spiller','moderator','admin')),
  artifact    JSONB NOT NULL,                 -- { body, signatures } from signArtifact(), about 26 KB
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, version)
);
-- Grants are history: never edited, and never removed while their user exists, so nobody can delete a
-- newer grant to bring an older one back (replay, PQ-08). Deleting the account still works: the
-- ON DELETE CASCADE runs after the user row is gone. On Neon the app role has no UPDATE or DELETE here.
CREATE OR REPLACE FUNCTION role_grants_guard() RETURNS trigger LANGUAGE plpgsql AS $rg$
BEGIN
  IF TG_OP = 'DELETE' AND NOT EXISTS (SELECT 1 FROM users WHERE id = OLD.user_id) THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'role_grants is append-only' USING ERRCODE = 'insufficient_privilege';
END $rg$;
CREATE OR REPLACE TRIGGER role_grants_no_change BEFORE UPDATE OR DELETE ON role_grants
  FOR EACH ROW EXECUTE FUNCTION role_grants_guard();
CREATE OR REPLACE TRIGGER role_grants_no_truncate BEFORE TRUNCATE ON role_grants
  FOR EACH STATEMENT EXECUTE FUNCTION role_grants_guard();
`;

export const POSTS_GUARD = `
CREATE OR REPLACE FUNCTION posts_guard() RETURNS trigger LANGUAGE plpgsql AS $guard$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.verdict IS NOT NULL OR NOT (
      (NEW.status = 'served' AND NEW.author_handle IS NOT NULL AND NEW.author_tag IS NOT NULL)
      OR (NEW.status = 'brewing' AND NEW.author_handle IS NULL)
    ) THEN
      RAISE EXCEPTION 'a new cup must start brewing for legacy data or served with a pseudonym, with no verdict' USING ERRCODE = 'check_violation';
    END IF;
    NEW.created_at := date_trunc('hour', NEW.created_at);
    RETURN NEW;
  END IF;

  IF NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.author_tag IS DISTINCT FROM OLD.author_tag
    OR NEW.author_handle IS DISTINCT FROM OLD.author_handle THEN
    RAISE EXCEPTION 'a cup''s time, author tag and pseudonym never change' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.status <> OLD.status AND NOT (
       (OLD.status = 'brewing' AND NEW.status IN ('served', 'drained'))
    OR (OLD.status = 'served' AND NEW.status = 'drained')) THEN
    RAISE EXCEPTION 'a cup cannot go from % to %', OLD.status, NEW.status USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.verdict IS DISTINCT FROM OLD.verdict AND (OLD.status <> 'served' OR NEW.status <> 'served') THEN
    RAISE EXCEPTION 'verdicts are given only to served cups' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $guard$;
`;

// v13 (PQ-CKMS Days 6-7, docs/pq-kem-audit.md section 7): the six account columns hold only ML-KEM
// account envelopes, sealed by the app with the public key (backend/pq/accountSeal.js) and opened only
// with the offline private key. This function is the database's side of that rule: the value must be
// an envelope for the account compartment AND for this very row and column ("users/<id>/<field>"), so
// old DATA_KEY ciphertext, plaintext, or an envelope copied from another user or column is refused.
// It can't check the cryptography (that needs the private key), only that nothing else gets stored.
// Shared by SCHEMA and the v13 migration. Its own dollar tag ($ae$), like role_grants_guard.
export const ACCOUNT_ENVELOPE_FN = `
CREATE OR REPLACE FUNCTION account_envelope_ok(value TEXT, user_id INTEGER, field TEXT)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $ae$
DECLARE e jsonb;
BEGIN
  IF value IS NULL THEN RETURN true; END IF;
  BEGIN
    e := value::jsonb;
  EXCEPTION WHEN others THEN
    RETURN false;
  END;
  RETURN jsonb_typeof(e) = 'object'
     AND e->>'v' = '1'
     AND e->>'suite' = 'MLKEM768-HKDFSHA384-A256GCM'
     AND e->>'compartment' = 'account'
     AND e->>'resource' = 'users/' || user_id || '/' || field;
END $ae$;
`;

export const ACCOUNT_ENVELOPE_CHECK = `CHECK (
    account_envelope_ok(email_enc, id, 'email') AND account_envelope_ok(student_id_enc, id, 'student_id')
    AND account_envelope_ok(birth_year_enc, id, 'birth_year') AND account_envelope_ok(faculty_enc, id, 'faculty')
    AND account_envelope_ok(study_year_enc, id, 'study_year') AND account_envelope_ok(gender_enc, id, 'gender')
  )`;

export const SCHEMA = `
CREATE TABLE IF NOT EXISTS schema_version (
  version INTEGER PRIMARY KEY
);

${ACCOUNT_ENVELOPE_FN}
CREATE TABLE IF NOT EXISTS users (
  id                  SERIAL PRIMARY KEY,
  -- Admins choose a username; students get a random handle at first sign-in (WP 2.1).
  handle              TEXT UNIQUE NOT NULL CHECK (handle ~ '^[a-z0-9_]{3,32}$'),
  role                TEXT NOT NULL DEFAULT 'spiller'
                      CHECK (role IN ('sipper','spiller','moderator','admin')),

  -- Identity: sealed for the offline account key (v13), with blind indexes so the database can still
  -- enforce uniqueness.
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
  -- How many sign-ins skipped the MFA setup screen (v10). At 3 there is no Skip button: set it up to go on.
  mfa_skips           SMALLINT NOT NULL DEFAULT 0 CHECK (mfa_skips BETWEEN 0 AND 3),

  session_version     INTEGER NOT NULL DEFAULT 0,  -- bump to sign a user out everywhere
  -- Version of this user's role (v11). Every Admin role change adds 1 and stores a signed grant with
  -- the same number in role_grants; a Moderator/Admin whose numbers don't match gets no extra powers.
  role_version        INTEGER NOT NULL DEFAULT 0,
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
  CONSTRAINT mfa_needs_a_secret CHECK (NOT mfa_enabled OR totp_secret_enc IS NOT NULL),
  -- v13: email, student ID, birth year, faculty, study year and gender are ML-KEM account envelopes
  -- for this row and column, or empty (see ACCOUNT_ENVELOPE_FN above).
  CONSTRAINT account_fields_are_envelopes ${ACCOUNT_ENVELOPE_CHECK}
);

CREATE TABLE IF NOT EXISTS posts (
  id          SERIAL PRIMARY KEY,
  content_enc TEXT NOT NULL,
  author_tag  TEXT UNIQUE,                    -- authorTag(): HMAC(PEPPER, "author:" + user_id + ":" + post_id); empty for seed cups
  author_handle TEXT,                         -- public pseudonym; old cups have none
  status      TEXT NOT NULL DEFAULT 'brewing'
              CHECK (status IN ('brewing','served','drained')),
  verdict     TEXT CHECK (verdict IN ('steeped','weak')),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),  -- rounded to the hour by posts_guard; never sent to clients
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
  kind          TEXT NOT NULL CHECK (kind IN ('hot','cold','more')),
  -- Set when a Witness reacted (WP 2.2). The feed shows only how many witnesses reacted, never who.
  witnessed     BOOLEAN NOT NULL DEFAULT false
);

${WITNESS_MARKS}

-- Reports: a hashed reporter tag, never a reporter id (project rule 8). No timestamp either,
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
  mfa_setup_skipped BOOLEAN NOT NULL DEFAULT false, -- this sign-in pressed "Skip for now" (v10)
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
  request_id  TEXT,
  -- Hash chain (v12, PQ-ACIL Milestone C, backend/auditChain.js). hash = SHA-384 of this row's fields
  -- plus prev_hash, the hash of the row before it, so editing, removing or reordering a row breaks
  -- every link after it. Rows written before v12 have neither (NULL): the chain starts after them.
  prev_hash   TEXT CHECK (prev_hash ~ '^[0-9a-f]{96}$'),
  hash        TEXT CHECK (hash ~ '^[0-9a-f]{96}$')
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

${ROLE_GRANTS}
-- ---------- WP 1.10: rules the database enforces itself ----------
-- These hold even for SQL typed by hand or a buggy route. requirePerm() checks the same rules first
-- (backend/permissions.js STATUS_CHANGES), so a user sees a clean 403 instead of a database error.

${POSTS_GUARD}
CREATE OR REPLACE TRIGGER posts_guard BEFORE INSERT OR UPDATE ON posts
  FOR EACH ROW EXECUTE FUNCTION posts_guard();

-- Audit log: rows can be added, never changed or removed (ASVS-LOG-02). The restricted app role also
-- has no UPDATE/DELETE grant on it, so it can't disable this trigger either.
CREATE OR REPLACE FUNCTION audit_log_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only' USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE OR REPLACE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();
CREATE OR REPLACE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();

-- Restricted app role (docs/db-roles.md). Only where the role exists (Neon); PGlite has none.
-- The app may read and write app tables, but not change audit_log or schema_version, and it can't
-- CREATE, DROP or ALTER anything because it doesn't own the tables.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'spill_app') THEN
    GRANT USAGE ON SCHEMA public TO spill_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO spill_app;
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO spill_app;
    REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM spill_app;
    REVOKE UPDATE, DELETE, TRUNCATE ON role_grants FROM spill_app;
    REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON schema_version FROM spill_app;
  END IF;
END $$;

INSERT INTO schema_version (version) VALUES (${SCHEMA_VERSION}) ON CONFLICT DO NOTHING;
`;

// Drops every table, for `npm run db:reset`. Demo data only: real sign-ups must never be reset.
export const RESET = `
DROP TABLE IF EXISTS campus_stats, audit_log, rate_limits, recovery_codes, sessions, reports,
  witness_marks, reaction_marks, reactions, posts, role_grants, users, schema_version CASCADE;
DROP FUNCTION IF EXISTS posts_guard(), audit_log_append_only(), role_grants_guard(), account_envelope_ok(TEXT, INTEGER, TEXT) CASCADE;
`;

// Run at start-up. Returns true for an EMPTY database (the caller then applies SCHEMA) and false for
// one already on this version (the caller must not run SCHEMA: on Neon the app role can't CREATE).
// A database built by an older version of this file is refused with instructions, because IF NOT
// EXISTS would leave its old tables in place and the app would fail later in confusing ways.
export async function checkSchemaVersion(db) {
  const { rows } = await db.query(
    `SELECT to_regclass('public.users') IS NOT NULL AS has_users,
            to_regclass('public.schema_version') IS NOT NULL AS has_version`,
  );
  if (!rows[0].has_users) return true;

  let version = 1; // version 1 had no schema_version table
  if (rows[0].has_version) {
    const result = await db.query('SELECT max(version) AS version FROM schema_version');
    version = result.rows[0].version ?? 1;
  }
  if (version !== SCHEMA_VERSION) {
    // Which advice to give. This used to be a hand-written list of versions [4..11]; when v13 arrived
    // nobody added 12, so production on v12 was told to RESET (wipe all data) instead of migrate.
    // A range can't go stale: every version from 4 up to the one before the code's has a migration.
    let upgrade;
    if (version >= 4 && version < SCHEMA_VERSION) {
      upgrade =
        'Upgrade in place, keeping the data: node --env-file-if-exists=.env scripts/migrate-db.js ' +
        '--env <local|preview|production> --yes';
    } else if (version > SCHEMA_VERSION) {
      upgrade = 'The database is newer than this code: deploy the current code, do not reset';
    } else {
      upgrade = 'For disposable demo data only: npm run db:reset -- --yes';
    }
    throw new Error(
      `Database has schema v${version} but the code needs v${SCHEMA_VERSION}. ` +
        `${upgrade} (see docs/data-model.md)`,
    );
  }
  return false;
}
