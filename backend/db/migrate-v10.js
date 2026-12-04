// v10: MFA setup can be skipped at sign-in, 3 times per account (backend/routes/mfa.js POST /mfa/skip).
// Only adds two columns with defaults, so no existing row changes meaning: every account without MFA
// starts with 3 skips, and every open session counts as "not skipped yet" (it sees the setup screen once).
export const MIGRATE_V10 = `
DO $$
DECLARE current_version integer;
BEGIN
  PERFORM pg_advisory_xact_lock(7331);
  SELECT max(version) INTO current_version FROM schema_version;
  IF current_version = 10 THEN RETURN; END IF;
  IF current_version IS DISTINCT FROM 9 THEN RAISE EXCEPTION 'Expected schema v9'; END IF;
  ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_skips SMALLINT NOT NULL DEFAULT 0
    CHECK (mfa_skips BETWEEN 0 AND 3);
  ALTER TABLE sessions ADD COLUMN IF NOT EXISTS mfa_setup_skipped BOOLEAN NOT NULL DEFAULT false;
  INSERT INTO schema_version VALUES (10);
END $$;`;
