// Schema v7 -> v8: the witness_marks table ("I saw this", see backend/routes/witness.js).
// Run by scripts/migrate-db.js. Safe to run twice: it does nothing on a database already at v8.
// The table definition is shared with SCHEMA (backend/db/schema.js), so new and migrated databases match.
import { WITNESS_MARKS } from './schema.js';

export const MIGRATE_V8 = `
DO $$
DECLARE current_version integer;
BEGIN
  PERFORM pg_advisory_xact_lock(7331);
  SELECT max(version) INTO current_version FROM schema_version;
  IF current_version = 8 THEN RETURN; END IF;
  IF current_version IS DISTINCT FROM 7 THEN
    RAISE EXCEPTION 'Witness marks migration requires schema v7';
  END IF;

  ${WITNESS_MARKS}

  -- The restricted app role (docs/db-roles.md) needs rights on the new table. Only where it exists (Neon).
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'spill_app') THEN
    GRANT SELECT, INSERT, DELETE ON witness_marks TO spill_app;
  END IF;

  INSERT INTO schema_version (version) VALUES (8);
END $$;
`;
