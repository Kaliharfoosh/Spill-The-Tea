// v11: dual-signed role grants (PQ-ACIL Milestone B, docs/pq-signatures-plan.md section 5).
// Adds users.role_version (0 for everyone) and the empty, append-only role_grants table. No existing row
// changes meaning: while PQ_ENFORCE is unset nothing reads the grants. Before switching it on, run
// scripts/pq-bootstrap.js so the current Moderators and Admin get their first signed grant.
// Run as the database OWNER (scripts/migrate-db.js): the app role can't create tables.
import { ROLE_GRANTS } from './schema.js';

export const MIGRATE_V11 = `
DO $$
DECLARE current_version integer;
BEGIN
  PERFORM pg_advisory_xact_lock(7331);
  SELECT max(version) INTO current_version FROM schema_version;
  IF current_version = 11 THEN RETURN; END IF;
  IF current_version IS DISTINCT FROM 10 THEN RAISE EXCEPTION 'Expected schema v10'; END IF;
  ALTER TABLE users ADD COLUMN IF NOT EXISTS role_version INTEGER NOT NULL DEFAULT 0;
  ${ROLE_GRANTS}
  -- The app may add and read grants, never change or delete them (docs/db-roles.md).
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'spill_app') THEN
    GRANT SELECT, INSERT ON role_grants TO spill_app;
  END IF;
  INSERT INTO schema_version VALUES (11);
END $$;`;
