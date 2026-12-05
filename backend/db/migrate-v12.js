// v12: hash-chained audit log (PQ-ACIL Milestone C, docs/pq-signatures-plan.md section 6).
// Adds audit_log.prev_hash and audit_log.hash. Existing rows keep NULL in both: they were written before
// the chain existed, and the append-only trigger stops anyone (us included) filling them in afterwards.
// The chain starts at the first row written after this migration. Signed checkpoints
// (scripts/audit-checkpoint.js) still cover the old rows, because their Merkle root is over every row.
// Run as the database OWNER (scripts/migrate-db.js).
export const MIGRATE_V12 = `
DO $$
DECLARE current_version integer;
BEGIN
  PERFORM pg_advisory_xact_lock(7331);
  SELECT max(version) INTO current_version FROM schema_version;
  IF current_version = 12 THEN RETURN; END IF;
  IF current_version IS DISTINCT FROM 11 THEN RAISE EXCEPTION 'Expected schema v11'; END IF;
  ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS prev_hash TEXT CHECK (prev_hash ~ '^[0-9a-f]{96}$');
  ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS hash TEXT CHECK (hash ~ '^[0-9a-f]{96}$');
  INSERT INTO schema_version VALUES (12);
END $$;`;
