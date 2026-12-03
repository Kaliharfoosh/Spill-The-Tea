// Run as the database owner. The single statement is atomic and shares the app startup lock.
export const MIGRATE_V6 = `
DO $$
DECLARE current_version integer;
BEGIN
  PERFORM pg_advisory_xact_lock(7331);
  SELECT max(version) INTO current_version FROM schema_version;
  IF current_version IN (6, 7) THEN RETURN; END IF;
  IF current_version IS DISTINCT FROM 5 THEN
    RAISE EXCEPTION 'Default posting access migration requires schema v5';
  END IF;

  ALTER TABLE users ALTER COLUMN role SET DEFAULT 'spiller';

  -- Upgrade legacy default Sippers. Keep existing restrictions recorded in the audit log.
  UPDATE users AS u
  SET role = 'spiller', session_version = session_version + 1
  WHERE u.role = 'sipper' AND NOT u.disabled AND u.google_sub_hash IS NOT NULL
    AND NOT EXISTS (
      SELECT 1 FROM audit_log AS a
      WHERE a.action = 'role.changed.sipper' AND a.target = 'user:' || u.id
    );

  INSERT INTO schema_version (version) VALUES (6);
END $$;
`;
