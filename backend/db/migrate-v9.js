// Retired roles had no posting authority. Preserve accounts and invalidate their sessions.
export const MIGRATE_V9 = `
DO $$
DECLARE current_version integer;
BEGIN
  PERFORM pg_advisory_xact_lock(7331);
  SELECT max(version) INTO current_version FROM schema_version;
  IF current_version = 9 THEN RETURN; END IF;
  IF current_version IS DISTINCT FROM 8 THEN RAISE EXCEPTION 'Expected schema v8'; END IF;
  UPDATE users SET role = 'sipper', session_version = session_version + 1
    WHERE role IN ('witness','verifier');
  ALTER TABLE users DROP CONSTRAINT users_role_check;
  ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('admin','moderator','spiller','sipper'));
  INSERT INTO campus_stats (age_band,faculty,study_year,gender,role,students)
    SELECT age_band,faculty,study_year,gender,'sipper',sum(students)
    FROM campus_stats WHERE role IN ('witness','verifier') GROUP BY age_band,faculty,study_year,gender
    ON CONFLICT (age_band,faculty,study_year,gender,role)
    DO UPDATE SET students = campus_stats.students + EXCLUDED.students;
  DELETE FROM campus_stats WHERE role IN ('witness','verifier');
  INSERT INTO schema_version VALUES (9);
END $$;`;
