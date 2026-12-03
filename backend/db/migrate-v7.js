import { POSTS_GUARD } from './schema.js';

export const MIGRATE_V7 = `
DO $$
DECLARE current_version integer;
BEGIN
  PERFORM pg_advisory_xact_lock(7331);
  SELECT max(version) INTO current_version FROM schema_version;
  IF current_version = 7 THEN RETURN; END IF;
  IF current_version IS DISTINCT FROM 6 THEN
    RAISE EXCEPTION 'Public pseudonyms migration requires schema v6';
  END IF;

  ALTER TABLE posts ADD COLUMN author_handle TEXT;
  ${POSTS_GUARD}
  INSERT INTO schema_version (version) VALUES (7);
END $$;
`;
