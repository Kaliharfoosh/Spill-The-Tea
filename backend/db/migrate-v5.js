import { encrypt } from '../crypto.js';

// Run on a dedicated owner connection. Keep the version and data change atomic, and serialize
// with app startup and any concurrent migration (the same lock as connection.js).
export async function migrateToV5(db) {
  await db.query('BEGIN');
  try {
    await db.query('SELECT pg_advisory_xact_lock(7331)');
    const { rows: [{ version }] } = await db.query('SELECT max(version) AS version FROM schema_version');
    if (version === 5 || version === 6) {
      await db.query('COMMIT');
      return false;
    }
    if (version !== 4) throw new Error('Cup encryption migration requires schema v4');

    await db.query('ALTER TABLE posts ADD COLUMN content_enc TEXT');
    let lastId = 0;
    while (true) {
      const { rows } = await db.query('SELECT id, content FROM posts WHERE id > $1 ORDER BY id LIMIT 100', [lastId]);
      if (rows.length === 0) break;
      for (const { id, content } of rows) {
        await db.query('UPDATE posts SET content_enc = $2 WHERE id = $1', [id, encrypt(content)]);
        lastId = id;
      }
    }
    await db.query('ALTER TABLE posts DROP COLUMN content, ALTER COLUMN content_enc SET NOT NULL');
    // Force a table rewrite so the active table no longer retains the dropped plaintext column.
    await db.query("ALTER TABLE posts ALTER COLUMN content_enc TYPE TEXT USING (content_enc || '')");
    await db.query('INSERT INTO schema_version (version) VALUES (5)');
    await db.query('COMMIT');
    return true;
  } catch (err) {
    await db.query('ROLLBACK');
    throw err;
  }
}
