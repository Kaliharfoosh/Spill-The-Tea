// Opens the database for a command-line script. A transaction needs ONE connection: a pg client on
// Postgres (DATABASE_URL, TLS settings from poolOptions), or the single local PGlite (./.pglite; stop
// the dev server first, PGlite allows one user). Returns { db: { query, transaction }, close }.
export async function openScriptDb() {
  if (!process.env.DATABASE_URL) {
    const { getDb } = await import('../backend/db/connection.js');
    return { db: await getDb(), close: async () => {} };
  }
  const { default: pg } = await import('pg');
  const { poolOptions } = await import('../backend/db/connection.js');
  const client = new pg.Client(poolOptions(process.env.DATABASE_URL));
  await client.connect();
  const db = {
    query: (sql, params) => client.query(sql, params),
    async transaction(work) {
      await client.query('BEGIN');
      try {
        const result = await work(client);
        await client.query('COMMIT');
        return result;
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      }
    },
  };
  return { db, close: () => client.end() };
}
