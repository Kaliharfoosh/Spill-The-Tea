// v13: account details move from DATA_KEY ciphertext to ML-KEM account envelopes (PQ-CKMS Days 6-7,
// docs/pq-kem-audit.md section 7). No new table or column: the six account columns of `users`
// (email, student ID, birth year, faculty, study year, gender) keep their names and TEXT type.
//
// In ONE transaction, like the v5 migration (which also had to run JavaScript crypto):
//   1. every old value is decrypted with DATA_KEY and sealed with the account PUBLIC key of `env`
//      for its own row and column ("users/<id>/<field>"); the private key is never needed;
//   2. the account_envelope_ok() function and the account_fields_are_envelopes constraint are added,
//      so from now on the database refuses anything else in these columns;
//   3. the table is rewritten, so the old ciphertext rows don't stay behind in the live table;
//   4. schema_version 13 is recorded.
// Any error (a value DATA_KEY can't read, no public key for `env`, a value that slipped in) rolls
// back all of it: the database stays exactly as it was, on v12.
//
// `env` must be passed explicitly (scripts/migrate-db.js --env ...): this may run on a laptop against
// Neon, where the process itself would say "local" and seal production data to the local key.
//
// Run on the owner connection (scripts/migrate-db.js), with DATA_KEY set and the public key file
// keys/pq-kem-public.<env>.json present (npm run pq-kem -- keys <env>).

import { decrypt } from '../crypto.js';
import { ACCOUNT_COLUMNS, activeAccountKeyId, isAccountEnvelope, sealAccountFieldFor } from '../pq/accountSeal.js';
import { ENVIRONMENTS } from '../pq/kemEnvelope.js';
import { ACCOUNT_ENVELOPE_CHECK, ACCOUNT_ENVELOPE_FN } from './schema.js';

const FIELDS = Object.entries(ACCOUNT_COLUMNS); // [['email', 'email_enc'], ...]

export async function migrateToV13(db, { env } = {}) {
  if (!ENVIRONMENTS.includes(env)) {
    throw new Error(`The v13 migration needs --env ${ENVIRONMENTS.join('|')}: the environment whose account public key seals the data`);
  }
  // No public key for this environment (or a bad trust file): stop before touching anything.
  activeAccountKeyId(env);
  await db.query('BEGIN');
  try {
    await db.query('SELECT pg_advisory_xact_lock(7331)');
    const { rows: [{ version }] } = await db.query('SELECT max(version) AS version FROM schema_version');
    if (version === 13) {
      await db.query('COMMIT');
      return { migrated: false, sealed: 0 };
    }
    if (version !== 12) throw new Error('The v13 migration requires schema v12');

    // 1. Convert, a batch of users at a time. Values already sealed (a retried run) are left alone.
    let sealed = 0;
    let lastId = 0;
    const columns = FIELDS.map(([, column]) => column).join(', ');
    while (true) {
      const { rows } = await db.query(`SELECT id, ${columns} FROM users WHERE id > $1 ORDER BY id LIMIT 100`, [lastId]);
      if (rows.length === 0) break;
      for (const row of rows) {
        lastId = row.id;
        const changes = [];
        for (const [field, column] of FIELDS) {
          const value = row[column];
          if (value === null || isAccountEnvelope(value)) continue;
          changes.push([column, sealAccountFieldFor(env, row.id, field, decrypt(value))]);
        }
        if (changes.length === 0) continue;
        const sets = changes.map(([column], i) => `${column} = $${i + 2}`).join(', ');
        await db.query(`UPDATE users SET ${sets} WHERE id = $1`, [row.id, ...changes.map(([, v]) => v)]);
        sealed += changes.length;
      }
    }

    // 2. The rule. Adding the constraint checks every row, so a value missed above stops everything.
    await db.query(ACCOUNT_ENVELOPE_FN);
    await db.query('ALTER TABLE users DROP CONSTRAINT IF EXISTS account_fields_are_envelopes');
    await db.query(`ALTER TABLE users ADD CONSTRAINT account_fields_are_envelopes ${ACCOUNT_ENVELOPE_CHECK}`);

    // 3. Rewrite the table (same trick as v5), so the replaced DATA_KEY ciphertext isn't kept in the
    // live table's old row versions. Backups and Neon's history still have it: see the doc.
    await db.query("ALTER TABLE users ALTER COLUMN email_enc TYPE TEXT USING (email_enc || '')");

    await db.query('INSERT INTO schema_version (version) VALUES (13)');
    await db.query('COMMIT');
    return { migrated: true, sealed };
  } catch (err) {
    await db.query('ROLLBACK');
    throw err;
  }
}
