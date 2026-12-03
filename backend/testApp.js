// Test helper (not a test itself): starts the real Express app on a random port, backed by a fresh
// in-memory PGlite with the real schema and demo cups. Never ./.pglite, never DATABASE_URL, so tests
// can't touch Neon. Keys are random per run and exist only in this process.
import { randomBytes } from 'node:crypto';
import { PGlite } from '@electric-sql/pglite';
import { SCHEMA } from './db/schema.js';
import { seed } from './db/seed.js';
import { useTestDb } from './db/connection.js';
import { encrypt } from './crypto.js';
import { startSession, SESSION_COOKIE } from './session.js';

export async function startTestApp() {
  process.env.DATA_KEY ??= randomBytes(32).toString('base64');
  process.env.PEPPER ??= randomBytes(32).toString('base64');

  const db = new PGlite();
  await db.exec(SCHEMA);
  await seed(db);
  useTestDb(db);

  const { default: app } = await import('./app.js');
  const server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;

  // A student with this role who has finished "About you", plus a logged-in session for them.
  // Students sign in with Google, so a test can't log them in through HTTP; it writes the rows the
  // Google callback would write. Returns the user id and a ready Cookie header.
  let next = 0;
  async function makeUser(role = 'sipper', { profile = true } = {}) {
    next += 1;
    const { rows: [user] } = await db.query(
      `INSERT INTO users (handle, role, google_sub_hash, birth_year_enc) VALUES ($1, $2, $3, $4) RETURNING id`,
      [`test_${role}_${next}`, role, `test-sub-${next}`, profile ? encrypt('2000') : null],
    );
    const token = await startSession(user.id);
    return { id: user.id, cookie: `${SESSION_COOKIE}=${token}` };
  }

  // fetch() with our CSRF header, JSON body and an optional session cookie.
  async function call(path, { method = 'GET', body, cookie, headers = {} } = {}) {
    const res = await fetch(`${base}${path}`, {
      method,
      headers: {
        'x-requested-with': 'spill-the-tea',
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
        ...(cookie ? { cookie } : {}),
        ...headers,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: 'manual',
    });
    const text = await res.text();
    let json;
    try { json = JSON.parse(text); } catch { json = undefined; }
    return { status: res.status, headers: res.headers, body: json };
  }

  return {
    db,
    base,
    makeUser,
    call,
    stop: async () => {
      await new Promise((resolve) => server.close(resolve));
      await db.close();
    },
  };
}
