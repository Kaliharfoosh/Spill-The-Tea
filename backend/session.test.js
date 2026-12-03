// Tests for sessions (WP 2.1). ASVS-SESS-01, SESS-02, SESS-04.
// Real app on an in-memory PGlite: never ./.pglite, never DATABASE_URL.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestApp } from './testApp.js';
import { hashToken, readCookie, endAllSessions, SESSION_COOKIE } from './session.js';

let t;
before(async () => {
  t = await startTestApp();
});
after(() => t.stop());

const tokenOf = (cookie) => cookie.split('=')[1];

test('a valid session cookie makes /api/me answer with the role, and nothing identifying', async () => {
  const u = await t.makeUser('spiller');
  const res = await t.call('/api/me', { cookie: u.cookie });
  assert.equal(res.status, 200);
  assert.equal(res.body.role, 'spiller');
  assert.equal(res.body.signIn, 'google');
  assert.ok(res.body.permissions.includes('cups:create'));
  for (const field of ['id', 'email', 'email_enc', 'google_sub_hash', 'birth_year']) assert.ok(!(field in res.body));
});

test('no cookie, a junk cookie or an unknown token: 401', async () => {
  assert.equal((await t.call('/api/me')).status, 401);
  assert.equal((await t.call('/api/me', { cookie: `${SESSION_COOKIE}=not-a-token` })).status, 401);
  assert.equal((await t.call('/api/me', { cookie: `${SESSION_COOKIE}=${'A'.repeat(43)}` })).status, 401);
});

test('the database keeps only the SHA-256 of the token, never the token', async () => {
  const u = await t.makeUser();
  const token = tokenOf(u.cookie);
  const { rows } = await t.db.query('SELECT token_hash FROM sessions WHERE user_id = $1', [u.id]);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].token_hash, hashToken(token));
  assert.notEqual(rows[0].token_hash, token);
});

test('30 minutes without a request: the session is gone (401) and its row deleted', async () => {
  const u = await t.makeUser();
  await t.db.query(`UPDATE sessions SET last_seen_at = now() - interval '31 minutes' WHERE user_id = $1`, [u.id]);
  const res = await t.call('/api/me', { cookie: u.cookie });
  assert.equal(res.status, 401);
  assert.match(res.headers.get('set-cookie'), /__Host-sid=;/, 'the browser is told to drop the cookie');
  const { rows } = await t.db.query('SELECT count(*)::int AS n FROM sessions WHERE user_id = $1', [u.id]);
  assert.equal(rows[0].n, 0);
});

test('12 hours after login the session ends, even if it was used a minute ago', async () => {
  const u = await t.makeUser();
  await t.db.query(
    `UPDATE sessions SET created_at = now() - interval '12 hours 1 minute', last_seen_at = now() WHERE user_id = $1`,
    [u.id],
  );
  assert.equal((await t.call('/api/me', { cookie: u.cookie })).status, 401);
});

test('signing a user out everywhere (role change, password change) kills every session at once', async () => {
  const u = await t.makeUser();
  assert.equal((await t.call('/api/me', { cookie: u.cookie })).status, 200);
  await endAllSessions(u.id);
  assert.equal((await t.call('/api/me', { cookie: u.cookie })).status, 401);
});

test('a disabled account is signed out on its next request', async () => {
  const u = await t.makeUser();
  await t.db.query('UPDATE users SET disabled = true WHERE id = $1', [u.id]);
  assert.equal((await t.call('/api/me', { cookie: u.cookie })).status, 401);
});

test('logout deletes the session on the server, so a copied cookie stops working too', async () => {
  const u = await t.makeUser();
  const out = await t.call('/api/auth/logout', { method: 'POST', cookie: u.cookie });
  assert.equal(out.status, 204);
  assert.match(out.headers.get('set-cookie'), /__Host-sid=;/);
  assert.equal((await t.call('/api/me', { cookie: u.cookie })).status, 401);
});

test('a student who has not filled in "About you" gets no permissions yet', async () => {
  const u = await t.makeUser('spiller', { profile: false });
  const res = await t.call('/api/me', { cookie: u.cookie });
  assert.equal(res.body.needsProfile, true);
  assert.deepEqual(res.body.permissions, []);
});

test('readCookie finds the right cookie among several', () => {
  const req = { headers: { cookie: 'a=1; __Host-sid=abc; b=2' } };
  assert.equal(readCookie(req, '__Host-sid'), 'abc');
  assert.equal(readCookie(req, 'missing'), undefined);
  assert.equal(readCookie({ headers: {} }, 'a'), undefined);
});
