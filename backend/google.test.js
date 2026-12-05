// Tests for student sign-in with Google (WP 2.1). Google itself is never called: the code exchange is
// replaced by a fake that behaves like Google (codes work once, the nonce is copied into the token).
// Real app on an in-memory PGlite: never ./.pglite or Neon.
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { startTestApp } from './testApp.js';
import { setGoogleExchangeForTests } from './google.js';
import { googleSubTag } from './crypto.js';

let t;
let claimsFor; // what the fake Google puts in the ID token for the next exchange
const usedCodes = new Set();

before(async () => {
  process.env.GOOGLE_CLIENT_ID = 'test-client.apps.googleusercontent.com';
  process.env.GOOGLE_CLIENT_SECRET = 'test-only-secret';
  t = await startTestApp();
  setGoogleExchangeForTests(async (code, verifier) => {
    if (usedCodes.has(code)) throw new Error('invalid_grant'); // Google codes work once
    usedCodes.add(code);
    assert.match(verifier, /^[A-Za-z0-9_-]{43}$/, 'the PKCE verifier is sent with the code');
    return claimsFor();
  });
});
after(async () => {
  setGoogleExchangeForTests(null);
  await t.stop();
});
beforeEach(() => t.db.exec('DELETE FROM rate_limits'));

// Step 1 like a browser: start the sign-in, keep the flow cookie and the values Google would echo.
async function start() {
  const res = await t.call('/api/auth/google');
  assert.equal(res.status, 302);
  const url = new URL(res.headers.get('location'));
  const flowCookie = res.headers.get('set-cookie').split(';')[0];
  return { url, flowCookie, state: url.searchParams.get('state'), nonce: url.searchParams.get('nonce') };
}

const callback = (query, cookie) => t.call(`/api/auth/google/callback?${new URLSearchParams(query)}`, { cookie });
const sessionCookie = (res) => (res.headers.get('set-cookie') ?? '').match(/__Host-sid=[A-Za-z0-9_-]{43}/)?.[0];
const failed = (res) => {
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), '/?signin=failed');
  assert.equal(sessionCookie(res), undefined, 'no session cookie on a failed sign-in');
};

test('the sign-in starts with state, nonce and PKCE, and asks Google only for openid and email', async () => {
  const { url, flowCookie } = await start();
  assert.equal(url.origin + url.pathname, 'https://accounts.google.com/o/oauth2/v2/auth');
  assert.equal(url.searchParams.get('scope'), 'openid email');
  assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(url.searchParams.get('redirect_uri'), 'http://localhost:5173/api/auth/google/callback');
  for (const p of ['state', 'nonce', 'code_challenge']) assert.match(url.searchParams.get(p), /^[A-Za-z0-9_-]{43}$/);
  assert.match(flowCookie, /^__Host-oauth=/);
  assert.doesNotMatch(flowCookie, new RegExp(url.searchParams.get('state')), 'the cookie is encrypted, not readable');
});

test('a first sign-in creates a Spiller who can post after "About you"; Google identity is protected', async () => {
  const { state, nonce, flowCookie } = await start();
  claimsFor = () => ({ sub: '1111111111', email: 'New.Student@example.edu', email_verified: true, nonce });
  const res = await callback({ code: 'code-1', state }, flowCookie);
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), '/');
  const cookie = sessionCookie(res);
  assert.ok(cookie, 'a session cookie is set');

  const me = await t.call('/api/me', { cookie });
  assert.equal(me.body.role, 'spiller');
  assert.match(me.body.handle, /^tea_[0-9a-f]{10}$/);
  assert.equal(me.body.needsProfile, true);

  const { rows: [u] } = await t.db.query(`SELECT * FROM users WHERE google_sub_hash = $1`, [googleSubTag('1111111111')]);
  // Sealed for the offline account key (schema v13), bound to this user's row; the app can't open it.
  assert.equal(JSON.parse(u.email_enc).resource, `users/${u.id}/email`);
  assert.equal(t.openAccount(u.id, 'email', u.email_enc).toLowerCase(), 'new.student@example.edu');
  assert.equal(u.password_hash, null, 'students have no password');
  const everything = JSON.stringify(u);
  assert.ok(!everything.includes('1111111111') && !everything.toLowerCase().includes('new.student'), 'no raw id or email');
  const profile = await t.call('/api/me/profile', {
    method: 'POST', cookie, body: { birthYear: new Date().getUTCFullYear() - 20, statsConsent: false },
  });
  assert.equal(profile.status, 204);
  // Next the MFA setup screen (v10): nothing else works until they set it up or skip it.
  const prompt = (await t.call('/api/me', { cookie })).body;
  assert.equal(prompt.mfaSetupPrompt, true);
  assert.equal(prompt.mfaSkipsLeft, 3);
  assert.equal((await t.call('/api/cups', { method: 'POST', cookie, body: { content: 'Too early' } })).status, 403);
  const skipped = await t.call('/api/mfa/skip', { method: 'POST', cookie });
  assert.equal(skipped.status, 200);
  assert.deepEqual(skipped.body, { skipsLeft: 2 });
  const cup = await t.call('/api/cups', { method: 'POST', cookie, body: { content: 'My first cup' } });
  assert.equal(cup.status, 201);
});

test('signing in again finds the same account instead of creating another', async () => {
  const { state, nonce, flowCookie } = await start();
  claimsFor = () => ({ sub: '1111111111', email: 'new.student@example.edu', email_verified: true, nonce });
  assert.ok(sessionCookie(await callback({ code: 'code-2', state }, flowCookie)));
  const { rows } = await t.db.query('SELECT count(*)::int AS n FROM users WHERE google_sub_hash = $1', [googleSubTag('1111111111')]);
  assert.equal(rows[0].n, 1);
});

test('a missing or wrong state, or no flow cookie, is refused (login CSRF)', async () => {
  const { state, nonce, flowCookie } = await start();
  claimsFor = () => ({ sub: '2222', email: 'a@example.edu', email_verified: true, nonce });
  failed(await callback({ code: 'code-3' }, flowCookie));
  failed(await callback({ code: 'code-4', state: 'x'.repeat(43) }, flowCookie));
  failed(await callback({ code: 'code-5', state }));
});

test('a replayed callback is refused: the code works only once', async () => {
  const { state, nonce, flowCookie } = await start();
  claimsFor = () => ({ sub: '3333', email: 'b@example.edu', email_verified: true, nonce });
  assert.ok(sessionCookie(await callback({ code: 'code-6', state }, flowCookie)));
  failed(await callback({ code: 'code-6', state }, flowCookie));
});

test('a token with the wrong nonce or an unverified email is refused', async () => {
  let s = await start();
  claimsFor = () => ({ sub: '4444', email: 'c@example.edu', email_verified: true, nonce: 'someone-elses-nonce' });
  failed(await callback({ code: 'code-7', state: s.state }, s.flowCookie));

  s = await start();
  claimsFor = () => ({ sub: '4444', email: 'c@example.edu', email_verified: false, nonce: s.nonce });
  failed(await callback({ code: 'code-8', state: s.state }, s.flowCookie));
});

test('cancelling at Google, a disabled account, or a made-up code all fail the same way', async () => {
  let s = await start();
  failed(await callback({ error: 'access_denied', state: s.state }, s.flowCookie));

  await t.db.query(`UPDATE users SET disabled = true WHERE google_sub_hash = $1`, [googleSubTag('3333')]);
  s = await start();
  claimsFor = () => ({ sub: '3333', email: 'b@example.edu', email_verified: true, nonce: s.nonce });
  failed(await callback({ code: 'code-9', state: s.state }, s.flowCookie));

  s = await start();
  claimsFor = () => { throw new Error('invalid_grant'); };
  failed(await callback({ code: 'made-up', state: s.state }, s.flowCookie));
});

test('unexpected query fields are refused with 400', async () => {
  const res = await callback({ code: 'c', state: 's', role: 'admin' });
  assert.equal(res.status, 400);
});
