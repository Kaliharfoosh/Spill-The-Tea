// Tests for CSRF protection and "no CORS" (WP 2.5). ASVS-API-04, API-02.
// Runs the real app on an in-memory PGlite: never ./.pglite, never DATABASE_URL.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestApp } from './testApp.js';

let t;
before(async () => {
  t = await startTestApp();
});
after(() => t.stop());

test('a write without the X-Requested-With header gets 403, before anything else runs', async () => {
  const res = await fetch(`${t.base}/api/cups`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ content: 'forged from another site' }),
  });
  assert.equal(res.status, 403);
  const body = await res.json();
  assert.deepEqual(Object.keys(body).sort(), ['error', 'requestId']);
});

test('a cross-site HTML form (text/plain, no custom header) gets 403', async () => {
  const res = await fetch(`${t.base}/api/auth/logout`, {
    method: 'POST',
    headers: { 'content-type': 'text/plain', origin: 'https://evil.example' },
    body: 'x=1',
  });
  assert.equal(res.status, 403);
});

test('a wrong header value is refused too', async () => {
  const res = await fetch(`${t.base}/api/auth/logout`, {
    method: 'POST',
    headers: { 'x-requested-with': 'XMLHttpRequest' },
  });
  assert.equal(res.status, 403);
});

test('with the header, the request goes on to the next checks instead of the CSRF 403', async () => {
  const res = await fetch(`${t.base}/api/cups`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-requested-with': 'spill-the-tea' },
    body: JSON.stringify({ content: 'hello' }),
  });
  assert.notEqual(res.status, 403);
});

test('GET requests need no header', async () => {
  const res = await fetch(`${t.base}/api/posts`);
  assert.equal(res.status, 200);
});

test('no CORS headers are ever sent, so other sites cannot read or preflight our API', async () => {
  const preflight = await fetch(`${t.base}/api/cups`, {
    method: 'OPTIONS',
    headers: {
      origin: 'https://evil.example',
      'access-control-request-method': 'POST',
      'access-control-request-headers': 'x-requested-with, content-type',
    },
  });
  const read = await fetch(`${t.base}/api/posts`, { headers: { origin: 'https://evil.example' } });
  for (const res of [preflight, read]) {
    for (const name of res.headers.keys()) assert.doesNotMatch(name, /^access-control-/, `${name} must not be sent`);
  }
});
