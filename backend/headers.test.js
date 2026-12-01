// Tests for WP 1.7: security headers on every response, and timeouts that fit together.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import app from './app.js';
import { SECURITY_HEADERS, API_ONLY_HEADERS } from './securityHeaders.js';
import { STATEMENT_TIMEOUT_MS } from './db/connection.js';

const vercel = JSON.parse(readFileSync(new URL('../vercel.json', import.meta.url), 'utf8'));
const pageRule = vercel.headers?.find((rule) => rule.source === '/((?!api/).*)');

// Vercel source patterns are regular expressions for these simple cases.
const matchesPage = (path) => new RegExp(`^${pageRule.source}$`).test(path);

test('vercel.json sends every security header to the React page, with the same values as the API', () => {
  assert.ok(pageRule, 'vercel.json needs a headers rule for "/((?!api/).*)"');
  const sent = Object.fromEntries(pageRule.headers.map(({ key, value }) => [key, value]));
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    assert.equal(sent[name], value, `${name} on the page must match backend/securityHeaders.js`);
  }
  for (const name of Object.keys(API_ONLY_HEADERS)) {
    assert.equal(sent[name], undefined, `${name} is for API answers only; the page's build files may be cached`);
  }
});

test('the page rule covers the page and its files, but not the API', () => {
  for (const path of ['/', '/index.html', '/assets/index-abc123.js', '/moderation']) {
    assert.ok(matchesPage(path), `${path} should get the page headers`);
  }
  for (const path of ['/api/health', '/api/posts']) {
    assert.ok(!matchesPage(path), `${path} gets its headers from Express instead`);
  }
});

test('the database gives up before Vercel stops the function', () => {
  const maxDuration = vercel.functions?.['api/index.js']?.maxDuration;
  assert.ok(Number.isInteger(maxDuration) && maxDuration > 0 && maxDuration <= 60, 'api/index.js needs a maxDuration');
  // If Vercel killed the function first, the user would get a raw platform error page
  // instead of our generic { error, requestId } reply.
  assert.ok(STATEMENT_TIMEOUT_MS < maxDuration * 1000, 'statement_timeout must be shorter than maxDuration');
});

let server;
let base;
before(async () => {
  server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => new Promise((resolve) => server.close(resolve)));

test('API responses carry every security header plus no-store, errors included', async () => {
  const res = await fetch(`${base}/api/no-such-route`);
  for (const [name, value] of Object.entries({ ...SECURITY_HEADERS, ...API_ONLY_HEADERS })) {
    assert.equal(res.headers.get(name), value, name);
  }
  assert.equal(res.headers.get('x-powered-by'), null, 'Express must not advertise itself');
});
