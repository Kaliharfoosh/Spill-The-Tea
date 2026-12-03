// WP 3.3: the Content-Security-Policy and Permissions-Policy say what the threat model relies on.
// (backend/headers.test.js already checks that vercel.json sends the same values to the page.)

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { SECURITY_HEADERS } from './securityHeaders.js';

// "script-src 'self'" -> { 'script-src': ["'self'"] }
function parseCsp(value) {
  return Object.fromEntries(
    value.split(';').map((d) => d.trim()).filter(Boolean).map((d) => {
      const [name, ...sources] = d.split(/\s+/);
      return [name, sources];
    }),
  );
}

const csp = parseCsp(SECURITY_HEADERS['Content-Security-Policy']);

test('scripts only come from our own site: no inline scripts, no eval, no other domain (XSS, T-4)', () => {
  assert.deepEqual(csp['script-src'], ["'self'"]);
  assert.deepEqual(csp['default-src'], ["'self'"]);
});

test('no page may frame ours (clickjacking, T-6), and no plugins or <base> tag', () => {
  assert.deepEqual(csp['frame-ancestors'], ["'none'"]);
  assert.deepEqual(csp['object-src'], ["'none'"]);
  assert.deepEqual(csp['base-uri'], ["'none'"]);
});

test('fetch and forms only reach our own site', () => {
  assert.deepEqual(csp['connect-src'], ["'self'"]);
  assert.deepEqual(csp['form-action'], ["'self'"]);
});

test('nothing in the policy allows unsafe-inline, unsafe-eval or a wildcard', () => {
  for (const [name, sources] of Object.entries(csp)) {
    for (const s of sources) {
      assert.ok(!["'unsafe-inline'", "'unsafe-eval'", '*', 'http:', 'https:'].includes(s), `${name} allows ${s}`);
    }
  }
});

test('Permissions-Policy turns off camera, microphone and location', () => {
  const pp = SECURITY_HEADERS['Permissions-Policy'];
  for (const feature of ['camera', 'microphone', 'geolocation']) assert.match(pp, new RegExp(`${feature}=\\(\\)`));
});

test('the React page gets the same CSP and Permissions-Policy from vercel.json', () => {
  const vercel = JSON.parse(readFileSync(new URL('../vercel.json', import.meta.url), 'utf8'));
  const page = Object.fromEntries(vercel.headers[0].headers.map((h) => [h.key, h.value]));
  assert.equal(page['Content-Security-Policy'], SECURITY_HEADERS['Content-Security-Policy']);
  assert.equal(page['Permissions-Policy'], SECURITY_HEADERS['Permissions-Policy']);
});
