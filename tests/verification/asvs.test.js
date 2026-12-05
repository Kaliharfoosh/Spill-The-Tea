// Verification suite, part 2: OWASP ASVS L2 controls tested through the real Express app over HTTP
// (checklist V-ASVS-01..07, docs/verification-checklist.md). Run alone with:
//   node --test tests/verification/asvs.test.js
// Uses backend/testApp.js: a fresh in-memory PGlite with the real schema and demo cups, random keys.
// Never ./.pglite and never DATABASE_URL, so it cannot touch Neon.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { startTestApp } from '../../backend/testApp.js';
import { SECURITY_HEADERS } from '../../backend/securityHeaders.js';

let t;
before(async () => { t = await startTestApp(); });
after(async () => { await t.stop(); });

const count = async (sql) => Number((await t.db.query(sql)).rows[0].n);

// ---------------------------------------------------------------- headers (ASVS-HDR-01, HDR-02)

test('V-ASVS-01: every API response carries HSTS, nosniff, a strict CSP and no-store', async () => {
  for (const path of ['/api/health', '/api/posts', '/api/does-not-exist']) {
    const { headers } = await t.call(path);
    const hsts = headers.get('strict-transport-security');
    assert.match(hsts, /max-age=(\d+)/);
    assert.ok(Number(/max-age=(\d+)/.exec(hsts)[1]) >= 31536000, `${path}: HSTS max-age must be >= 1 year`);
    assert.match(hsts, /includeSubDomains/);
    assert.equal(headers.get('x-content-type-options'), 'nosniff', path);
    const csp = headers.get('content-security-policy');
    for (const directive of ["default-src 'self'", "object-src 'none'", "frame-ancestors 'none'", "base-uri 'none'"]) {
      assert.ok(csp.includes(directive), `${path}: CSP must include ${directive}`);
    }
    assert.doesNotMatch(/script-src[^;]*/.exec(csp)[0], /unsafe-inline|unsafe-eval/, `${path}: no inline/eval scripts`);
    assert.equal(headers.get('cache-control'), 'no-store', path);
    assert.equal(headers.get('x-powered-by'), null, `${path}: framework banner must be hidden`);
  }
});

test('V-ASVS-02: vercel.json gives the React page exactly the same security headers as the API', () => {
  const vercel = JSON.parse(readFileSync(new URL('../../vercel.json', import.meta.url), 'utf8'));
  const page = Object.fromEntries(vercel.headers[0].headers.map((h) => [h.key, h.value]));
  assert.deepEqual(page, SECURITY_HEADERS);
});

// ---------------------------------------------------------------- Zod validation (ASVS-VAL-01, AC-04, API-01)

test('V-ASVS-03: Zod schemas reject unknown fields, wrong types, oversize input and non-JSON bodies', async () => {
  const spiller = await t.makeUser('spiller');
  const post = (body, headers) => t.call('/api/cups', { method: 'POST', cookie: spiller.cookie, body, headers });

  assert.equal((await post({ content: 'a valid cup' })).status, 201, 'control: a valid cup is accepted');
  // Mass assignment: trying to set status / author fields is refused, not silently dropped.
  for (const extra of [{ status: 'served' }, { author_tag: 'x' }, { role: 'admin' }]) {
    const res = await post({ content: 'cup', ...extra });
    assert.equal(res.status, 400, JSON.stringify(extra));
    assert.deepEqual(Object.keys(res.body).sort(), ['error', 'requestId'], 'error body leaks nothing');
  }
  assert.equal((await post({ content: 12345 })).status, 400, 'wrong type');
  assert.equal((await post({ content: 'x'.repeat(5000) })).status, 400, 'over the length limit');
  assert.equal((await post({})).status, 400, 'missing field');
  const form = await fetch(`${t.base}/api/cups`, {
    method: 'POST',
    headers: { cookie: spiller.cookie, 'x-requested-with': 'spill-the-tea', 'content-type': 'text/plain' },
    body: 'content=hello',
  });
  assert.equal(form.status, 415, 'non-JSON write body');
});

// ---------------------------------------------------------------- SQL injection (ASVS-VAL-01, baseline rule 2)

const SQLI = ["' OR '1'='1", "1; DROP TABLE posts;--", "1 OR 1=1", "1' UNION SELECT email_enc FROM users--", "'); DELETE FROM users;--"];

test('V-ASVS-04: SQL injection payloads are rejected by the schema or stored as plain data', async () => {
  const before = { posts: await count('SELECT count(*) AS n FROM posts'), users: await count('SELECT count(*) AS n FROM users') };
  const spiller = await t.makeUser('spiller');

  // Path params must be positive integers: injection strings never reach the database.
  for (const p of SQLI) {
    const res = await t.call(`/api/cups/${encodeURIComponent(p)}`, { method: 'DELETE', cookie: spiller.cookie });
    assert.equal(res.status, 400, `id param ${p}`);
  }
  // As cup content they are just text: stored encrypted and read back unchanged ($1 placeholders).
  for (const p of SQLI) {
    const res = await t.call('/api/cups', { method: 'POST', cookie: spiller.cookie, body: { content: p } });
    assert.equal(res.status, 201, `content ${p}`);
  }
  const feed = await t.call('/api/posts');
  const texts = JSON.stringify(feed.body);
  for (const p of SQLI) assert.ok(texts.includes(JSON.stringify(p).slice(1, -1)), `payload stored literally: ${p}`);
  // Login: an injection username is just a username that does not exist.
  const login = await t.call('/api/auth/admin/login', { method: 'POST', body: { username: "admin' --", password: "' OR '1'='1' OR ''='" } });
  assert.equal(login.status, 401);

  assert.equal(await count('SELECT count(*) AS n FROM posts'), before.posts + SQLI.length, 'no rows lost, only the new cups added');
  assert.equal(await count('SELECT count(*) AS n FROM users'), before.users + 1, 'users table intact');
});

// ---------------------------------------------------------------- rate limiting (ASVS-AUTH-03, API-03)

test('V-ASVS-05: the 6th failed admin login in a row gets 429 with Retry-After', async () => {
  await t.db.exec('DELETE FROM rate_limits'); // V-ASVS-04's injected login already counted one failure
  const statuses = [];
  let last;
  for (let i = 0; i < 6; i += 1) {
    last = await t.call('/api/auth/admin/login', { method: 'POST', body: { username: 'nobody', password: 'wrong-password-123' } });
    statuses.push(last.status);
  }
  assert.deepEqual(statuses, [401, 401, 401, 401, 401, 429]);
  assert.ok(Number(last.headers.get('retry-after')) > 0, 'Retry-After tells the client how long to wait');
  assert.deepEqual(Object.keys(last.body).sort(), ['error', 'requestId']);
});

// ---------------------------------------------------------------- broken access control (ASVS-AC-01..03)

test('V-ASVS-06: IDOR: a spiller cannot delete or edit another spiller\'s cup', async () => {
  const owner = await t.makeUser('spiller');
  const attacker = await t.makeUser('spiller');
  const { body: { id } } = await t.call('/api/cups', { method: 'POST', cookie: owner.cookie, body: { content: 'mine' } });

  const del = await t.call(`/api/cups/${id}`, { method: 'DELETE', cookie: attacker.cookie });
  assert.equal(del.status, 403);
  const edit = await t.call(`/api/cups/${id}`, { method: 'PUT', cookie: attacker.cookie, body: { content: 'hacked' } });
  assert.ok([403, 404].includes(edit.status), `edit got ${edit.status}`);
  assert.equal(await count(`SELECT count(*) AS n FROM posts WHERE id = ${Number(id)}`), 1, 'cup still exists');

  // The owner can (control: proves the 403 was about ownership, not a broken route).
  assert.equal((await t.call(`/api/cups/${id}`, { method: 'DELETE', cookie: owner.cookie })).status, 204);
});

test('V-ASVS-07: lower roles are blocked from higher-role routes in the API, not just the UI', async () => {
  const sipper = await t.makeUser('sipper');
  const spiller = await t.makeUser('spiller');
  const moderator = await t.makeUser('moderator');
  const cases = [
    ['anonymous creates a cup', 'POST', '/api/cups', undefined, { content: 'x' }, 401],
    ['sipper creates a cup', 'POST', '/api/cups', sipper.cookie, { content: 'x' }, 403],
    ['spiller reads the moderation queue', 'GET', '/api/queue', spiller.cookie, undefined, 403],
    ['spiller lists users', 'GET', '/api/admin/users', spiller.cookie, undefined, 403],
    ['moderator lists users', 'GET', '/api/admin/users', moderator.cookie, undefined, 403],
    ['moderator reads raw database view', 'GET', '/api/admin/inspect', moderator.cookie, undefined, 403],
  ];
  for (const [label, method, path, cookie, body, expected] of cases) {
    const res = await t.call(path, { method, cookie, body });
    assert.equal(res.status, expected, label);
  }
  // CSRF: a state change without the custom header is refused even with a valid session (ASVS-API-04).
  const noHeader = await fetch(`${t.base}/api/cups`, {
    method: 'POST', headers: { cookie: spiller.cookie, 'content-type': 'application/json' }, body: '{"content":"x"}',
  });
  assert.equal(noHeader.status, 403);
});
