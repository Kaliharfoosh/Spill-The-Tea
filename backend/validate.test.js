// Tests for input validation (WP 1.8). ASVS-VAL-01, ASVS-AC-04, ASVS-API-01.
// Done when: creating a cup with "status":"served" in the body gets 400, and a text/plain body gets 415.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import realApp from './app.js';
import { requestId } from './log.js';
import { validate, requireJson } from './validate.js';
import { id, idParams, noQuery, noBody, createCup, CUP_MAX_LENGTH, reaction, verdict, roleChange } from './schemas.js';

// ---- Schemas on their own ------------------------------------------------------------------------

test('ids: only plain positive whole numbers that fit a SERIAL column', () => {
  assert.equal(id.parse('42'), 42);
  assert.equal(id.parse('2147483647'), 2147483647);
  for (const bad of ['0', '-1', '007', '1.5', '1e3', '0x10', ' 7', '7 ', 'abc', '', '2147483648', '99999999999']) {
    assert.equal(id.safeParse(bad).success, false, JSON.stringify(bad));
  }
});

test('a cup is just its text: trimmed, 1 to 1000 characters, no control characters', () => {
  assert.deepEqual(createCup.parse({ content: '  spill it  ' }), { content: 'spill it' });
  assert.ok(createCup.safeParse({ content: 'line one\nline two\ttabbed' }).success, 'newlines and tabs are fine');
  assert.ok(createCup.safeParse({ content: 'x'.repeat(CUP_MAX_LENGTH) }).success);
  assert.equal(createCup.safeParse({ content: 'x'.repeat(CUP_MAX_LENGTH + 1) }).success, false);
  assert.equal(createCup.safeParse({ content: '   ' }).success, false, 'only spaces');
  assert.equal(createCup.safeParse({ content: 'nul\u0000byte' }).success, false, 'Postgres refuses NUL');
  assert.equal(createCup.safeParse({ content: 'bell\u0007' }).success, false);
  assert.equal(createCup.safeParse({ content: 42 }).success, false);
  assert.equal(createCup.safeParse({}).success, false);
});

test('Arabic cups are welcome, but hidden direction overrides are refused (Trojan Source / spoofing)', () => {
  assert.ok(createCup.safeParse({ content: 'الشاي ساخن اليوم في الكافيتريا' }).success, 'Arabic');
  assert.ok(createCup.safeParse({ content: 'مين شاف الـ Data Privacy lecture النهارده؟' }).success, 'mixed Arabic and English');
  assert.ok(createCup.safeParse({ content: 'room 5‏ الدور التاني' }).success, 'RLM/LRM marks are harmless and allowed');
  for (const bad of ['‮evil', 'a‫b', 'x⁧y⁩', '⁦hidden']) {
    assert.equal(createCup.safeParse({ content: bad }).success, false, JSON.stringify(bad));
  }
});

test('mass assignment: extra fields are refused, never silently dropped', () => {
  for (const extra of [{ status: 'served' }, { verdict: 'steeped' }, { author_tag: 'x' }, { created_at: '2020-01-01' }]) {
    assert.equal(createCup.safeParse({ content: 'tea', ...extra }).success, false, Object.keys(extra)[0]);
  }
  assert.equal(roleChange.safeParse({ role: 'sipper', userId: 1 }).success, false);
  assert.equal(noBody.safeParse({ status: 'served' }).success, false);
  assert.equal(noQuery.safeParse({ debug: '1' }).success, false);
  assert.equal(idParams.safeParse({ id: '1', extra: 'x' }).success, false);
});

test('fixed choices are enums', () => {
  for (const kind of ['hot', 'cold', 'more']) assert.ok(reaction.safeParse({ kind }).success, kind);
  assert.equal(reaction.safeParse({ kind: 'HOT' }).success, false);
  for (const v of ['steeped', 'weak']) assert.ok(verdict.safeParse({ verdict: v }).success, v);
  assert.equal(verdict.safeParse({ verdict: 'confirmed' }).success, false, 'theme words only');
  assert.ok(roleChange.safeParse({ role: 'sipper' }).success);
  assert.equal(roleChange.safeParse({ role: 'superadmin' }).success, false);
  assert.equal(roleChange.safeParse({ role: '__proto__' }).success, false);
});

test('validate() with a misspelt part name fails at start-up', () => {
  assert.throws(() => validate({ bdoy: createCup }), /unknown part/);
});

// ---- validate() and requireJson over real HTTP ---------------------------------------------------
// A small test app wired like the real one: request ID, requireJson, JSON parser, then routes.

let server;
let base;
let realServer;
let realBase;

async function listen(app) {
  const s = app.listen(0);
  await new Promise((resolve) => s.once('listening', resolve));
  return [s, `http://127.0.0.1:${s.address().port}`];
}

before(async () => {
  const app = express();
  app.use(requestId);
  app.use(requireJson);
  app.use(express.json({ limit: '20kb' }));
  // Echo back only what the route would see in req.valid.
  app.post('/cups', validate({ body: createCup }), (req, res) => res.status(201).json(req.valid));
  app.post('/cups/:id/serve', validate({ params: idParams, body: noBody }), (req, res) => res.json(req.valid));
  app.get('/cups/:id', validate({ params: idParams, query: noQuery }), (req, res) => res.json(req.valid));
  [server, base] = await listen(app);
  [realServer, realBase] = await listen(realApp);
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
  await new Promise((resolve) => realServer.close(resolve));
});

// The CSRF header (WP 2.5) is sent so the real app gets past that check to the one being tested.
const post = (url, body, type = 'application/json') =>
  fetch(url, { method: 'POST', headers: { 'Content-Type': type, 'X-Requested-With': 'spill-the-tea' }, body });

test('DONE WHEN: creating a cup with "status":"served" in the body gets 400', async (t) => {
  t.mock.method(console, 'warn', () => {});
  const res = await post(`${base}/cups`, JSON.stringify({ content: 'tea', status: 'served' }));
  assert.equal(res.status, 400);
  assert.deepEqual(await res.json(), { error: 'Bad request', requestId: res.headers.get('x-request-id') });
});

test('DONE WHEN: a text/plain body gets 415, on the real app too', async (t) => {
  t.mock.method(console, 'warn', () => {});
  for (const url of [`${base}/cups`, `${realBase}/api/posts`]) {
    const res = await post(url, 'content=tea', 'text/plain');
    assert.equal(res.status, 415, url);
    assert.deepEqual(await res.json(), { error: 'Send JSON', requestId: res.headers.get('x-request-id') });
  }
  const real = await post(`${realBase}/api/posts`, 'content=tea', 'text/plain');
  assert.equal(real.headers.get('x-content-type-options'), 'nosniff', 'the real app adds its security headers to 415s too');
  const form = await post(`${base}/cups`, 'content=tea', 'application/x-www-form-urlencoded');
  assert.equal(form.status, 415, 'form posts too');
  const untyped = await fetch(`${base}/cups`, { method: 'POST', body: new Uint8Array([123, 125]) }); // "{}" with no type
  assert.equal(untyped.status, 415, 'a body with no Content-Type');
});

test('a valid cup gets through, and the route sees only the cleaned copy', async () => {
  const res = await post(`${base}/cups`, JSON.stringify({ content: '  fresh tea  ' }));
  assert.equal(res.status, 201);
  assert.deepEqual(await res.json(), { body: { content: 'fresh tea' } });
});

test('a write with no body is fine (fetch sends Content-Length: 0); ids arrive as numbers', async () => {
  const res = await fetch(`${base}/cups/7/serve`, { method: 'POST' });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { params: { id: 7 }, body: {} });
});

test('bad ids and unexpected query strings get 400', async (t) => {
  t.mock.method(console, 'warn', () => {});
  assert.equal((await fetch(`${base}/cups/abc`)).status, 400);
  assert.equal((await fetch(`${base}/cups/0`)).status, 400);
  assert.equal((await fetch(`${base}/cups/1?admin=true`)).status, 400);
  assert.equal((await fetch(`${base}/cups/1`)).status, 200);
});

test('a refusal is logged as a validation anomaly, with field names but never the values', async (t) => {
  const logged = [];
  t.mock.method(console, 'warn', (line) => logged.push(line));
  await post(`${base}/cups`, JSON.stringify({ content: 'my-secret-cup-text', status: 'served' }));
  const entry = JSON.parse(logged.find((line) => line.includes('validation.rejected')));
  assert.equal(entry.part, 'body');
  assert.equal(entry.route, '/cups');
  assert.deepEqual(entry.issues, [{ path: '', problem: 'unrecognized_keys', fields: ['status'] }]);
  assert.doesNotMatch(logged.join('\n'), /my-secret-cup-text/);
});
