// Integration tests: real HTTP requests against the real Express app (WP 1.5).
// None of these routes touch the database, so no DATABASE_URL is needed.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import app from './app.js';

let server;
let base;

before(async () => {
  server = app.listen(0); // port 0: let the OS pick a free port
  await new Promise((resolve) => server.once('listening', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => new Promise((resolve) => server.close(resolve)));

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

test('every reply carries a fresh random request ID, also in the body of errors', async () => {
  const first = await fetch(`${base}/api/no-such-route`);
  const second = await fetch(`${base}/api/no-such-route`);
  const body = await first.json();

  assert.equal(first.status, 404);
  assert.deepEqual(Object.keys(body).sort(), ['error', 'requestId']);
  assert.equal(body.error, 'Not found');
  assert.match(body.requestId, UUID);
  assert.equal(first.headers.get('x-request-id'), body.requestId);
  assert.notEqual(second.headers.get('x-request-id'), body.requestId);
});

test('a request ID sent by the client is ignored', async () => {
  const res = await fetch(`${base}/api/no-such-route`, { headers: { 'X-Request-Id': 'client-chosen-id' } });
  assert.notEqual(res.headers.get('x-request-id'), 'client-chosen-id');
  assert.match(res.headers.get('x-request-id'), UUID);
});

test('broken JSON gets a generic 400, with headers, and the body never reaches the log', async (t) => {
  const logged = [];
  for (const level of ['log', 'warn', 'error']) t.mock.method(console, level, (line) => logged.push(String(line)));

  const res = await fetch(`${base}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'spill-the-tea' },
    body: '{"handle":"bob","password":"hunter2-secret"', // missing closing brace
  });
  const body = await res.json();

  assert.equal(res.status, 400);
  assert.deepEqual(body, { error: 'Bad request', requestId: res.headers.get('x-request-id') });
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff'); // headers apply to error replies too
  assert.ok(logged.length >= 1, 'the rejection is logged');
  assert.doesNotMatch(logged.join('\n'), /hunter2-secret/);
});

test('an oversized body gets a generic 413', async (t) => {
  t.mock.method(console, 'warn', () => {});
  const res = await fetch(`${base}/api/posts`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'spill-the-tea' },
    body: JSON.stringify({ content: 'x'.repeat(30 * 1024) }), // limit is 20 kb
  });
  assert.equal(res.status, 413);
  assert.equal((await res.json()).error, 'Request too large');
});

test('error replies never include a stack trace or internal detail', async (t) => {
  t.mock.method(console, 'warn', () => {});
  const res = await fetch(`${base}/api/x`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'spill-the-tea' }, body: '{' });
  const text = await res.text();
  assert.doesNotMatch(text, /at \w|SyntaxError|node_modules|Unexpected/);
});
