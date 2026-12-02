// Tests for the rate limiter (WP 1.9). ASVS-AUTH-03, API-03.
// Uses a fresh in-memory PGlite with the real schema: never .pglite on disk, never DATABASE_URL.
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import express from 'express';
import { PGlite } from '@electric-sql/pglite';
import { SCHEMA } from './db/schema.js';
import { requestId } from './log.js';
import {
  FREE_FAILURES, backoffSeconds, clientIp, secondsBlocked, recordFailure, recordSuccess, pruneRateLimits, rateLimit, setQuery,
} from './rateLimit.js';

let db;
let server;
let base;

before(async () => {
  process.env.DATA_KEY = randomBytes(32).toString('base64');
  process.env.PEPPER = randomBytes(32).toString('base64');
  db = new PGlite();
  await db.exec(SCHEMA);
  setQuery((sql, params) => db.query(sql, params));

  // A pretend login route: the password "right" succeeds, anything else is a failure.
  const app = express();
  app.use(requestId);
  app.use(express.json());
  app.post('/login', rateLimit('login', { accountOf: (req) => req.body.userId }), async (req, res) => {
    if (req.body.password !== 'right') {
      await req.rateLimit.fail();
      return res.status(401).json({ error: 'Please log in', requestId: req.id });
    }
    await req.rateLimit.succeed();
    res.json({ ok: true });
  });
  server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
  await db.close();
});

beforeEach(async () => {
  await db.exec('DELETE FROM rate_limits');
  delete process.env.VERCEL;
});

function login(password, { ip, userId } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (ip) headers['X-Real-IP'] = ip;
  return fetch(`${base}/login`, { method: 'POST', headers, body: JSON.stringify({ password, userId }) });
}

test('backoff: five free failures, then 1, 5 and 15 minutes', () => {
  assert.equal(FREE_FAILURES, 5);
  assert.deepEqual([1, 4, 5, 6, 7, 20].map(backoffSeconds), [0, 0, 60, 300, 900, 900]);
});

test('the 6th failed login in a row gets 429 with Retry-After and only { error, requestId }', async (t) => {
  t.mock.method(console, 'warn', () => {});
  for (let i = 1; i <= 5; i++) assert.equal((await login('wrong')).status, 401, `attempt ${i}`);
  const res = await login('wrong');
  assert.equal(res.status, 429);
  const wait = Number(res.headers.get('retry-after'));
  assert.ok(wait > 0 && wait <= 60, `Retry-After ${wait}`);
  assert.deepEqual(await res.json(), { error: 'Too many requests, slow down', requestId: res.headers.get('x-request-id') });
  assert.equal((await login('right')).status, 429, 'even the right password waits until the block ends');
});

test('the block grows to 5 minutes after the next failure, and a success clears the count', async (t) => {
  t.mock.method(console, 'warn', () => {});
  for (let i = 0; i < 5; i++) await login('wrong');
  await db.exec('UPDATE rate_limits SET blocked_until = now() - interval \'1 second\''); // the minute has passed
  assert.equal((await login('wrong')).status, 401, '6th failure is counted');
  const wait = Number((await login('wrong')).headers.get('retry-after'));
  assert.ok(wait > 60 && wait <= 300, `now blocked for ${wait}s`);

  await db.exec('UPDATE rate_limits SET blocked_until = NULL');
  assert.equal((await login('right')).status, 200);
  const { rows } = await db.query('SELECT count(*)::int AS n FROM rate_limits');
  assert.equal(rows[0].n, 0, 'success removed the counters');
});

test('the table holds no raw IP addresses, only HMAC tags', async () => {
  process.env.VERCEL = '1';
  await login('wrong', { ip: '203.0.113.7', userId: 12 });
  const { rows } = await db.query('SELECT key FROM rate_limits ORDER BY key');
  assert.equal(rows.length, 2);
  assert.match(rows[0].key, /^login:ip:[0-9a-f]{64}$/);
  assert.equal(rows[1].key, 'login:user:12');
  assert.ok(rows.every((r) => !r.key.includes('203.0.113.7')));
});

test('limits apply per IP and per account', async (t) => {
  t.mock.method(console, 'warn', () => {});
  process.env.VERCEL = '1';
  for (let i = 0; i < 5; i++) await login('wrong', { ip: '198.51.100.1' });
  assert.equal((await login('wrong', { ip: '198.51.100.1' })).status, 429, 'that IP is blocked');
  assert.equal((await login('wrong', { ip: '198.51.100.2' })).status, 401, 'another IP is not');

  for (let i = 0; i < 5; i++) await login('wrong', { ip: `192.0.2.${i + 10}`, userId: 7 });
  assert.equal((await login('right', { ip: '192.0.2.99', userId: 7 })).status, 429, 'guesses spread over IPs still lock the account');
});

test('off Vercel, a forged X-Real-IP header cannot dodge the limit', async (t) => {
  t.mock.method(console, 'warn', () => {});
  for (let i = 0; i < 5; i++) await login('wrong', { ip: `10.0.0.${i}` });
  assert.equal((await login('wrong', { ip: '10.0.0.99' })).status, 429);
  assert.notEqual(clientIp({ get: () => '1.2.3.4', socket: { remoteAddress: '127.0.0.1' } }), '1.2.3.4');
});

test('a block is never logged with the IP or the account', async (t) => {
  const logged = [];
  t.mock.method(console, 'warn', (line) => logged.push(line));
  process.env.VERCEL = '1';
  for (let i = 0; i < 6; i++) await login('wrong', { ip: '203.0.113.50', userId: 33 });
  const entry = logged.map((l) => JSON.parse(l)).find((e) => e.event === 'ratelimit.blocked');
  assert.ok(entry);
  assert.equal(entry.scope, 'login');
  assert.ok(logged.every((l) => !l.includes('203.0.113.50') && !l.includes('user:33')));
});

test('old counters are pruned, active blocks are kept', async () => {
  await recordFailure('login:user:1');
  for (let i = 0; i < 5; i++) await recordFailure('login:user:2');
  await db.exec(`UPDATE rate_limits SET updated_at = now() - interval '2 days' WHERE key = 'login:user:1'`);
  await pruneRateLimits();
  const { rows } = await db.query('SELECT key FROM rate_limits');
  assert.deepEqual(rows.map((r) => r.key), ['login:user:2']);
  assert.ok((await secondsBlocked(['login:user:2'])) > 0);
  await recordSuccess('login:user:2');
  assert.equal(await secondsBlocked(['login:user:2']), 0);
});

test('a scope must be a short plain name', () => {
  for (const bad of ['', 'Login', 'login:ip', 'x'.repeat(21)]) assert.throws(() => rateLimit(bad), /bad scope/);
});
