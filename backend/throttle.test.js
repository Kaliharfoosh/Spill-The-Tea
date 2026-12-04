// Tests for the write throttle (ASVS-API-03): limits on how much one account can post, report and
// react, even when every request succeeds. Limits are in THROTTLES (backend/rateLimit.js).
// Real app on an in-memory PGlite (backend/testApp.js): never ./.pglite or Neon.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestApp } from './testApp.js';
import { THROTTLES } from './rateLimit.js';

let t;
let cupId; // a served demo cup from the seed

before(async () => {
  t = await startTestApp();
  cupId = (await t.call('/api/posts')).body[0].id;
});
after(() => t.stop());

const post = (path, cookie, body) => t.call(path, { method: 'POST', cookie, body });
const newCup = (cookie, n) => post('/api/cups', cookie, { content: `throttle test cup number ${n}` });

test('DEMO: a Spiller can post 10 cups an hour; the 11th gets 429 with Retry-After, and is not saved', async () => {
  const { max } = THROTTLES['cups-create'];
  const spiller = await t.makeUser('spiller');
  for (let n = 1; n <= max; n += 1) assert.equal((await newCup(spiller.cookie, n)).status, 201, `cup ${n}`);

  const before11 = (await t.db.query('SELECT count(*)::int AS n FROM posts')).rows[0].n;
  const blocked = await newCup(spiller.cookie, max + 1);
  assert.equal(blocked.status, 429);
  assert.deepEqual(Object.keys(blocked.body).sort(), ['error', 'requestId']);
  const wait = Number(blocked.headers.get('retry-after'));
  assert.ok(wait > 0 && wait <= 3600, `Retry-After ${wait}`);
  assert.equal((await t.db.query('SELECT count(*)::int AS n FROM posts')).rows[0].n, before11, 'nothing saved');

  // Another Spiller has their own budget.
  const other = await t.makeUser('spiller');
  assert.equal((await newCup(other.cookie, 1)).status, 201);
});

test('the window ends: an hour later the same Spiller can post again', async () => {
  const spiller = await t.makeUser('spiller');
  for (let n = 1; n <= THROTTLES['cups-create'].max; n += 1) await newCup(spiller.cookie, n);
  assert.equal((await newCup(spiller.cookie, 99)).status, 429);

  await t.db.query(`UPDATE rate_limits SET updated_at = now() - interval '61 minutes'`);
  assert.equal((await newCup(spiller.cookie, 100)).status, 201);
});

test('reports are limited per account, and reactions and witness taps share one budget', async () => {
  const sipper = await t.makeUser('sipper');
  for (let n = 0; n < THROTTLES['cups-report'].max; n += 1) {
    assert.equal((await post(`/api/cups/${cupId}/report`, sipper.cookie)).status, 204);
  }
  assert.equal((await post(`/api/cups/${cupId}/report`, sipper.cookie)).status, 429);

  const reader = await t.makeUser('sipper');
  const { max } = THROTTLES['cups-react'];
  for (let n = 0; n < max - 1; n += 1) {
    assert.equal((await post(`/api/cups/${cupId}/reactions`, reader.cookie, { kind: 'hot' })).status, 200);
  }
  assert.equal((await post(`/api/cups/${cupId}/witness`, reader.cookie)).status, 200, 'the last one in budget');
  assert.equal((await post(`/api/cups/${cupId}/witness`, reader.cookie)).status, 429);
  assert.equal((await post(`/api/cups/${cupId}/reactions`, reader.cookie, { kind: 'cold' })).status, 429);
});

test('someone without the right is refused before anything is counted (401 / 403, never 429)', async () => {
  const rowsBefore = (await t.db.query('SELECT count(*)::int AS n FROM rate_limits')).rows[0].n;
  const sipper = await t.makeUser('sipper'); // may not post cups
  for (let n = 0; n < 15; n += 1) assert.equal((await newCup(sipper.cookie, n)).status, 403);
  assert.equal((await newCup(undefined, 1)).status, 401);
  assert.equal((await t.db.query('SELECT count(*)::int AS n FROM rate_limits')).rows[0].n, rowsBefore);
});

test('privacy: throttle rows hold an HMAC tag, never a user id or handle', async () => {
  const spiller = await t.makeUser('spiller');
  await newCup(spiller.cookie, 1);
  const { rows } = await t.db.query(`SELECT key FROM rate_limits WHERE key !~ ':'`);
  assert.ok(rows.length > 0);
  for (const { key } of rows) assert.match(key, /^[0-9a-f]{64}$/);
});
