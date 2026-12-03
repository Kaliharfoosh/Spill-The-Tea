// Tests for the daily clean-up route (WP 2.1). Real app on an in-memory PGlite: never ./.pglite or Neon.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { startTestApp } from './testApp.js';

let t;
const SECRET = randomBytes(24).toString('base64url');
before(async () => {
  process.env.CRON_SECRET = SECRET;
  t = await startTestApp();
});
after(async () => {
  delete process.env.CRON_SECRET;
  await t.stop();
});

test('without the right Bearer secret the route pretends not to exist (404)', async () => {
  assert.equal((await t.call('/api/cron/prune')).status, 404);
  assert.equal((await t.call('/api/cron/prune', { headers: { authorization: 'Bearer wrong' } })).status, 404);
});

test('with the secret it deletes expired sessions and old rate-limit rows, and keeps live ones', async () => {
  const live = await t.makeUser();
  const old = await t.makeUser();
  await t.db.query(`UPDATE sessions SET last_seen_at = now() - interval '2 hours' WHERE user_id = $1`, [old.id]);
  await t.db.query(`INSERT INTO rate_limits (key, failures, updated_at) VALUES ('login:ip:old', 3, now() - interval '2 days')`);

  assert.equal((await t.call('/api/cron/prune', { headers: { authorization: `Bearer ${SECRET}` } })).status, 204);
  const { rows } = await t.db.query('SELECT user_id FROM sessions');
  assert.deepEqual(rows.map((r) => r.user_id), [live.id]);
  const { rows: limits } = await t.db.query(`SELECT count(*)::int AS n FROM rate_limits WHERE key = 'login:ip:old'`);
  assert.equal(limits[0].n, 0);
});
