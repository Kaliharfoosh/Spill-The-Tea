// Cup retention (backend/retention.js): cups older than 3 days are deleted by the daily cron, except
// cups with an open report. Real app on an in-memory PGlite: never ./.pglite or Neon.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { startTestApp } from './testApp.js';
import { pruneCups, CUP_RETENTION_DAYS } from './retention.js';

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

let n = 0;
// A served cup posted `hoursAgo` hours ago. Inserted directly with its time, because the posts_guard
// trigger never lets a cup's time be changed afterwards.
async function cup(hoursAgo, { status = 'served' } = {}) {
  n += 1;
  const { rows: [row] } = await t.db.query(
    `INSERT INTO posts (content_enc, author_tag, author_handle, status, created_at)
     VALUES ('not-read-in-this-test', $1, $2, 'served', now() - make_interval(hours => $3)) RETURNING id`,
    [`retention-tag-${n}`, `retention_${n}`, hoursAgo],
  );
  if (status === 'drained') await t.db.query(`UPDATE posts SET status = 'drained' WHERE id = $1`, [row.id]);
  return row.id;
}
const exists = async (id) => (await t.db.query('SELECT 1 FROM posts WHERE id = $1', [id])).rows.length === 1;
const count = async (table, id) =>
  (await t.db.query(`SELECT count(*)::int AS n FROM ${table} WHERE post_id = $1`, [id])).rows[0].n;

test('retention is 3 days', () => assert.equal(CUP_RETENTION_DAYS, 3));

test('the cron deletes a cup older than 3 days with its reactions and marks, and keeps newer cups', async () => {
  const old = await cup(4 * 24);
  const recent = await cup(24);
  await t.db.query(`INSERT INTO reactions (post_id, kind, count) VALUES ($1, 'hot', 5)`, [old]);
  await t.db.query(`INSERT INTO reaction_marks (reaction_tag, post_id, kind) VALUES ('retention-mark', $1, 'hot')`, [old]);
  await t.db.query(`INSERT INTO reports (post_id, reporter_tag, resolved) VALUES ($1, 'retention-done', true)`, [old]);
  await t.db.query(`INSERT INTO witness_marks (witness_tag, post_id) VALUES ('retention-saw', $1)`, [old]);
  const { rows: [{ n: seedCups }] } = await t.db.query(`SELECT count(*)::int AS n FROM posts WHERE author_tag IS NULL`);

  const res = await t.call('/api/cron/prune', { headers: { authorization: `Bearer ${SECRET}` } });
  assert.equal(res.status, 204);

  assert.equal(await exists(old), false);
  assert.equal(await count('reactions', old), 0);
  assert.equal(await count('reaction_marks', old), 0);
  assert.equal(await count('reports', old), 0); // a resolved report doesn't keep a cup
  assert.equal(await count('witness_marks', old), 0);
  assert.equal(await exists(recent), true);
  // The demo cups are at most 52 hours old, so they stay.
  const { rows: [{ n: seedAfter }] } = await t.db.query(`SELECT count(*)::int AS n FROM posts WHERE author_tag IS NULL`);
  assert.equal(seedAfter, seedCups);
});

test('a cup just under 3 days old stays', async () => {
  const almost = await cup(3 * 24 - 2);
  await pruneCups();
  assert.equal(await exists(almost), true);
});

test('a drained cup is deleted after 3 days too', async () => {
  const drained = await cup(5 * 24, { status: 'drained' });
  await pruneCups();
  assert.equal(await exists(drained), false);
});

test('an old cup with an open report stays until the report is dealt with', async () => {
  const reported = await cup(6 * 24);
  await t.db.query(`INSERT INTO reports (post_id, reporter_tag) VALUES ($1, 'retention-open')`, [reported]);

  await pruneCups();
  assert.equal(await exists(reported), true); // the Moderator still needs it

  await t.db.query('UPDATE reports SET resolved = true WHERE post_id = $1', [reported]);
  assert.equal(await pruneCups(), 1);
  assert.equal(await exists(reported), false);
});
