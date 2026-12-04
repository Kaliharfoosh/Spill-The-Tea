// Tests for the per-viewer "reportedByMe" flag on the feed (backend/routes/feed.js). Rule 8, ASVS-AC-02.
// The flag answers only "did YOU report this cup?" by recomputing the viewer's reporter tag. It must be
// false for everyone else and must never carry who reported or how many reports a cup has.
// Real app on an in-memory PGlite (backend/testApp.js): never ./.pglite or Neon.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestApp } from './testApp.js';

let t;
let spiller, reporter, otherSipper, moderator;
let cupId;

before(async () => {
  t = await startTestApp();
  [spiller, reporter, otherSipper, moderator] = await Promise.all(
    ['spiller', 'sipper', 'sipper', 'moderator'].map((role) => t.makeUser(role)),
  );
  cupId = (await t.call('/api/cups', { method: 'POST', cookie: spiller.cookie, body: { content: 'report me maybe' } })).body.id;
});
after(() => t.stop());

const report = (user) => t.call(`/api/cups/${cupId}/report`, { method: 'POST', cookie: user.cookie });
const feedCup = async (user) => (await t.call('/api/posts', { cookie: user?.cookie })).body.find((c) => c.id === cupId);

test('before anyone reports, the cup is not reported for anyone', async () => {
  assert.equal((await feedCup(reporter)).reportedByMe, false);
  assert.equal((await feedCup()).reportedByMe, false, 'logged out');
});

test('after reporting, the reporter sees reportedByMe and nobody else does', async () => {
  assert.equal((await report(reporter)).status, 204);
  assert.equal((await feedCup(reporter)).reportedByMe, true);
  assert.equal((await feedCup(otherSipper)).reportedByMe, false, 'another user');
  assert.equal((await feedCup(spiller)).reportedByMe, false, 'the author');
  assert.equal((await feedCup(moderator)).reportedByMe, false, 'a moderator');
  assert.equal((await feedCup()).reportedByMe, false, 'logged out');
});

test('reporting twice is still idempotent and the flag stays true', async () => {
  assert.equal((await report(reporter)).status, 204);
  const { rows } = await t.db.query('SELECT count(*)::int AS n FROM reports WHERE post_id = $1', [cupId]);
  assert.equal(rows[0].n, 1);
  assert.equal((await feedCup(reporter)).reportedByMe, true);
});

test('the flag stays after a Moderator resolves the reports (you still cannot report it again)', async () => {
  assert.equal((await t.call(`/api/cups/${cupId}/reports/resolve`, { method: 'POST', cookie: moderator.cookie })).status, 204);
  assert.equal((await feedCup(reporter)).reportedByMe, true);
  assert.equal((await feedCup(otherSipper)).reportedByMe, false);
});

test('the feed never leaks the reporter, a report count, or any tag', async () => {
  await report(otherSipper); // two reporters now
  for (const viewer of [reporter, otherSipper, spiller, moderator, undefined]) {
    const cup = await feedCup(viewer);
    assert.equal(typeof cup.reportedByMe, 'boolean');
    assert.doesNotMatch(JSON.stringify(cup), /reporter|reports|_tag|user_?id|[0-9a-f]{64}/i);
  }
});
