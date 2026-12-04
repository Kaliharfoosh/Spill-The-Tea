// Tests for the role-gated cup flows (WP 2.2). ASVS-AC-01..04.
// Real app on an in-memory PGlite: never ./.pglite or Neon. Student sessions come from makeUser(),
// because a test can't click through Google sign-in.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestApp, testTotp } from './testApp.js';
import { startSession, SESSION_COOKIE } from './session.js';

let t;
let spiller, otherSpiller, sipper, moderator;

before(async () => {
  t = await startTestApp();
  [spiller, otherSpiller, sipper, moderator] = await Promise.all(
    ['spiller', 'spiller', 'sipper', 'moderator'].map((role) => t.makeUser(role)),
  );
});
after(() => t.stop());

const post = (path, cookie, body = undefined, code = undefined) =>
  t.call(path, { method: 'POST', cookie, body, headers: code ? { 'X-MFA-Code': code } : {} });
const feed = async (cookie) => (await t.call('/api/posts', { cookie })).body;
// Demo cups from seed.js: served, and with no author tag.
const seedCups = async () => (await t.db.query(`SELECT id FROM posts WHERE author_tag IS NULL AND status = 'served' ORDER BY id`)).rows.map((r) => r.id);
const newCup = async (content = 'fresh tea from the cafeteria') => (await post('/api/cups', spiller.cookie, { content })).body.id;

test('cups publish immediately under the assigned handle and only reported cups enter the queue', async () => {
  const id = await newCup('The canteen is switching to oat milk only.');
  const { rows: [{ handle }] } = await t.db.query('SELECT handle FROM users WHERE id = $1', [spiller.id]);
  const published = (await feed()).find((cup) => cup.id === id);
  assert.equal(published.content, 'The canteen is switching to oat milk only.');
  assert.equal(published.authorHandle, handle);
  assert.equal(published.author_tag, undefined);
  assert.equal(published.user_id, undefined);
  assert.equal((await post(`/api/cups/${id}/serve`, moderator.cookie)).status, 404);
  assert.ok(!(await t.call('/api/queue', { cookie: moderator.cookie })).body.some((cup) => cup.id === id));

  assert.equal((await post(`/api/cups/${id}/report`, sipper.cookie)).status, 204);
  const queued = (await t.call('/api/queue', { cookie: moderator.cookie })).body.find((cup) => cup.id === id);
  assert.equal(queued.authorHandle, handle);
  assert.equal(queued.openReports, 1);
  assert.equal(queued.reporter_tag, undefined);

  assert.equal((await post(`/api/cups/${id}/drain`, moderator.cookie)).status, 204);
  assert.ok(!(await feed()).some((cup) => cup.id === id));
  assert.ok(!(await t.call('/api/queue', { cookie: moderator.cookie })).body.some((cup) => cup.id === id));
});

test('published cups are encrypted and the feed omits tampered ciphertext', async () => {
  const content = 'Published encryption test cup';
  const id = await newCup(content);
  const { rows: [{ content_enc }] } = await t.db.query('SELECT content_enc FROM posts WHERE id = $1', [id]);
  assert.match(content_enc, /^v1:/);
  assert.ok(!content_enc.includes(content));
  const served = (await feed()).find((cup) => cup.id === id);
  assert.equal(served.content, content);
  assert.equal(served.content_enc, undefined);

  const parts = content_enc.split(':');
  parts[3] = (parts[3][0] === 'A' ? 'B' : 'A') + parts[3].slice(1);
  await t.db.query('UPDATE posts SET content_enc = $2 WHERE id = $1', [id, parts.join(':')]);
  const response = await t.call('/api/posts');
  assert.equal(response.status, 200);
  assert.ok(response.body.length > 0);
  assert.ok(!response.body.some((cup) => cup.id === id));
});

test('a Spiller sees and deletes only their own cups and cannot rewrite published text', async () => {
  const id = await newCup('first draft');
  const mine = (await t.call('/api/cups/mine', { cookie: spiller.cookie })).body;
  assert.ok(mine.some((c) => c.id === id));
  assert.ok(!(await t.call('/api/cups/mine', { cookie: otherSpiller.cookie })).body.some((c) => c.id === id));

  assert.equal((await t.call(`/api/cups/${id}`, { method: 'PUT', cookie: otherSpiller.cookie, body: { content: 'hijacked' } })).status, 403);
  assert.equal((await t.call(`/api/cups/${id}`, { method: 'DELETE', cookie: otherSpiller.cookie })).status, 403);

  const late = await t.call(`/api/cups/${id}`, { method: 'PUT', cookie: spiller.cookie, body: { content: 'sneaky edit after approval' } });
  assert.equal(late.status, 403, 'published cup text cannot be rewritten');

  assert.equal((await t.call(`/api/cups/${id}`, { method: 'DELETE', cookie: spiller.cookie })).status, 204);
  assert.equal((await t.call(`/api/cups/${id}`, { method: 'DELETE', cookie: spiller.cookie })).status, 404);
});

test('seed cups have no owner, so nobody can edit or delete them', async () => {
  const [seedCup] = await seedCups();
  assert.equal((await t.call(`/api/cups/${seedCup}`, { method: 'DELETE', cookie: spiller.cookie })).status, 403);
});

test('a smuggled status, author or verdict in the body is refused (mass assignment)', async () => {
  for (const extra of [{ status: 'served' }, { author_tag: 'x' }, { authorHandle: 'fake_handle' }, { verdict: 'steeped' }]) {
    assert.equal((await post('/api/cups', spiller.cookie, { content: 'tea', ...extra })).status, 400);
  }
});

test('reactions: one per user per cup, same again takes it back, another kind switches', async () => {
  const [id] = await seedCups();
  const count = async (kind) => (await feed()).find((c) => c.id === id).reactions[kind] ?? 0;
  const hot = await count('hot');

  assert.equal((await post(`/api/cups/${id}/reactions`, sipper.cookie, { kind: 'hot' })).body.myReaction, 'hot');
  assert.equal(await count('hot'), hot + 1);
  assert.equal((await feed(sipper.cookie)).find((c) => c.id === id).myReaction, 'hot');

  await post(`/api/cups/${id}/reactions`, sipper.cookie, { kind: 'cold' });
  assert.equal(await count('hot'), hot);

  assert.equal((await post(`/api/cups/${id}/reactions`, sipper.cookie, { kind: 'cold' })).body.myReaction, null);
  assert.equal((await feed(sipper.cookie)).find((c) => c.id === id).myReaction, null);
});


test('reports: anyone logged in, once per cup, stored as a tag; a Moderator resolves them', async () => {
  const id = await newCup('reportable tea');

  assert.equal((await post(`/api/cups/${id}/report`, sipper.cookie)).status, 204);
  assert.equal((await post(`/api/cups/${id}/report`, sipper.cookie)).status, 204, 'same reply the second time');
  const { rows } = await t.db.query('SELECT reporter_tag FROM reports WHERE post_id = $1', [id]);
  assert.equal(rows.length, 1, 'still one report');
  assert.match(rows[0].reporter_tag, /^[0-9a-f]{64}$/);

  const queued = (await t.call('/api/queue', { cookie: moderator.cookie })).body.find((c) => c.id === id);
  assert.equal(queued.openReports, 1);
  assert.equal((await post(`/api/cups/${id}/reports/resolve`, moderator.cookie)).status, 204);
  assert.ok(!(await t.call('/api/queue', { cookie: moderator.cookie })).body.some((c) => c.id === id));
});


test('each role is refused what it does not have (401 logged out, 403 otherwise)', async () => {
  const id = await newCup('guarded tea');
  const checks = [
    [null, 'POST', '/api/cups', { content: 'x' }, 401],
    [sipper, 'POST', '/api/cups', { content: 'x' }, 403],
    [moderator, 'POST', '/api/cups', { content: 'x' }, 403],
    [sipper, 'GET', '/api/queue', undefined, 403],
    [spiller, 'GET', '/api/queue', undefined, 403],
    [spiller, 'POST', `/api/cups/${id}/drain`, undefined, 403],
    [moderator, 'POST', `/api/cups/${id}/verdict`, { verdict: 'steeped' }, 404],
    [sipper, 'POST', `/api/cups/${id}/reports/resolve`, undefined, 403],
    [sipper, 'GET', '/api/cups/mine', undefined, 403],
    [null, 'POST', `/api/cups/${id}/reactions`, { kind: 'hot' }, 401],
  ];
  for (const [who, method, path, body, expected] of checks) {
    const res = await t.call(path, { method, cookie: who?.cookie, body });
    assert.equal(res.status, expected, `${method} ${path} as ${who ? 'a role' : 'nobody'}`);
  }
});


test('a Moderator can grant a Sipper posting access without changing other roles', async () => {
  await t.db.query('UPDATE users SET last_totp_step = NULL WHERE id = $1', [moderator.id]);
  const target = await t.makeUser('sipper');
  const { rows: [{ handle }] } = await t.db.query('SELECT handle FROM users WHERE id = $1', [target.id]);
  const { rows: [{ handle: staffHandle }] } = await t.db.query('SELECT handle FROM users WHERE id = $1', [moderator.id]);
  const route = '/api/users/grant-posting';
  const cup = { content: 'A post from the new Spiller.' };

  assert.equal((await post('/api/cups', target.cookie, cup)).status, 403);
  assert.equal((await post(route, sipper.cookie, { handle })).status, 403);
  assert.equal((await post(route, moderator.cookie, { handle: staffHandle })).status, 403);
  assert.equal((await post(route, moderator.cookie, { handle, role: 'moderator' })).status, 400);
  assert.equal((await post(route, moderator.cookie, { handle }, testTotp())).status, 204);
  assert.equal((await t.call('/api/me', { cookie: target.cookie })).status, 401);
  const cookie = `${SESSION_COOKIE}=${await startSession(target.id)}`;
  assert.equal((await post('/api/mfa/skip', cookie)).status, 200, 'a new sign-in skips the MFA setup screen');
  assert.equal((await post('/api/cups', cookie, cup)).status, 201);
});

test('a Moderator can suspend a Spiller by handle and still receive their anonymous reports', async () => {
  await t.db.query('UPDATE users SET last_totp_step = NULL WHERE id = $1', [moderator.id]);
  const target = await t.makeUser('spiller');
  const { rows: [{ handle }] } = await t.db.query('SELECT handle FROM users WHERE id = $1', [target.id]);
  const { rows: [{ handle: staffHandle }] } = await t.db.query('SELECT handle FROM users WHERE id = $1', [moderator.id]);
  const route = '/api/users/revoke-posting';
  const { body: { id: reportedCup } } = await post('/api/cups', target.cookie, {
    content: 'Cup submitted under the handle a moderator will suspend',
  });
  await post(`/api/cups/${reportedCup}/report`, otherSpiller.cookie);
  const reportedHandle = (await t.call('/api/queue', { cookie: moderator.cookie })).body
    .find((cup) => cup.id === reportedCup).authorHandle;
  assert.equal(reportedHandle, handle);

  assert.equal((await post(route, target.cookie, { handle })).status, 403);
  assert.equal((await post(route, moderator.cookie, { handle: staffHandle })).status, 403);
  assert.equal((await post(route, moderator.cookie, { handle: reportedHandle }, testTotp())).status, 204);
  assert.equal((await t.call('/api/me', { cookie: target.cookie })).status, 401);
  const cookie = `${SESSION_COOKIE}=${await startSession(target.id)}`;
  assert.equal((await post('/api/mfa/skip', cookie)).status, 200, 'a new sign-in skips the MFA setup screen');
  assert.equal((await t.call('/api/me', { cookie })).body.role, 'sipper');
  assert.equal((await post('/api/cups', cookie, { content: 'Blocked draft' })).status, 403);

  const anotherCup = await newCup('A different cup the Sipper can report');
  assert.equal((await post(`/api/cups/${anotherCup}/report`, cookie)).status, 204);
  const queue = await t.call('/api/queue', { cookie: moderator.cookie });
  const reported = queue.body.find((cup) => cup.id === anotherCup);
  assert.equal(reported.openReports, 1);
  assert.doesNotMatch(JSON.stringify(reported), /reporter|user_?id|author_tag/i);

  const { rows } = await t.db.query('SELECT action, actor_id FROM audit_log WHERE target = $1', [`user:${target.id}`]);
  assert.deepEqual(rows, [{ action: 'role.changed.sipper', actor_id: moderator.id }]);
});
