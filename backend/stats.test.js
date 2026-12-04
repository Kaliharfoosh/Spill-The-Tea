// Tests for Campus stats (WP 4.2): the loader refuses anything that isn't k-anonymous, and the page's
// API shows only generalised groups. Real app on an in-memory PGlite (backend/testApp.js).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestApp, TEST_TOTP_SECRET } from './testApp.js';
import { encrypt } from './crypto.js';
import { hashToken, startSession, SESSION_COOKIE } from './session.js';
import { parseStatsCsv, checkK, aggregate, homogeneousGroups, loadStats, StatsFileError } from './stats.js';

const HEADER = 'age,faculty,year,gender,role';
const row = (age, faculty, year, gender, role) => [age, faculty, year, gender, role].join(',');
const csv = (...rows) => [HEADER, ...rows].join('\n');
const times = (n, line) => Array.from({ length: n }, () => line);

// Two groups of 5: one all Spillers (homogeneous), one mixed.
const GOOD = csv(
  ...times(5, row('18-20', 'engineering', 'Y1-2', 'female', 'spiller')),
  ...times(3, row('21-23', 'Other', 'Y3-4', 'male', 'spiller')),
  ...times(2, row('21-23', 'Other', 'Y3-4', 'male', 'sipper')),
);

let t;
before(async () => { t = await startTestApp(); });
after(() => t.stop());

const count = async () => (await t.db.query('SELECT coalesce(sum(students), 0)::int AS n FROM campus_stats')).rows[0].n;

// ---------- the file checks ----------

test('a good anonymised file parses, and its k and groups are counted', () => {
  const rows = parseStatsCsv(GOOD);
  assert.equal(rows.length, 10);
  assert.deepEqual(checkK(rows, 5), { rows: 10, groups: 2, k: 5, groupsUnderK: 0 });
  assert.equal(homogeneousGroups(rows), 1);
  assert.deepEqual(
    aggregate(rows).map((g) => `${g.role}:${g.students}`).sort(),
    ['sipper:2', 'spiller:3', 'spiller:5'],
  );
});

test('wrong or extra columns are refused (an extra column could be an email or an id)', () => {
  assert.throws(() => parseStatsCsv('age,faculty,year,gender,role,email\n18-20,law,Y1-2,male,sipper,a@b.c'), StatsFileError);
  assert.throws(() => parseStatsCsv('age,faculty,year,gender\n18-20,law,Y1-2,male'), StatsFileError);
  assert.throws(() => parseStatsCsv(''), StatsFileError);
});

test('values that are not generalised are refused: the anonymiser did not run', () => {
  for (const bad of [
    row('19', 'law', 'Y1-2', 'male', 'sipper'), // raw age
    row('18-20', 'law', 'y3', 'male', 'sipper'), // raw year
    row('18-20', 'someone@bue.edu.eg', 'Y1-2', 'male', 'sipper'), // an email where a category should be
    row('18-20', 'law', 'Y1-2', '12345', 'sipper'), // a number where a category should be
    row('18-20', 'law', 'Y1-2', 'male', 'admin'), // Admins are never exported
    '18-20,law,Y1-2,male', // short line
  ]) {
    assert.throws(() => parseStatsCsv(csv(bad)), StatsFileError, bad);
  }
});

test('an error names the line, never the value', () => {
  try {
    parseStatsCsv(csv(row('18-20', 'secret@value.com', 'Y1-2', 'male', 'sipper')));
    assert.fail('should throw');
  } catch (e) {
    assert.match(e.message, /line 2/);
    assert.ok(!e.message.includes('secret@value.com'));
  }
});

// ---------- loading ----------

test('DONE WHEN: a file with a group under k is refused and nothing is loaded', async () => {
  const underK = csv(...times(5, row('18-20', 'law', 'Y1-2', 'male', 'sipper')), row('24+', 'law', 'Y5+', 'female', 'sipper'));
  await assert.rejects(loadStats(underK, { k: 5, db: t.db }), StatsFileError);
  assert.equal(await count(), 0);
});

test('k below 2 is refused', async () => {
  await assert.rejects(loadStats(GOOD, { k: 1, db: t.db }), StatsFileError);
});

test('a good file replaces the table in one go; a later bad file leaves the old rows alone', async () => {
  const r = await loadStats(GOOD, { k: 5, db: t.db });
  assert.equal(r.k, 5);
  assert.equal(r.rowsLoaded, 3);
  assert.equal(await count(), 10);

  await assert.rejects(loadStats(csv(row('19', 'law', 'Y1-2', 'male', 'sipper')), { k: 5, db: t.db }));
  assert.equal(await count(), 10, 'old stats still there');

  await loadStats(csv(...times(6, row('24+', 'law', 'Y5+', 'female', 'witness'))), { k: 5, db: t.db });
  assert.equal(await count(), 6, 'replaced, not added to');
  await loadStats(GOOD, { k: 5, db: t.db });
});

// ---------- the API ----------

test('GET /api/stats allows only Admins and Moderators with MFA', async () => {
  assert.equal((await t.call('/api/stats')).status, 401);
  for (const role of ['sipper', 'spiller', 'witness', 'verifier']) {
    const { cookie } = await t.makeUser(role);
    assert.equal((await t.call('/api/stats', { cookie })).status, 403, role);
  }

  const moderator = await t.makeUser('moderator', { mfa: false });
  assert.equal((await t.call('/api/stats', { cookie: moderator.cookie })).status, 403);

  const { rows: [admin] } = await t.db.query(
    `INSERT INTO users (handle, role, password_hash, totp_secret_enc, mfa_enabled)
     VALUES ('stats_admin', 'admin', 'not-a-real-bcrypt-hash', $1, true) RETURNING id`,
    [encrypt(TEST_TOTP_SECRET)],
  );
  const token = await startSession(admin.id);
  const cookie = `${SESSION_COOKIE}=${token}`;
  assert.equal((await t.call('/api/stats', { cookie })).status, 403);

  await t.db.query('UPDATE sessions SET mfa_at = now() WHERE token_hash = $1', [hashToken(token)]);
  assert.equal((await t.call('/api/stats', { cookie })).status, 200);
});

test('GET /api/stats gives generalised groups with their role mix', async () => {
  const user = await t.makeUser('moderator');
  const res = await t.call('/api/stats', { cookie: user.cookie });
  assert.equal(res.status, 200);
  assert.equal(res.body.k, 5);
  assert.equal(res.body.students, 10);
  const mixed = res.body.groups.find((g) => g.faculty === 'Other');
  assert.deepEqual(mixed, { age: '21-23', faculty: 'Other', year: 'Y3-4', gender: 'male', students: 5, roles: { sipper: 2, spiller: 3 } });
  assert.ok(res.body.groups.every((g) => g.students >= 5));
  assert.ok(!JSON.stringify(res.body).match(/user_?id|email|birth/i));
});

test('a group under k that reached the table some other way is still not shown', async () => {
  await t.db.query(`INSERT INTO campus_stats VALUES ('24+', 'law', 'Y5+', 'male', 'moderator', 1)`);
  const user = await t.makeUser('moderator');
  const res = await t.call('/api/stats', { cookie: user.cookie });
  assert.ok(!res.body.groups.some((g) => g.age === '24+' && g.gender === 'male'));
  assert.equal(res.body.students, 10);
});

test('unexpected query fields are refused', async () => {
  const user = await t.makeUser('moderator');
  assert.equal((await t.call('/api/stats?raw=1', { cookie: user.cookie })).status, 400);
});
