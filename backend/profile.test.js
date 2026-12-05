// Tests for "About you" and the stats consent (WP 2.1, Law 151/2020).
// Real app on an in-memory PGlite: never ./.pglite or Neon.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestApp } from './testApp.js';

let t;
before(async () => {
  t = await startTestApp();
});
after(() => t.stop());

const thisYear = new Date().getFullYear();
const profile = (cookie, body) => t.call('/api/me/profile', { method: 'POST', cookie, body });
const userRow = async (id) => (await t.db.query('SELECT * FROM users WHERE id = $1', [id])).rows[0];

test('until "About you" is done, a new student can do nothing else (403)', async () => {
  const u = await t.makeUser('spiller', { profile: false });
  const res = await t.call('/api/cups', { method: 'POST', cookie: u.cookie, body: { content: 'too early' } });
  assert.equal(res.status, 403);
});

test('birth year only (no stats): sealed for the offline account key, no stats fields, then the account works', async () => {
  const u = await t.makeUser('sipper', { profile: false });
  assert.equal((await profile(u.cookie, { birthYear: thisYear - 20, statsConsent: false })).status, 204);
  const row = await userRow(u.id);
  assert.equal(t.openAccount(u.id, 'birth_year', row.birth_year_enc), String(thisYear - 20));
  assert.equal(JSON.parse(row.birth_year_enc).suite, 'MLKEM768-HKDFSHA384-A256GCM', 'an ML-KEM envelope, not DATA_KEY ciphertext');
  assert.equal(row.stats_consent, false);
  assert.equal(row.faculty_enc, null);
  assert.equal((await t.call('/api/me', { cookie: u.cookie })).body.needsProfile, false);
  assert.equal((await profile(u.cookie, { birthYear: 1990, statsConsent: false })).status, 403, 'only once');
});

test('with consent: faculty, year and gender are required and sealed for the offline key, with a consent date', async () => {
  const u = await t.makeUser('sipper', { profile: false });
  const body = { birthYear: thisYear - 19, statsConsent: true, faculty: 'pharmacy', studyYear: 'y2', gender: 'female' };
  assert.equal((await profile(u.cookie, body)).status, 204);
  const row = await userRow(u.id);
  assert.equal(row.stats_consent, true);
  assert.ok(row.stats_consent_at);
  assert.equal(t.openAccount(u.id, 'faculty', row.faculty_enc), 'pharmacy');
  assert.equal(t.openAccount(u.id, 'gender', row.gender_enc), 'female');
  assert.equal(t.openAccount(u.id, 'study_year', row.study_year_enc), 'y2');
  assert.ok(!JSON.stringify(row).includes('pharmacy'), 'never stored as plain text');
});

test('stats fields without consent, or consent without all three, are refused (400)', async () => {
  const u = await t.makeUser('sipper', { profile: false });
  assert.equal((await profile(u.cookie, { birthYear: 2000, statsConsent: false, faculty: 'law' })).status, 400);
  assert.equal((await profile(u.cookie, { birthYear: 2000, statsConsent: true, faculty: 'law' })).status, 400);
  assert.equal((await profile(u.cookie, { birthYear: 2000, statsConsent: false, role: 'admin' })).status, 400);
});

test('under 18: refused, and the new account and its session are deleted', async () => {
  const u = await t.makeUser('sipper', { profile: false });
  const res = await profile(u.cookie, { birthYear: thisYear - 16, statsConsent: false });
  assert.equal(res.status, 403);
  assert.match(res.body.error, /18/);
  assert.equal(await userRow(u.id), undefined);
  assert.equal((await t.call('/api/me', { cookie: u.cookie })).status, 401);
});

test('withdrawing consent erases faculty, year and gender; opting in later works too', async () => {
  const u = await t.makeUser('sipper', { profile: false });
  await profile(u.cookie, { birthYear: 2001, statsConsent: true, faculty: 'law', studyYear: 'y3', gender: 'male' });
  const out = await t.call('/api/me/stats', { method: 'PUT', cookie: u.cookie, body: { statsConsent: false } });
  assert.equal(out.status, 204);
  let row = await userRow(u.id);
  assert.deepEqual([row.stats_consent, row.stats_consent_at, row.faculty_enc, row.study_year_enc, row.gender_enc], [false, null, null, null, null]);

  const back = { statsConsent: true, faculty: 'engineering', studyYear: 'y1', gender: 'prefer-not-to-say' };
  assert.equal((await t.call('/api/me/stats', { method: 'PUT', cookie: u.cookie, body: back })).status, 204);
  row = await userRow(u.id);
  assert.equal(t.openAccount(u.id, 'study_year', row.study_year_enc), 'y1');
});
