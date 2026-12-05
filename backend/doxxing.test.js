// Tests for the doxxing guard (backend/doxxing.js): personal details in a cup are refused before
// anything is stored, ordinary gossip still posts, and neither the reply nor the log repeats the detail.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startTestApp } from './testApp.js';
import { findPersonalData } from './doxxing.js';

// ---------- what counts as personal data ----------

test('phone numbers are caught however they are written', () => {
  for (const text of [
    'call him on 01012345678',
    'رقمه ٠١٠١٢٣٤٥٦٧٨', // Arabic-Indic digits
    'her number is 010 1234 5678',
    'whatsapp +20 10 1234 5678',
    '(011) 2345-6789',
    'office 0223456789', // Cairo landline
    'uk number +44 7700 900123',
  ]) {
    assert.deepEqual(findPersonalData(text), ['phone number'], text);
  }
});

test('emails, national IDs, student IDs, handles and profile links are caught', () => {
  assert.deepEqual(findPersonalData('mail sara.ali@bue.edu.eg'), ['email address']);
  assert.deepEqual(findPersonalData('her ID is 29801011234567'), ['national ID number']);
  assert.deepEqual(findPersonalData('his student number 242675'), ['student ID']);
  assert.deepEqual(findPersonalData('follow @sara_ali99'), ['social media handle']);
  assert.deepEqual(findPersonalData('see instagram.com/sara.ali'), ['social media profile link']);
  assert.deepEqual(findPersonalData('x@y.com and 01112223344'), ['phone number', 'email address']);
});

test('ordinary gossip with numbers is not refused', () => {
  for (const text of [
    'I hate my major',
    'class in room 204 at 10:30',
    'the ticket cost 150,000 EGP in 2026',
    'Week 12, 5.12.2026',
    'ana fe sana 4 w 3andi 3 exams',
    '@10 people came to the party',
    'Sara at gmail dot com', // written out in words: a known limit, left to reports and Moderators
  ]) {
    assert.deepEqual(findPersonalData(text), [], text);
  }
});

test('the check gives the same answer every time (no leftover regex state)', () => {
  assert.deepEqual(findPersonalData('a@b.com'), ['email address']);
  assert.deepEqual(findPersonalData('a@b.com'), ['email address']);
  assert.deepEqual(findPersonalData(undefined), []);
});

// ---------- on the real app ----------

let t;
let spiller;
before(async () => {
  t = await startTestApp();
  spiller = await t.makeUser('spiller');
});
after(() => t.stop());

const count = async () => (await t.db.query('SELECT count(*)::int AS n FROM posts')).rows[0].n;
const postCup = (content) => t.call('/api/cups', { method: 'POST', cookie: spiller.cookie, body: { content } });

test('DONE WHEN: a cup with a phone number gets 400, is not stored, and the reply names only the kind', async () => {
  const before = await count();
  const warnings = [];
  const realWarn = console.warn;
  console.warn = (line) => warnings.push(String(line));
  let res;
  try {
    res = await postCup('Omar from year 3 owes me money, call him 010 9876 5432');
  } finally {
    console.warn = realWarn;
  }
  assert.equal(res.status, 400);
  assert.match(res.body.error, /phone number/);
  assert.ok(!JSON.stringify(res.body).includes('9876'), 'the number is never echoed');
  assert.deepEqual(Object.keys(res.body).sort(), ['error', 'requestId']);
  assert.equal(await count(), before, 'nothing stored');

  const logged = warnings.find((line) => line.includes('cup.personal-data-blocked'));
  assert.ok(logged, 'the refusal is logged');
  assert.ok(!logged.includes('9876') && !logged.includes('Omar'), 'the log never holds the cup text');
  assert.match(logged, /"kinds":\["phone number"\]/);
});

test('an email and a handle in one cup are both named', async () => {
  const res = await postCup('dm @sara_ali99 or write to sara@bue.edu.eg');
  assert.equal(res.status, 400);
  assert.match(res.body.error, /an email address and a social media handle/);
});

test('an ordinary cup still posts', async () => {
  const res = await postCup('The library wifi is down again in room 204');
  assert.equal(res.status, 201);
});
