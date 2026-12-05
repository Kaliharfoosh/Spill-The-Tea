// Unit tests for the crypto module (WP 1.4). Run with: npm test
// Test keys are made fresh on every run, so no key is ever written in the repo.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { encrypt, decrypt, authorTag, reporterTag, reactionTag, blindIndex, ipTag, googleSubTag, safeEqual, currentKeyVersion } from './crypto.js';

const newKey = () => randomBytes(32).toString('base64');
const KEY = newKey();
const PEPPER = newKey();

beforeEach(() => {
  process.env.DATA_KEY = KEY;
  process.env.PEPPER = PEPPER;
  delete process.env.DATA_KEY_VERSION; // rotation settings (WP 5.2) start unset in every test
  delete process.env.DATA_KEY_PREVIOUS;
});

// ---------- encrypt / decrypt ----------

test('encrypt then decrypt gives back the original text', () => {
  const samples = ['hello', '', 'student@bue.edu.eg', 'شاي ساخن جدا ☕🫖🧊', 'line one\nline two', 'x'.repeat(10_000)];
  for (const text of samples) assert.equal(decrypt(encrypt(text)), text);
});

test('output has the v1:iv:tag:ciphertext format with a 12-byte IV and 16-byte tag', () => {
  const parts = encrypt('format check').split(':');
  assert.equal(parts.length, 4);
  assert.equal(parts[0], 'v1');
  assert.equal(Buffer.from(parts[1], 'base64').length, 12);
  assert.equal(Buffer.from(parts[2], 'base64').length, 16);
  assert.doesNotMatch(encrypt('format check'), /format check/);
});

test('encrypting the same text twice gives different output (random IV)', () => {
  const a = encrypt('same tea');
  const b = encrypt('same tea');
  assert.notEqual(a, b);
  assert.notEqual(a.split(':')[1], b.split(':')[1]);
  assert.equal(decrypt(a), decrypt(b));
});

test('changing any single character of the payload makes decrypt throw', () => {
  const payload = encrypt('do not touch this cup');
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  // every character after "v1:" (IV, tag and ciphertext), except the ":" separators
  for (let i = 3; i < payload.length; i++) {
    if (payload[i] === ':' || payload[i] === '=') continue;
    const swap = alphabet[(alphabet.indexOf(payload[i]) + 1) % alphabet.length];
    const tampered = payload.slice(0, i) + swap + payload.slice(i + 1);
    assert.throws(() => decrypt(tampered), /Decryption failed/, `position ${i} was not detected`);
  }
});

test('swapping in another ciphertext, IV or tag makes decrypt throw', () => {
  const [v, iv, tag, ct] = encrypt('first').split(':');
  const [, iv2, tag2, ct2] = encrypt('other').split(':');
  for (const mixed of [[v, iv2, tag, ct], [v, iv, tag2, ct], [v, iv, tag, ct2]]) {
    assert.throws(() => decrypt(mixed.join(':')), /Decryption failed/);
  }
});

test('decrypting with a different DATA_KEY throws', () => {
  const payload = encrypt('secret');
  process.env.DATA_KEY = newKey();
  assert.throws(() => decrypt(payload), /Decryption failed/);
});

test('malformed payloads throw the same generic error', () => {
  const good = encrypt('x');
  const [, iv, tag, ct] = good.split(':');
  const bad = [
    'not encrypted', '', 'v1:abc', `v2:${iv}:${tag}:${ct}`, `${good}:extra`,
    `v1:${iv}:${Buffer.alloc(8).toString('base64')}:${ct}`, // short tag
    `v1:${Buffer.alloc(16).toString('base64')}:${tag}:${ct}`, // wrong IV length
    null, undefined, 42,
  ];
  for (const payload of bad) assert.throws(() => decrypt(payload), /^Error: Decryption failed/);
});

test('the decrypt error never contains the payload', () => {
  const payload = encrypt('private');
  try {
    decrypt(payload.slice(0, -2) + 'AA');
    assert.fail('should have thrown');
  } catch (err) {
    assert.ok(!err.message.includes(payload.split(':')[3]));
  }
});

test('encrypt only takes strings', () => {
  for (const value of [undefined, null, 42, { a: 1 }, Buffer.from('x')]) {
    assert.throws(() => encrypt(value), TypeError);
  }
});

// ---------- keys ----------

test('a missing, short or non-base64 key throws a clear error without printing the key', () => {
  delete process.env.DATA_KEY;
  assert.throws(() => encrypt('x'), /DATA_KEY is not set/);

  process.env.DATA_KEY = randomBytes(16).toString('base64');
  assert.throws(() => encrypt('x'), /DATA_KEY must be 32 bytes/);

  process.env.DATA_KEY = 'this is not base64!!';
  assert.throws(() => encrypt('x'), (err) => /DATA_KEY must be base64/.test(err.message) && !err.message.includes('this is not'));

  process.env.DATA_KEY = KEY;
  delete process.env.PEPPER;
  assert.throws(() => authorTag(1, 2), /PEPPER is not set/);
  assert.throws(() => encrypt('x'), /PEPPER is not set/);
});

test('DATA_KEY and PEPPER must be different', () => {
  process.env.PEPPER = KEY;
  assert.throws(() => encrypt('x'), /must be different/);
});

// ---------- tags ----------

test('authorTag is the same for the same inputs and differs for another user or post', () => {
  const tag = authorTag(7, 42);
  assert.match(tag, /^[0-9a-f]{64}$/);
  assert.equal(authorTag(7, 42), tag);
  assert.equal(authorTag('7', '42'), tag); // ids from a URL arrive as text
  assert.notEqual(authorTag(8, 42), tag);
  assert.notEqual(authorTag(7, 43), tag);
  assert.notEqual(authorTag(42, 7), tag);
});

test('a different PEPPER gives a different tag', () => {
  const tag = authorTag(7, 42);
  process.env.PEPPER = newKey();
  assert.notEqual(authorTag(7, 42), tag);
});

test('author, report and reaction tags never collide for the same user and cup', () => {
  const tags = new Set([authorTag(7, 42), reporterTag(7, 42), reactionTag(7, 42), blindIndex('7')]);
  assert.equal(tags.size, 4);
  assert.equal(reporterTag(7, 42), reporterTag(7, 42));
  assert.equal(reactionTag(7, 42), reactionTag(7, 42));
});

test('ipTag hides the address, is stable per IP, and is separate from the other tags', () => {
  const tag = ipTag('203.0.113.7');
  assert.match(tag, /^[0-9a-f]{64}$/);
  // Not the address itself in another form: not its hex, and not an unkeyed SHA-256 (which anyone
  // could recompute for every IPv4 address). (The old check looked for the digits "203"/"113" in
  // the hex and failed by chance in about 1 run in 16.)
  assert.ok(!tag.includes(Buffer.from('203.0.113.7').toString('hex')));
  assert.notEqual(tag, createHash('sha256').update('203.0.113.7').digest('hex'));
  assert.equal(ipTag(' 203.0.113.7 '), tag, 'same IP, same tag');
  assert.notEqual(ipTag('203.0.113.8'), tag);
  assert.notEqual(ipTag('7'), blindIndex('7'), 'its own prefix');
  for (const bad of ['', '   ', null, undefined, 7]) assert.throws(() => ipTag(bad), TypeError);
});

test('a tag is not a plain SHA-256 of the ids, so it cannot be guessed without PEPPER', () => {
  const plain = createHash('sha256').update('author:7:42').digest('hex');
  assert.notEqual(authorTag(7, 42), plain);
});

test('tags only accept positive integer ids, so "1:2" + "3" cannot fake "1" + "2:3"', () => {
  for (const bad of ['1:2', '1 ', '-1', 0, -1, 1.5, '01', 'abc', '', null, undefined, NaN, 2 ** 60]) {
    assert.throws(() => authorTag(bad, 3), TypeError, `userId ${String(bad)} was accepted`);
    assert.throws(() => reporterTag(3, bad), TypeError);
    assert.throws(() => reactionTag(3, bad), TypeError);
  }
});

test('blindIndex ignores case and surrounding spaces, and differs for different emails', () => {
  const index = blindIndex('Student@BUE.edu.eg');
  assert.match(index, /^[0-9a-f]{64}$/);
  assert.equal(blindIndex('  student@bue.edu.eg '), index);
  assert.notEqual(blindIndex('other@bue.edu.eg'), index);
  assert.ok(!index.includes('student'));
  for (const bad of ['', '   ', null, 42]) assert.throws(() => blindIndex(bad), TypeError);
});

// ---------- safeEqual ----------

test('safeEqual compares tags correctly', () => {
  const tag = authorTag(1, 1);
  assert.equal(safeEqual(tag, authorTag(1, 1)), true);
  assert.equal(safeEqual(tag, authorTag(1, 2)), false);
  assert.equal(safeEqual(tag, tag.slice(0, -1)), false); // different length
  assert.equal(safeEqual(tag, undefined), false);
  assert.equal(safeEqual(null, tag), false);
  assert.equal(safeEqual('', ''), true);
});

test('googleSubTag hides the Google account id, is stable, and is separate from the other tags', () => {
  const tag = googleSubTag('109876543210987654321');
  assert.match(tag, /^[0-9a-f]{64}$/);
  assert.doesNotMatch(tag, /1098765/);
  assert.equal(googleSubTag('109876543210987654321'), tag);
  assert.notEqual(googleSubTag('7'), ipTag('7'));
  assert.notEqual(googleSubTag('7'), blindIndex('7'));
  for (const bad of ['', '  ', null, 7]) assert.throws(() => googleSubTag(bad), TypeError);
});

// ---------- key versions, for rotation (WP 5.2) ----------

test('new values carry the version of DATA_KEY; v1 when DATA_KEY_VERSION is not set', () => {
  delete process.env.DATA_KEY_VERSION;
  assert.equal(currentKeyVersion(), 'v1');
  process.env.DATA_KEY_VERSION = '2';
  assert.equal(currentKeyVersion(), 'v2');
  assert.match(encrypt('x'), /^v2:/);
  delete process.env.DATA_KEY_VERSION;
});

test('during a rotation, the previous key reads the previous version only', () => {
  const oldValue = encrypt('written with the old key'); // v1, old key
  const oldKey = process.env.DATA_KEY;
  process.env.DATA_KEY = newKey();
  process.env.DATA_KEY_VERSION = '2';

  assert.throws(() => decrypt(oldValue), /Decryption failed/, 'without DATA_KEY_PREVIOUS the old value is unreadable');
  process.env.DATA_KEY_PREVIOUS = oldKey;
  assert.equal(decrypt(oldValue), 'written with the old key');
  const newValue = encrypt('written with the new key');
  assert.match(newValue, /^v2:/);
  assert.equal(decrypt(newValue), 'written with the new key');

  // Two versions back is retired for good, even with a key that happens to match.
  process.env.DATA_KEY_VERSION = '3';
  assert.throws(() => decrypt(oldValue), /Decryption failed/);
  delete process.env.DATA_KEY_VERSION;
  delete process.env.DATA_KEY_PREVIOUS;
});

test('a value claiming the previous version but made with another key is refused', () => {
  const stranger = encrypt('not ours'); // v1 under the current key
  process.env.DATA_KEY_PREVIOUS = newKey(); // a different "old" key
  process.env.DATA_KEY = newKey();
  process.env.DATA_KEY_VERSION = '2';
  assert.throws(() => decrypt(stranger), /Decryption failed/);
  delete process.env.DATA_KEY_VERSION;
  delete process.env.DATA_KEY_PREVIOUS;
});

test('bad rotation settings fail loudly, not as a vague decryption error', () => {
  const value = encrypt('x');
  process.env.DATA_KEY_VERSION = 'two';
  assert.throws(() => encrypt('x'), /DATA_KEY_VERSION must be a whole number/);
  assert.throws(() => decrypt(value), /DATA_KEY_VERSION must be a whole number/);
  process.env.DATA_KEY_VERSION = '2';
  process.env.DATA_KEY_PREVIOUS = process.env.PEPPER;
  assert.throws(() => decrypt(value), /DATA_KEY_PREVIOUS and PEPPER must be different/);
  process.env.DATA_KEY_PREVIOUS = 'short';
  assert.throws(() => decrypt(value), /DATA_KEY_PREVIOUS must be/);
  delete process.env.DATA_KEY_VERSION;
  delete process.env.DATA_KEY_PREVIOUS;
});
