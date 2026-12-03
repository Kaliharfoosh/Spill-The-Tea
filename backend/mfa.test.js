// Unit tests for TOTP MFA (WP 3.1). Run with: npm test
// The expected codes are worked out here with node:crypto straight from RFC 6238, so these tests
// check speakeasy against the standard instead of against itself.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { newSecret, qrDataUrl, checkCode, sealSecret, openSecret } from './mfa.js';

beforeEach(() => {
  process.env.DATA_KEY ??= randomBytes(32).toString('base64');
  process.env.PEPPER ??= randomBytes(32).toString('base64');
});

// ---------- an independent RFC 6238 code generator, for the tests only ----------

function base32Decode(text) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of text.replace(/=+$/, '')) bits += alphabet.indexOf(ch).toString(2).padStart(5, '0');
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

function codeAt(secret, step) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hash = createHmac('sha1', base32Decode(secret)).update(counter).digest();
  const offset = hash[hash.length - 1] & 0x0f; // RFC 4226 "dynamic truncation"
  const number = (hash.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return String(number).padStart(6, '0');
}

const STEP_MS = 30_000;
const NOW = 1_764_684_000_000; // a fixed moment, so the tests never depend on the real clock
const NOW_STEP = Math.floor(NOW / STEP_MS);

// ---------- checkCode ----------

test('matches the RFC 6238 test vectors (SHA-1, last 6 digits)', () => {
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // base32 of "12345678901234567890" , the public RFC 6238 test key. gitleaks:allow
  assert.equal(checkCode(secret, '287082', 59_000), 1);
  assert.equal(checkCode(secret, '081804', 1_111_111_109_000), 37_037_036);
  assert.equal(checkCode(secret, '005924', 1_234_567_890_000), 41_152_263);
});

test('a code for now passes and returns the current time step', () => {
  const { secret } = newSecret('tea_lover');
  assert.equal(checkCode(secret, codeAt(secret, NOW_STEP), NOW), NOW_STEP);
});

test('one step either side passes (clock drift) and returns the step that matched', () => {
  const { secret } = newSecret('tea_lover');
  assert.equal(checkCode(secret, codeAt(secret, NOW_STEP - 1), NOW), NOW_STEP - 1);
  assert.equal(checkCode(secret, codeAt(secret, NOW_STEP + 1), NOW), NOW_STEP + 1);
});

test('a code two steps old or two steps ahead fails', () => {
  const { secret } = newSecret('tea_lover');
  const near = new Set([NOW_STEP - 1, NOW_STEP, NOW_STEP + 1].map((s) => codeAt(secret, s)));
  for (const step of [NOW_STEP - 2, NOW_STEP + 2]) {
    const code = codeAt(secret, step);
    if (near.has(code)) continue; // a 1-in-a-million clash with a valid code; not a failure
    assert.equal(checkCode(secret, code, NOW), null);
  }
});

test('a wrong code fails', () => {
  const { secret } = newSecret('tea_lover');
  const right = codeAt(secret, NOW_STEP);
  const wrong = String((Number(right) + 1) % 1_000_000).padStart(6, '0');
  assert.equal(checkCode(secret, wrong, NOW), null);
});

test('anything but exactly 6 digits fails', () => {
  const { secret } = newSecret('tea_lover');
  const right = codeAt(secret, NOW_STEP);
  for (const bad of [right.slice(0, 5), right + '0', `${right.slice(0, 5)}x`, ` ${right}`, `${right}\n`, 'abcdef', '', Number(right), null, undefined]) {
    assert.equal(checkCode(secret, bad, NOW), null, `${JSON.stringify(bad)} was accepted`);
  }
});

test('the same code fails for another user (a different secret)', () => {
  const a = newSecret('user_a').secret;
  const b = newSecret('user_b').secret;
  const code = codeAt(a, NOW_STEP);
  if ([NOW_STEP - 1, NOW_STEP, NOW_STEP + 1].some((s) => codeAt(b, s) === code)) return; // 1-in-a-million clash
  assert.equal(checkCode(b, code, NOW), null);
});

test('checkCode refuses a missing secret', () => {
  assert.throws(() => checkCode('', '123456', NOW), TypeError);
  assert.throws(() => checkCode(undefined, '123456', NOW), TypeError);
});

// ---------- newSecret and the QR code ----------

test('newSecret gives a fresh base32 secret and an otpauth link labelled with the handle only', () => {
  const one = newSecret('tea_lover');
  const two = newSecret('tea_lover');
  assert.match(one.secret, /^[A-Z2-7]+=*$/);
  assert.ok(base32Decode(one.secret).length >= 20, 'secret should be at least 160 bits');
  assert.notEqual(one.secret, two.secret);

  const url = new URL(one.otpauthUrl);
  assert.equal(url.protocol, 'otpauth:');
  assert.equal(url.host, 'totp');
  assert.equal(decodeURIComponent(url.pathname), '/Spill The Tea:tea_lover');
  assert.equal(url.searchParams.get('secret'), one.secret);
  assert.equal(url.searchParams.get('issuer'), 'Spill The Tea');
});

test('newSecret only takes a handle, so an email never ends up in the authenticator app', () => {
  for (const bad of ['student@bue.edu.eg', 'Tea Lover', 'ab', '', null, 42]) {
    assert.throws(() => newSecret(bad), TypeError);
  }
});

test('qrDataUrl makes a PNG picture of the link, on our own server', async () => {
  const { otpauthUrl } = newSecret('tea_lover');
  assert.match(await qrDataUrl(otpauthUrl), /^data:image\/png;base64,/);
  await assert.rejects(qrDataUrl('https://example.com'), TypeError);
  await assert.rejects(qrDataUrl(undefined), TypeError);
});

// ---------- storing the secret ----------

test('a stored secret is v1 ciphertext that never contains the secret, and opens again', () => {
  const { secret } = newSecret('tea_lover');
  const stored = sealSecret(secret);
  assert.match(stored, /^v1:/);
  assert.ok(!stored.includes(secret));
  assert.notEqual(sealSecret(secret), stored); // random IV
  assert.equal(openSecret(stored), secret);
  assert.throws(() => sealSecret(''), TypeError);
});
