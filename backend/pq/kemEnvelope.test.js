// Tests for the ML-KEM envelope PoC (backend/pq/kemEnvelope.js). Synthetic values only.
// Each test maps to a row of section 6 of Mayan's plan (docs/pq-kem-audit.md, "PoC tests").
// Needs Node 24.7+ (ML-KEM in node:crypto); on an older Node the whole file is skipped, not failed.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  EnvelopeError,
  KeyRegistry,
  exportPrivatePem,
  exportPublicPem,
  generateCompartmentKey,
  importPrivatePem,
  importPublicPem,
  kemSupported,
  keyIdOf,
  open,
  rewrap,
  seal,
} from './kemEnvelope.js';

const skip = !kemSupported() && 'needs Node 24.7+ with ML-KEM (node:crypto)';
const opts = { skip };

// Keys are made once per file run, in memory only.
const keys = skip ? {} : {
  account: generateCompartmentKey('account', 'local'),
  content: generateCompartmentKey('content', 'local'),
};
const expectFor = (resource, compartment = 'account') => ({ resource, compartment, env: 'local' });

function rejects(fn, reason) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof EnvelopeError, `expected EnvelopeError, got ${err?.name}: ${err?.message}`);
    if (reason) assert.equal(err.reason, reason);
    assert.equal(err.message, 'envelope rejected'); // nothing about the value or the key leaks
    return true;
  });
}

test('round trip: the compartment key opens what was sealed to it', opts, () => {
  const env = seal('student@example.test', { resource: 'users/42/email', publicEntry: keys.account.public });
  assert.equal(open(env, { privateKey: keys.account.privateKey, expect: expectFor('users/42/email') }), 'student@example.test');
  // Unicode and empty values survive too.
  for (const text of ['', 'كلية الهندسة', '🫖 tea']) {
    const e = seal(text, { resource: 'users/7/faculty', publicEntry: keys.account.public });
    assert.equal(open(e, { privateKey: keys.account.privateKey, expect: expectFor('users/7/faculty') }), text);
  }
});

test('database export: the stored envelope holds no plaintext, and sizes are as FIPS 203 says', opts, () => {
  const studentId = 'SYNTHETIC-STUDENT-ID';
  const env = seal(studentId, { resource: 'users/42/student_id', publicEntry: keys.account.public });
  const stored = JSON.stringify(env);
  assert.ok(!stored.includes(studentId));
  assert.ok(!stored.includes(Buffer.from(studentId).toString('base64url')));
  assert.equal(Buffer.from(env.kem, 'base64url').length, 1088); // ML-KEM-768 ciphertext
  assert.equal(Buffer.from(env.wrapped, 'base64url').length, 32); // the wrapped DEK
});

test('every seal uses a fresh DEK, KEM ciphertext, salt and nonces', opts, () => {
  const a = seal('same value', { resource: 'users/1/gender', publicEntry: keys.account.public });
  const b = seal('same value', { resource: 'users/1/gender', publicEntry: keys.account.public });
  for (const field of ['kem', 'salt', 'wrapIv', 'wrapped', 'iv', 'ct', 'tag']) assert.notEqual(a[field], b[field], field);
});

test('wrong key: another compartment\'s private key cannot open it', opts, () => {
  const env = seal('x', { resource: 'users/42/email', publicEntry: keys.account.public });
  rejects(() => open(env, { privateKey: keys.content.privateKey, expect: expectFor('users/42/email') }), 'wrong key');
});

test('the public key (all an encrypting server holds) cannot open anything', opts, () => {
  const env = seal('x', { resource: 'users/42/email', publicEntry: keys.account.public });
  rejects(() => open(env, { privateKey: keys.account.public.publicKey, expect: expectFor('users/42/email') }), 'not a private key');
});

test('wrong key that claims the right id: decapsulation gives a wrong secret and the unwrap fails', opts, () => {
  // An attacker relabels an envelope with the content key's id; ML-KEM's implicit rejection returns
  // a random-looking secret instead of an error, so the GCM tag on the wrapped DEK must catch it.
  const env = seal('x', { resource: 'users/42/email', publicEntry: keys.account.public });
  const relabelled = { ...env, keyId: keys.content.public.keyId };
  rejects(() => open(relabelled, { privateKey: keys.content.privateKey, expect: expectFor('users/42/email') }), 'unwrap failed');
});

test('modified bytes: any change to the KEM ciphertext, wrap or data is rejected', opts, () => {
  const env = seal('do not change me', { resource: 'users/42/email', publicEntry: keys.account.public });
  const flip = (field, at = 0) => {
    const buf = Buffer.from(env[field], 'base64url');
    buf[at] ^= 0x01;
    return { ...env, [field]: buf.toString('base64url') };
  };
  const cases = {
    kem: 'unwrap failed', // implicit rejection, caught by the wrap tag
    salt: 'unwrap failed',
    wrapIv: 'unwrap failed',
    wrapped: 'unwrap failed',
    wrapTag: 'unwrap failed',
    iv: 'data failed',
    ct: 'data failed',
    tag: 'data failed',
  };
  for (const [field, reason] of Object.entries(cases)) {
    rejects(() => open(flip(field), { privateKey: keys.account.privateKey, expect: expectFor('users/42/email') }), reason);
  }
  // The last KEM byte too, not just the first.
  rejects(() => open(flip('kem', 1087), { privateKey: keys.account.privateKey, expect: expectFor('users/42/email') }), 'unwrap failed');
});

test('swapped envelopes: a value copied to another row does not open there', opts, () => {
  const mine = seal('mine@example.test', { resource: 'users/1/email', publicEntry: keys.account.public });
  // Read from row 2: the caller expects users/2/email, the envelope says users/1/email.
  rejects(() => open(mine, { privateKey: keys.account.privateKey, expect: expectFor('users/2/email') }), 'wrong resource');
  // Even if the attacker also rewrites the label, the bound context no longer matches.
  const relabelled = { ...mine, resource: 'users/2/email' };
  rejects(() => open(relabelled, { privateKey: keys.account.privateKey, expect: expectFor('users/2/email') }), 'unwrap failed');
  // Swapping only the data part between two envelopes fails as well.
  const other = seal('other@example.test', { resource: 'users/2/email', publicEntry: keys.account.public });
  const spliced = { ...other, iv: mine.iv, ct: mine.ct, tag: mine.tag };
  rejects(() => open(spliced, { privateKey: keys.account.privateKey, expect: expectFor('users/2/email') }), 'data failed');
});

test('context substitution: compartment and environment are checked and bound', opts, () => {
  const env = seal('x', { resource: 'users/42/email', publicEntry: keys.account.public });
  rejects(() => open(env, { privateKey: keys.account.privateKey, expect: { ...expectFor('users/42/email'), compartment: 'content' } }), 'wrong compartment');
  rejects(() => open(env, { privateKey: keys.account.privateKey, expect: { ...expectFor('users/42/email'), env: 'production' } }), 'wrong environment');
  const moved = { ...env, env: 'production' };
  rejects(() => open(moved, { privateKey: keys.account.privateKey, expect: { ...expectFor('users/42/email'), env: 'production' } }), 'unwrap failed');
});

test('malformed or unknown envelopes are refused before any key is used', opts, () => {
  const env = seal('x', { resource: 'users/42/email', publicEntry: keys.account.public });
  const k = { privateKey: keys.account.privateKey, expect: expectFor('users/42/email') };
  rejects(() => open(null, k), 'malformed');
  rejects(() => open([], k), 'malformed');
  rejects(() => open({ ...env, extra: 1 }, k), 'malformed');
  const { tag, ...missing } = env;
  rejects(() => open(missing, k), 'malformed');
  rejects(() => open({ ...env, v: 2 }, k), 'unknown version');
  rejects(() => open({ ...env, suite: 'MLKEM512-HKDFSHA256-A128GCM' }, k), 'unknown suite');
  rejects(() => open({ ...env, kem: env.kem.slice(0, -4) }, k), 'malformed');
  rejects(() => open({ ...env, wrapIv: 'not base64!' }, k), 'malformed');
  rejects(() => open({ ...env, keyId: 'ABC' }, k), 'malformed');
});

test('compromise one DEK: only that one value is exposed', opts, () => {
  // Every value has its own random DEK, so two values never share a data key. (The PoC script
  // measures the blast radius on 1,000 synthetic rows; this checks the property behind it.)
  const a = seal('alpha', { resource: 'users/1/email', publicEntry: keys.account.public });
  const b = seal('beta', { resource: 'users/2/email', publicEntry: keys.account.public });
  assert.notEqual(a.wrapped, b.wrapped);
  assert.notEqual(a.ct, b.ct);
});

test('key rotation rewraps the DEK only: the data ciphertext is unchanged and the old key stops working', opts, () => {
  const next = generateCompartmentKey('account', 'local');
  const env = seal('rotate me', { resource: 'users/9/email', publicEntry: keys.account.public });
  const moved = rewrap(env, { oldPrivateKey: keys.account.privateKey, newPublicEntry: next.public, expect: expectFor('users/9/email') });
  assert.equal(moved.keyId, next.public.keyId);
  assert.equal(moved.ct, env.ct); // the value was not re-encrypted
  assert.equal(moved.iv, env.iv);
  assert.notEqual(moved.kem, env.kem); // fresh encapsulation
  assert.notEqual(moved.wrapIv, env.wrapIv); // fresh wrap nonce
  assert.equal(open(moved, { privateKey: next.privateKey, expect: expectFor('users/9/email') }), 'rotate me');
  rejects(() => open(moved, { privateKey: keys.account.privateKey, expect: expectFor('users/9/email') }), 'wrong key');
  // Rotation can't move a value into another compartment.
  rejects(() => rewrap(env, { oldPrivateKey: keys.account.privateKey, newPublicEntry: keys.content.public, expect: expectFor('users/9/email') }));
});

test('registry: only a pinned, unchanged, active key is used for new values', opts, () => {
  const registry = new KeyRegistry([keys.account.public.keyId]);
  registry.add(keys.account.public);
  assert.equal(registry.activeKey('account', 'local').keyId, keys.account.public.keyId);

  // Public-key substitution: the row keeps the pinned id but carries the attacker's key.
  const attacker = generateCompartmentKey('account', 'local');
  const swapped = new KeyRegistry([keys.account.public.keyId]);
  swapped.add({ ...keys.account.public, publicKey: attacker.public.publicKey });
  rejects(() => swapped.activeKey('account', 'local'), 'public key substituted');

  // A key that was never pinned (e.g. inserted into the database) is refused.
  const unpinned = new KeyRegistry([keys.account.public.keyId]);
  unpinned.add(attacker.public);
  rejects(() => unpinned.activeKey('account', 'local'), 'key not pinned');

  // Revoked or retired keys are not used for new values; two active keys is a configuration error.
  registry.setStatus(keys.account.public.keyId, 'revoked');
  rejects(() => registry.activeKey('account', 'local'), 'no active key');
  const two = new KeyRegistry([keys.account.public.keyId, attacker.public.keyId]);
  two.add(keys.account.public);
  two.add(attacker.public);
  rejects(() => two.activeKey('account', 'local'), 'several active keys');
});

test('keys survive a PEM round trip, and the key id follows the public key', opts, () => {
  const pub = importPublicPem(exportPublicPem(keys.account.public));
  const priv = importPrivatePem(exportPrivatePem(keys.account.privateKey));
  assert.equal(keyIdOf(pub), keys.account.public.keyId);
  const env = seal('pem', { resource: 'users/3/email', publicEntry: { ...keys.account.public, publicKey: pub } });
  assert.equal(open(env, { privateKey: priv, expect: expectFor('users/3/email') }), 'pem');
});

test('bad arguments to seal are programming errors, not envelopes', opts, () => {
  assert.throws(() => seal(42, { resource: 'users/1/email', publicEntry: keys.account.public }), TypeError);
  assert.throws(() => seal('x', { resource: 'no slash', publicEntry: keys.account.public }), TypeError);
  assert.throws(() => seal('x', { resource: 'users/1/email', publicEntry: { ...keys.account.public, compartment: 'identity' } }), TypeError);
  assert.throws(() => generateCompartmentKey('account', 'staging'), TypeError);
});
