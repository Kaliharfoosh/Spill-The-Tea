// Proof of concept for Mayan's PQ compartmentalized key management plan (Days 2-3).
// Synthetic data only: no .env, no database, no real key. Prints a report; writes a CSV if asked.
//
//   npm run pq-kem-poc                      # 5 rounds over 600 synthetic values
//   npm run pq-kem-poc -- 10 evidence/pq-kem-poc.csv
//
// What it shows (the models are section 6 of the plan, "Experimental controls"):
//   A  today's design: one AES-256-GCM key (backend/crypto.js, DATA_KEY) for every encrypted field
//   B  symmetric envelopes: a random DEK per value, wrapped with one AES-256-GCM master key
//   C  ML-KEM-768 envelopes per compartment (backend/pq/kemEnvelope.js): the encrypting side holds
//      only public keys; each compartment has its own private key
//   D  C plus independent permission checks before decryption: Days 8-9, not measured here
//
// 1. Correctness on every synthetic value (round trip).
// 2. Blast radius: which values one stolen key opens, by actually trying every value with it.
// 3. Cost: median and p95 microseconds per seal and open, stored bytes per value, and the raw
//    ML-KEM operations. Numbers depend on the machine: the report prints Node, OpenSSL and CPU.

import { createCipheriv, createDecipheriv, generateKeyPairSync, randomBytes } from 'node:crypto';
import * as nodeCrypto from 'node:crypto';
import { cpus, platform, release } from 'node:os';
import { writeFileSync } from 'node:fs';
import { KeyRegistry, generateCompartmentKey, kemSupported, open, seal } from '../backend/pq/kemEnvelope.js';

const rounds = Number.parseInt(process.argv[2] ?? '5', 10);
const csvPath = process.argv[3];
if (!Number.isInteger(rounds) || rounds < 1 || rounds > 200) {
  console.error('Usage: node scripts/pq-kem-poc.js [rounds 1-200] [csv path]');
  process.exit(2);
}
if (!kemSupported()) {
  console.error(`This needs Node 24.7+ with ML-KEM in node:crypto (this is Node ${process.version}).`);
  process.exit(1);
}

// Throw-away keys for model A, set before backend/crypto.js is loaded. Even if a real DATA_KEY is in
// the environment, it is replaced in this process only and never used or printed.
process.env.DATA_KEY = randomBytes(32).toString('base64');
process.env.PEPPER = randomBytes(32).toString('base64');
process.env.DATA_KEY_VERSION = '1';
delete process.env.DATA_KEY_PREVIOUS;
const crypto = await import('../backend/crypto.js');

// ---------- synthetic records (no real person) ----------

const USERS = 200;
const records = [];
for (let i = 1; i <= USERS; i++) {
  records.push({ compartment: 'account', resource: `users/${i}/email`, value: `student${i}@example.test` });
  records.push({ compartment: 'account', resource: `users/${i}/student_id`, value: `SYN${String(100000 + i)}` });
  records.push({ compartment: 'content', resource: `posts/${i}/content`, value: `Synthetic cup ${i}: the library queue was ${i % 7} hours long today, apparently.` });
}
const N = records.length;

// ---------- the three models ----------

const masterKey = randomBytes(32); // model B's single wrapping key

function gcm(key, data, aad) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  c.setAAD(aad);
  const ct = Buffer.concat([c.update(data), c.final()]);
  return { iv, ct, tag: c.getAuthTag() };
}
function ungcm(key, { iv, ct, tag }, aad) {
  const d = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  d.setAAD(aad);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}
// Model B keeps each DEK so the PoC can play "one DEK was stolen"; a real system would not.
const modelB = {
  seal(rec) {
    const dek = randomBytes(32);
    const aad = Buffer.from(rec.resource);
    const body = gcm(dek, Buffer.from(rec.value), aad);
    const wrap = gcm(masterKey, dek, Buffer.concat([Buffer.from('wrap:'), aad]));
    return { env: { body, wrap }, dek };
  },
  open(env, rec, key = masterKey) {
    const aad = Buffer.from(rec.resource);
    const dek = ungcm(key, env.wrap, Buffer.concat([Buffer.from('wrap:'), aad]));
    return ungcm(dek, env.body, aad).toString();
  },
  bytes(env) {
    return ['iv', 'ct', 'tag'].reduce((n, f) => n + env.body[f].length + env.wrap[f].length, 0);
  },
};

// Model C: one ML-KEM key pair per compartment, published through a pinned registry.
const compartmentKeys = { account: generateCompartmentKey('account', 'local'), content: generateCompartmentKey('content', 'local') };
const registry = new KeyRegistry(Object.values(compartmentKeys).map((k) => k.public.keyId));
for (const k of Object.values(compartmentKeys)) registry.add(k.public);
const expectOf = (rec) => ({ resource: rec.resource, compartment: rec.compartment, env: 'local' });
// The raw bytes a BYTEA layout would store (the JSON form adds base64 and field names).
const rawBytesC = (e) => ['kem', 'salt', 'wrapIv', 'wrapped', 'wrapTag', 'iv', 'ct', 'tag'].reduce((n, f) => n + Buffer.from(e[f], 'base64url').length, 0) + 16;

// ---------- 1. correctness ----------

const stored = { A: [], B: [], C: [] };
for (const rec of records) {
  stored.A.push(crypto.encrypt(rec.value));
  stored.B.push(modelB.seal(rec));
  stored.C.push(seal(rec.value, { resource: rec.resource, publicEntry: registry.activeKey(rec.compartment, 'local') }));
}
let ok = 0;
records.forEach((rec, i) => {
  const a = crypto.decrypt(stored.A[i]);
  const b = modelB.open(stored.B[i].env, rec);
  const c = open(stored.C[i], { privateKey: compartmentKeys[rec.compartment].privateKey, expect: expectOf(rec) });
  if (a === rec.value && b === rec.value && c === rec.value) ok++;
});

// ---------- 2. blast radius: try every value with one stolen key ----------

function countOpened(tryOne) {
  let opened = 0;
  records.forEach((rec, i) => {
    try {
      if (tryOne(rec, i) === rec.value) opened++;
    } catch {
      // refused: this key doesn't open this value
    }
  });
  return opened;
}
const stolenDek = stored.B[0].dek;
const blast = [
  ['A', 'DATA_KEY (the one app key)', countOpened((rec, i) => crypto.decrypt(stored.A[i]))],
  ['B', 'the master wrapping key', countOpened((rec, i) => modelB.open(stored.B[i].env, rec))],
  ['B', 'one DEK (users/1/email)', countOpened((rec, i) => ungcm(stolenDek, stored.B[i].env.body, Buffer.from(rec.resource)).toString())],
  ['C', 'the account compartment private key', countOpened((rec, i) => open(stored.C[i], { privateKey: compartmentKeys.account.privateKey, expect: expectOf(rec) }))],
  ['C', 'the content compartment private key', countOpened((rec, i) => open(stored.C[i], { privateKey: compartmentKeys.content.privateKey, expect: expectOf(rec) }))],
  // The encrypting server's view: it holds every public key. Trying to open with one is refused.
  ['C', 'all public keys (the encrypting server)', countOpened((rec, i) => open(stored.C[i], { privateKey: compartmentKeys[rec.compartment].public.publicKey, expect: expectOf(rec) }))],
];

// ---------- 3. cost ----------

const now = () => process.hrtime.bigint();
const us = (t0, t1) => Number(t1 - t0) / 1000;
function timeEach(fn) {
  const samples = [];
  for (let r = 0; r < rounds; r++) {
    records.forEach((rec, i) => {
      const t0 = now();
      fn(rec, i);
      samples.push(us(t0, now()));
    });
  }
  return samples;
}
function timeRepeat(n, fn) {
  const samples = [];
  for (let i = 0; i < n; i++) {
    const t0 = now();
    fn();
    samples.push(us(t0, now()));
  }
  return samples;
}
function stats(samples) {
  const s = [...samples].sort((a, b) => a - b);
  const at = (p) => s[Math.min(s.length - 1, Math.floor(p * s.length))];
  return { n: s.length, median: at(0.5), p95: at(0.95) };
}

// Warm up the JIT and OpenSSL before measuring.
for (let i = 0; i < 50; i++) {
  const rec = records[i];
  crypto.decrypt(crypto.encrypt(rec.value));
  open(seal(rec.value, { resource: rec.resource, publicEntry: compartmentKeys[rec.compartment].public }), { privateKey: compartmentKeys[rec.compartment].privateKey, expect: expectOf(rec) });
}

const avg = (xs) => Math.round(xs.reduce((a, b) => a + b, 0) / xs.length);
const rows = [
  ['A', 'seal', stats(timeEach((rec) => crypto.encrypt(rec.value))), avg(stored.A.map((v) => Buffer.byteLength(v)))],
  ['A', 'open', stats(timeEach((rec, i) => crypto.decrypt(stored.A[i]))), null],
  ['B', 'seal', stats(timeEach((rec) => modelB.seal(rec))), avg(stored.B.map((x) => modelB.bytes(x.env)))],
  ['B', 'open', stats(timeEach((rec, i) => modelB.open(stored.B[i].env, rec))), null],
  ['C', 'seal', stats(timeEach((rec) => seal(rec.value, { resource: rec.resource, publicEntry: compartmentKeys[rec.compartment].public }))), avg(stored.C.map(rawBytesC))],
  ['C', 'open', stats(timeEach((rec, i) => open(stored.C[i], { privateKey: compartmentKeys[rec.compartment].privateKey, expect: expectOf(rec) }))), null],
];
const { publicKey: pk, privateKey: sk } = generateKeyPairSync('ml-kem-768');
const sample = nodeCrypto.encapsulate(pk);
const prims = [
  ['ML-KEM-768', 'keygen', stats(timeRepeat(200, () => generateKeyPairSync('ml-kem-768')))],
  ['ML-KEM-768', 'encapsulate', stats(timeRepeat(2000, () => nodeCrypto.encapsulate(pk)))],
  ['ML-KEM-768', 'decapsulate', stats(timeRepeat(2000, () => nodeCrypto.decapsulate(sk, sample.ciphertext)))],
];

// ---------- report ----------

const f = (x) => x.toFixed(1).padStart(8);
console.log('PQ-CKMS proof of concept: synthetic data only (no .env, no database, no real key)');
console.log(`Node ${process.version}, OpenSSL ${process.versions.openssl}, ${cpus()[0]?.model ?? 'unknown CPU'}, ${platform()} ${release()}`);
console.log(`${N} synthetic values (${USERS} users x email + student id, ${USERS} cups), ${rounds} rounds\n`);
console.log(`1. Round trip: ${ok}/${N} values decrypt correctly in all three models.\n`);
console.log('2. Blast radius: values one stolen key opens (every value was tried)');
for (const [model, what, n] of blast) console.log(`   ${model}  ${what.padEnd(46)} ${String(n).padStart(4)}/${N}  (${((100 * n) / N).toFixed(1)}%)`);
console.log('\n3. Cost per value (microseconds; median and p95) and stored bytes per value');
console.log('   model  op     median      p95   bytes');
for (const [model, op, s, bytes] of rows) console.log(`   ${model}      ${op.padEnd(5)}${f(s.median)} ${f(s.p95)}   ${bytes ?? ''}`);
console.log('\n   Raw ML-KEM-768 operations (microseconds)');
for (const [, op, s] of prims) console.log(`   ${op.padEnd(12)} median ${f(s.median)}   p95 ${f(s.p95)}   (n=${s.n})`);
console.log('\n   A = one app key (backend/crypto.js); B = DEK per value + one AES master key;');
console.log('   C = DEK per value + ML-KEM-768 per compartment (encrypting side holds public keys only).');
console.log('   Bytes for C are the raw BYTEA sizes (1,088-byte KEM ciphertext dominates); A is its text form.');

if (csvPath) {
  const lines = ['model,operation,n,median_us,p95_us,bytes_per_value'];
  for (const [model, op, s, bytes] of rows) lines.push([model, op, s.n, s.median.toFixed(2), s.p95.toFixed(2), bytes ?? ''].join(','));
  for (const [model, op, s] of prims) lines.push([model, op, s.n, s.median.toFixed(2), s.p95.toFixed(2), ''].join(','));
  for (const [model, what, n] of blast) lines.push([model, `blast radius: ${what}`, N, '', '', n].join(','));
  writeFileSync(csvPath, `${lines.join('\n')}\n`);
  console.log(`\nWrote ${csvPath}`);
}
