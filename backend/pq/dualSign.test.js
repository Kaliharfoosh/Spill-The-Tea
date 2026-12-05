// Tests for the dual-family signatures (PQ-ACIL Milestone A, experiments in docs/pq-signatures-plan.md
// section 8). Run with: npm test
// Keys are made fresh on every run, so no key is ever written in the repo and CI needs no secret.
// Each SLH-DSA-SHA2-192s signature takes ~0.5 s, so artifacts are signed once and reused.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sign } from 'node:crypto';
import { canonicalize } from './canonical.js';
import {
  FAMILIES, PRIVATE_KEY_VARS, PqError, SUITE, currentEnv, exportPrivateKey, exportPublicKey, generateKeySet,
  keyId, loadPrivateKeys, loadTrustStore, pqSupport, readTrustStore, signArtifact, verifyArtifact,
} from './dualSign.js';
import { startTestApp } from '../testApp.js';

const GRANT = { env: 'production', type: 'role-grant', subject: 'user:42', version: 3, payload: { role: 'moderator' } };
const EXPECT = { env: 'production', type: 'role-grant', subject: 'user:42', minVersion: 3 };

const privateOf = (keySet) => ({ mldsa: keySet.mldsa.privateKey, slhdsa: keySet.slhdsa.privateKey });
const trustJson = (env, keySet, status = 'active') => ({
  suite: SUITE,
  env,
  keys: Object.keys(FAMILIES).map((family) => ({
    family, keyId: keyId(keySet[family].publicKey), publicKey: exportPublicKey(keySet[family].publicKey), status,
  })),
});
const clone = (v) => structuredClone(v);
const flip = (b64) => {
  const bytes = Buffer.from(b64, 'base64');
  bytes[10] ^= 0xff;
  return bytes.toString('base64');
};

let prod;
let attacker;
let trust;
let authentic;

before(() => {
  prod = generateKeySet();
  attacker = generateKeySet();
  trust = loadTrustStore(trustJson('production', prod));
  authentic = signArtifact(GRANT, privateOf(prod));
});

function rejected(artifact, why, trustStore = trust, expect = EXPECT) {
  const result = verifyArtifact(artifact, trustStore, expect);
  assert.equal(result.ok, false, `should be rejected: ${why}`);
  return result;
}

// ---------- runtime ----------

test('this Node has both algorithms (what /api/health reports)', () => {
  assert.deepEqual(pqSupport(), { 'ml-dsa-65': true, 'slh-dsa-sha2-192s': true });
});

test('environment comes from VERCEL_ENV; anything else is local', () => {
  assert.equal(currentEnv({ VERCEL_ENV: 'production' }), 'production');
  assert.equal(currentEnv({ VERCEL_ENV: 'preview' }), 'preview');
  assert.equal(currentEnv({ VERCEL_ENV: 'development' }), 'local');
  assert.equal(currentEnv({}), 'local');
});

// ---------- accepted ----------

test('PQ-01: an authentic artifact is accepted, with both families valid', () => {
  const result = verifyArtifact(authentic, trust, EXPECT);
  assert.deepEqual(result, { ok: true, checks: { mldsa: true, slhdsa: true }, reasons: [] });
});

test('the signed body binds context, suite, env, type, subject, version and both key ids', () => {
  assert.deepEqual(Object.keys(authentic.body).sort(), ['context', 'env', 'keyIds', 'payload', 'subject', 'suite', 'type', 'version']);
  assert.equal(authentic.body.suite, SUITE);
  assert.equal(authentic.body.keyIds.mldsa, keyId(prod.mldsa.publicKey));
  assert.equal(authentic.body.keyIds.slhdsa, keyId(prod.slhdsa.publicKey));
});

test('an artifact survives a JSON round trip (as it would through the database)', () => {
  assert.equal(verifyArtifact(JSON.parse(JSON.stringify(authentic)), trust, EXPECT).ok, true);
});

// ---------- tampering ----------

test('payload edited after signing (moderator -> admin) is rejected by both families', () => {
  const a = clone(authentic);
  a.body.payload.role = 'admin';
  assert.deepEqual(rejected(a, 'edited payload').checks, { mldsa: false, slhdsa: false });
});

test('moving a grant to another user is rejected', () => {
  const a = clone(authentic);
  a.body.subject = 'user:43';
  rejected(a, 'other subject');
  rejected(a, 'other subject, even without the caller checking it', trust, {});
});

test('PQ-04 / PQ-05: removing either signature is rejected (2 of 2, never 1 of 2)', () => {
  for (const family of Object.keys(FAMILIES)) {
    const a = clone(authentic);
    delete a.signatures[family];
    const result = rejected(a, `${family} removed`);
    assert.match(result.reasons.join(), new RegExp(`${family}: signature missing`));
  }
});

test('PQ-06: corrupting both signatures is rejected', () => {
  const a = clone(authentic);
  a.signatures.mldsa = flip(a.signatures.mldsa);
  a.signatures.slhdsa = flip(a.signatures.slhdsa);
  assert.deepEqual(rejected(a, 'corrupted').checks, { mldsa: false, slhdsa: false });
});

test('swapping the two signatures is rejected', () => {
  const a = clone(authentic);
  [a.signatures.mldsa, a.signatures.slhdsa] = [a.signatures.slhdsa, a.signatures.mldsa];
  rejected(a, 'swapped');
});

test('a signature that is not base64 counts as missing', () => {
  const a = clone(authentic);
  a.signatures.mldsa = 'not base64!';
  rejected(a, 'bad base64');
});

test('PQ-07: an artifact signed with untrusted keys is rejected', () => {
  const forged = signArtifact({ ...GRANT, payload: { role: 'admin' } }, privateOf(attacker));
  const result = rejected(forged, 'attacker keys');
  assert.match(result.reasons.join(), /not trusted/);
});

test('PQ-08: an older valid grant is rejected when a newer version is required', () => {
  const older = signArtifact({ ...GRANT, version: 2 }, privateOf(prod));
  assert.equal(verifyArtifact(older, trust, {}).ok, true, 'it was valid on its own');
  assert.match(rejected(older, 'replay').reasons.join(), /older than 3/);
  rejected(authentic, 'exact version check', trust, { ...EXPECT, version: 4 });
});

// The attacker stole ONE family's private key, writes a forged body naming the real key ids, signs it
// with the stolen key, and copies the other family's signature from a real artifact.
function forgeWith(stolenFamily) {
  const body = { ...clone(authentic.body), payload: { role: 'admin' } };
  const signatures = { ...authentic.signatures };
  signatures[stolenFamily] = sign(null, Buffer.from(canonicalize(body)), prod[stolenFamily].privateKey).toString('base64');
  return { body, signatures };
}

test('PQ-09: with only the ML-DSA key stolen, the forgery fails on SLH-DSA', () => {
  assert.deepEqual(rejected(forgeWith('mldsa'), 'ML-DSA key stolen').checks, { mldsa: true, slhdsa: false });
});

test('PQ-10: with only the SLH-DSA key stolen, the forgery fails on ML-DSA', () => {
  assert.deepEqual(rejected(forgeWith('slhdsa'), 'SLH-DSA key stolen').checks, { mldsa: false, slhdsa: true });
});

test('PQ-13: a preview artifact is rejected in production, even if the keys were shared by mistake', () => {
  const previewArtifact = signArtifact({ ...GRANT, env: 'preview' }, privateOf(prod)); // same keys!
  assert.match(rejected(previewArtifact, 'preview in production').reasons.join(), /signed for preview, this is production/);
});

test('PQ-14: an artifact whose key was revoked is rejected', () => {
  const revoked = loadTrustStore(trustJson('production', prod, 'revoked'));
  assert.match(rejected(authentic, 'revoked', revoked).reasons.join(), /revoked/);
});

test('PQ-15: downgrades are rejected (another suite, a missing family, or a family we do not know)', () => {
  const a = clone(authentic);
  a.body.suite = 'ml-dsa-65';
  delete a.signatures.slhdsa;
  rejected(a, 'suite downgrade');

  const b = clone(authentic);
  b.signatures = { mldsa: b.signatures.mldsa, ed25519: 'AAAA' };
  assert.match(rejected(b, 'ed25519 instead').reasons.join(), /unknown signature/);
});

test('wrong context, extra fields and malformed artifacts are rejected', () => {
  const a = clone(authentic);
  a.body.context = 'SomeOtherApp/v1';
  rejected(a, 'context');
  rejected({ ...clone(authentic), note: 'hi' }, 'extra top-level field');
  for (const junk of [null, {}, { body: {} }, { body: 'x', signatures: {} }, 'artifact']) rejected(junk, 'junk');
  const c = clone(authentic);
  c.body.payload.n = 1.5; // can't even be canonicalized
  rejected(c, 'decimal in body');
});

// ---------- signing input ----------

test('signArtifact refuses bad fields and the wrong kind of key', () => {
  const keys = privateOf(prod);
  assert.throws(() => signArtifact({ ...GRANT, env: 'staging' }, keys), PqError);
  assert.throws(() => signArtifact({ ...GRANT, type: 'Role Grant' }, keys), PqError);
  assert.throws(() => signArtifact({ ...GRANT, subject: '' }, keys), PqError);
  assert.throws(() => signArtifact({ ...GRANT, version: -1 }, keys), PqError);
  assert.throws(() => signArtifact({ ...GRANT, payload: ['x'] }, keys), PqError);
  assert.throws(() => signArtifact(GRANT, { mldsa: keys.slhdsa, slhdsa: keys.mldsa }), PqError);
});

// ---------- keys ----------

test('private keys load from env vars, and errors name the variable, never the value', () => {
  const env = Object.fromEntries(Object.keys(FAMILIES).map((f) => [PRIVATE_KEY_VARS[f], exportPrivateKey(prod[f].privateKey)]));
  const loaded = loadPrivateKeys(env);
  assert.equal(keyId(loaded.mldsa), keyId(prod.mldsa.publicKey));
  assert.equal(keyId(loaded.slhdsa), keyId(prod.slhdsa.publicKey));

  assert.throws(() => loadPrivateKeys({ ...env, PQ_SLHDSA_PRIVATE_KEY: '' }), /PQ_SLHDSA_PRIVATE_KEY is not set/);
  // Junk made at run time (base64 of "not a key"), not written as a literal, so the secret scanner
  // doesn't mistake the test for a leaked key.
  const junk = Buffer.from('not a key').toString('base64');
  assert.throws(() => loadPrivateKeys({ ...env, [PRIVATE_KEY_VARS.mldsa]: junk }), (err) => {
    assert.match(err.message, /PQ_MLDSA_PRIVATE_KEY is not a valid private key/);
    assert.ok(!err.message.includes(junk), 'the error must not repeat the value');
    return true;
  });
  const { mldsa: M, slhdsa: S } = PRIVATE_KEY_VARS;
  const swapped = { [M]: env[S], [S]: env[M] }; // each variable holds the other family's key
  assert.throws(() => loadPrivateKeys(swapped), /must be a ml-dsa-65 key/);
});

test('the trust file refuses a relabelled key, a key of the wrong family and a bad status', () => {
  const relabelled = trustJson('production', prod);
  relabelled.keys[0].keyId = keyId(attacker.mldsa.publicKey);
  assert.throws(() => loadTrustStore(relabelled), /does not match/);

  const wrongFamily = trustJson('production', prod);
  wrongFamily.keys[0].family = 'slhdsa'; // an ML-DSA key filed as SLH-DSA
  assert.throws(() => loadTrustStore(wrongFamily), /is not slh-dsa-sha2-192s/);

  const badStatus = trustJson('production', prod);
  badStatus.keys[1].status = 'maybe';
  assert.throws(() => loadTrustStore(badStatus), /bad status/);

  assert.throws(() => loadTrustStore({ ...trustJson('production', prod), suite: 'ml-dsa-65' }), /suite/);
  assert.throws(() => loadTrustStore({ ...trustJson('production', prod), env: 'staging' }), /env/);
});

// ---------- npm run pq-keys ----------

test('gen-pq-keys writes a valid trust file, prints private keys only to stdout, and can revoke', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-keys-'));
  try {
    const run = (...args) => spawnSync(process.execPath, ['scripts/gen-pq-keys.js', ...args, '--dir', dir], { encoding: 'utf8' });
    const made = run('preview');
    assert.equal(made.status, 0, made.stderr);
    assert.match(made.stdout, /^PQ_MLDSA_PRIVATE_KEY=\S+\nPQ_SLHDSA_PRIVATE_KEY=\S+\n$/);
    assert.doesNotMatch(made.stderr, /PRIVATE_KEY=/);

    const env = Object.fromEntries(made.stdout.trim().split('\n').map((line) => line.split(/=(.*)/s).slice(0, 2)));
    const keys = loadPrivateKeys(env);
    const store = readTrustStore('preview', dir);
    const artifact = signArtifact({ ...GRANT, env: 'preview' }, keys);
    assert.equal(verifyArtifact(artifact, store).ok, true, 'printed private keys match the pinned public keys');

    const revoked = run('preview', '--revoke', keyId(keys.mldsa));
    assert.equal(revoked.status, 0, revoked.stderr);
    assert.equal(verifyArtifact(artifact, readTrustStore('preview', dir)).ok, false);
    assert.equal(JSON.parse(readFileSync(join(dir, 'pq-public.preview.json'), 'utf8')).keys[0].status, 'revoked');

    assert.notEqual(run('staging').status, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------- /api/health ----------

let t;
after(async () => t?.stop());

test('/api/health reports both algorithms as true/false only', async () => {
  t = await startTestApp();
  const res = await t.call('/api/health');
  assert.equal(res.status, 200);
  assert.deepEqual(res.body.pq, { 'ml-dsa-65': true, 'slh-dsa-sha2-192s': true });
});
