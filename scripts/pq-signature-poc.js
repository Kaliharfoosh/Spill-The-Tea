#!/usr/bin/env node
// npm run pq-poc - live proof of the dual-family signatures (PQ-ACIL Milestone A).
//
// Signs a sample role grant ("user:42 is a moderator, version 3") with ML-DSA-65 AND
// SLH-DSA-SHA2-192s, then tries the attacks from docs/pq-signatures-plan.md section 8 and prints
// ACCEPT / REJECT for each, with the reason the verifier gave. Only the authentic artifact may pass.
//
// Uses throwaway keys made in memory for this run: needs no .env, touches no database, prints no
// private key. Exits 1 if any result differs from what is expected, so it doubles as a check.
// Takes a few seconds: each SLH-DSA-SHA2-192s signature costs about half a second.
import { sign } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { canonicalize } from '../backend/pq/canonical.js';
import {
  FAMILIES, SUITE, exportPublicKey, generateKeySet, keyId, loadTrustStore, signArtifact, verifyArtifact,
} from '../backend/pq/dualSign.js';

const started = performance.now();
const clone = (value) => structuredClone(value);

// A trust store like keys/pq-public.<env>.json, built from key pairs in memory.
function trustFor(env, keySet, status = 'active') {
  return loadTrustStore({
    suite: SUITE,
    env,
    keys: Object.keys(FAMILIES).map((family) => ({
      family,
      keyId: keyId(keySet[family].publicKey),
      publicKey: exportPublicKey(keySet[family].publicKey),
      status,
    })),
  });
}
const privateOf = (keySet) => ({ mldsa: keySet.mldsa.privateKey, slhdsa: keySet.slhdsa.privateKey });
const flip = (b64) => {
  const bytes = Buffer.from(b64, 'base64');
  bytes[10] ^= 0xff;
  return bytes.toString('base64');
};

console.log('Dual-family signature proof of concept (PQ-ACIL Milestone A)');
console.log(`Node ${process.version}, OpenSSL ${process.versions.openssl}, suite ${SUITE}\n`);

const prod = generateKeySet();
const preview = generateKeySet();
const attacker = generateKeySet();
const prodTrust = trustFor('production', prod);

const grant = { env: 'production', type: 'role-grant', subject: 'user:42', version: 3, payload: { role: 'moderator' } };
const authentic = signArtifact(grant, privateOf(prod));
const older = signArtifact({ ...grant, version: 2, payload: { role: 'admin' } }, privateOf(prod)); // once valid
function forgeWith(stolenFamily) {
  const body = { ...clone(authentic.body), payload: { role: 'admin' } };
  const signatures = { ...authentic.signatures };
  signatures[stolenFamily] = sign(null, Buffer.from(canonicalize(body)), prod[stolenFamily].privateKey).toString('base64');
  return { body, signatures };
}
const expectCurrent = { env: 'production', type: 'role-grant', subject: 'user:42', minVersion: 3 };

const scenarios = [
  ['PQ-01', 'Authentic artifact', true, () => authentic],
  ['A-1', 'Payload edited after signing (moderator -> admin)', false, () => {
    const a = clone(authentic);
    a.body.payload.role = 'admin';
    return a;
  }],
  ['A-2', 'Moved to another user (user:42 -> user:43)', false, () => {
    const a = clone(authentic);
    a.body.subject = 'user:43';
    return a;
  }],
  ['PQ-04', 'ML-DSA signature removed', false, () => {
    const a = clone(authentic);
    delete a.signatures.mldsa;
    return a;
  }],
  ['PQ-05', 'SLH-DSA signature removed', false, () => {
    const a = clone(authentic);
    delete a.signatures.slhdsa;
    return a;
  }],
  ['PQ-06', 'Both signatures corrupted', false, () => {
    const a = clone(authentic);
    a.signatures.mldsa = flip(a.signatures.mldsa);
    a.signatures.slhdsa = flip(a.signatures.slhdsa);
    return a;
  }],
  ['A-3', 'Signatures swapped between families', false, () => {
    const a = clone(authentic);
    [a.signatures.mldsa, a.signatures.slhdsa] = [a.signatures.slhdsa, a.signatures.mldsa];
    return a;
  }],
  ['PQ-07', 'Signed with the attacker\'s own keys', false, () => signArtifact({ ...grant, payload: { role: 'admin' } }, privateOf(attacker))],
  ['PQ-08', 'Replay of an older valid grant (version 2)', false, () => older],
  // Stolen-key cases: the attacker writes a forged body that names the REAL key ids and signs it with
  // the one real private key they stole. For the other family they can only copy a real signature,
  // which was made over different bytes. The stolen family shows "valid"; the other one catches it.
  ['PQ-09', 'Only the ML-DSA key stolen: forged with it, old SLH-DSA signature copied', false, () => forgeWith('mldsa')],
  ['PQ-10', 'Only the SLH-DSA key stolen: forged with it, old ML-DSA signature copied', false, () => forgeWith('slhdsa')],
  ['PQ-13', 'Preview artifact (preview keys) used in production', false, () => signArtifact({ ...grant, env: 'preview' }, privateOf(preview))],
  ['PQ-14', 'Authentic artifact, but its keys were revoked', false, () => authentic, trustFor('production', prod, 'revoked')],
  ['PQ-15a', 'Downgrade: suite says ML-DSA only, SLH-DSA signature dropped', false, () => {
    const a = clone(authentic);
    a.body.suite = 'ml-dsa-65';
    delete a.signatures.slhdsa;
    return a;
  }],
  ['PQ-15b', 'Downgrade: extra classical Ed25519 signature offered instead', false, () => {
    const a = clone(authentic);
    a.signatures = { mldsa: a.signatures.mldsa, ed25519: 'AAAA' };
    return a;
  }],
];

let failures = 0;
console.log('ID      Expected  Result   ML-DSA  SLH-DSA  Scenario / reason');
for (const [id, label, shouldPass, make, trust = prodTrust] of scenarios) {
  const result = verifyArtifact(make(), trust, expectCurrent);
  const good = result.ok === shouldPass;
  if (!good) failures += 1;
  const mark = (v) => (v === null ? '-' : v ? 'valid' : 'BAD').padEnd(8);
  console.log(
    `${id.padEnd(8)}${(shouldPass ? 'ACCEPT' : 'REJECT').padEnd(10)}${(result.ok ? 'ACCEPT' : 'REJECT').padEnd(9)}`
    + `${mark(result.checks.mldsa)}${mark(result.checks.slhdsa)}${label}${good ? '' : '   <-- UNEXPECTED'}`,
  );
  if (result.reasons.length) console.log(`${' '.repeat(43)}reason: ${result.reasons[0]}`);
}

console.log(`\n${scenarios.length - failures}/${scenarios.length} as expected. Took ${((performance.now() - started) / 1000).toFixed(1)} s.`);
console.log(`Signature sizes: ML-DSA-65 ${Buffer.from(authentic.signatures.mldsa, 'base64').length} B, `
  + `SLH-DSA-SHA2-192s ${Buffer.from(authentic.signatures.slhdsa, 'base64').length} B.`);
process.exit(failures ? 1 : 0);
