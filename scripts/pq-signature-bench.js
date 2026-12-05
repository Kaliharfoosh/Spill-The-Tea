#!/usr/bin/env node
// npm run pq-sig-bench - what do dual-family signatures cost? (PQ-ACIL Milestone A, plan step A5)
//
// Compares four configurations on the same message (a canonical role grant, about 400 bytes):
//   ed25519            classical baseline (what we would use without post-quantum)
//   ml-dsa-65          one post-quantum family (lattice)
//   slh-dsa-sha2-192s  the other post-quantum family (hash-based)
//   dual               ML-DSA-65 + SLH-DSA-SHA2-192s, both required (what PQ-ACIL does)
// For each: key generation, signing and verifying time (median, mean, standard deviation, p95, in
// ms) and the sizes of the signature and keys. Throwaway keys in memory: no .env, no database.
//
// Usage: npm run pq-sig-bench                  (20 rounds after 2 warm-up rounds)
//        npm run pq-sig-bench -- 50 out.csv    (50 rounds, raw samples written to out.csv)
// SLH-DSA-SHA2-192s signs in about half a second, so 20 rounds take roughly 25 s.
import { writeFileSync } from 'node:fs';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { canonicalize } from '../backend/pq/canonical.js';
import { CONTEXT, SUITE } from '../backend/pq/dualSign.js';

const ROUNDS = Number(process.argv[2]) || 20;
const CSV_PATH = process.argv[3];
const WARMUP = 2;

const message = Buffer.from(canonicalize({
  context: CONTEXT, suite: SUITE, env: 'local', type: 'role-grant', subject: 'user:42', version: 3,
  keyIds: { mldsa: '0'.repeat(16), slhdsa: '0'.repeat(16) }, payload: { role: 'moderator' },
}));

// A configuration is a list of algorithms that must all sign / verify.
const CONFIGS = {
  ed25519: ['ed25519'],
  'ml-dsa-65': ['ml-dsa-65'],
  'slh-dsa-sha2-192s': ['slh-dsa-sha2-192s'],
  dual: ['ml-dsa-65', 'slh-dsa-sha2-192s'],
};

const time = (fn) => {
  const t = performance.now();
  const value = fn();
  return [performance.now() - t, value];
};

function stats(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mean = values.reduce((s, v) => s + v, 0) / values.length;
  const sd = Math.sqrt(values.reduce((s, v) => s + (v - mean) ** 2, 0) / (values.length - 1 || 1));
  const at = (q) => sorted[Math.min(sorted.length - 1, Math.ceil(q * sorted.length) - 1)];
  return { median: at(0.5), mean, sd, p95: at(0.95) };
}

const samples = []; // { config, op, round, ms }
const sizes = {};

console.log(`Signature benchmark: ${ROUNDS} rounds (+${WARMUP} warm-up), message ${message.length} B`);
console.log(`Node ${process.version}, OpenSSL ${process.versions.openssl}, ${process.platform}/${process.arch}\n`);

for (const [config, algs] of Object.entries(CONFIGS)) {
  for (let round = -WARMUP; round < ROUNDS; round += 1) {
    const [keygenMs, pairs] = time(() => algs.map((alg) => generateKeyPairSync(alg)));
    const [signMs, sigs] = time(() => pairs.map((p) => sign(null, message, p.privateKey)));
    const [verifyMs, ok] = time(() => pairs.every((p, i) => verify(null, message, p.publicKey, sigs[i])));
    if (!ok) throw new Error(`${config}: a fresh signature did not verify`);
    if (round < 0) continue; // warm-up rounds are not recorded
    samples.push({ config, op: 'keygen', round, ms: keygenMs }, { config, op: 'sign', round, ms: signMs }, { config, op: 'verify', round, ms: verifyMs });
    if (round === 0) {
      sizes[config] = {
        sig: sigs.reduce((s, x) => s + x.length, 0),
        pub: pairs.reduce((s, p) => s + p.publicKey.export({ format: 'der', type: 'spki' }).length, 0),
        priv: pairs.reduce((s, p) => s + p.privateKey.export({ format: 'der', type: 'pkcs8' }).length, 0),
      };
    }
  }
  process.stderr.write(`  ${config} done\n`);
}

const fmt = (v) => v.toFixed(v < 10 ? 3 : 1).padStart(9);
console.log('\nTime in ms               op       median      mean        sd       p95');
for (const config of Object.keys(CONFIGS)) {
  for (const op of ['keygen', 'sign', 'verify']) {
    const s = stats(samples.filter((x) => x.config === config && x.op === op).map((x) => x.ms));
    console.log(`${config.padEnd(25)}${op.padEnd(7)}${fmt(s.median)} ${fmt(s.mean)} ${fmt(s.sd)} ${fmt(s.p95)}`);
  }
}

console.log('\nSizes in bytes (DER)      signature   public key   private key');
for (const [config, s] of Object.entries(sizes)) {
  console.log(`${config.padEnd(25)}${String(s.sig).padStart(10)}${String(s.pub).padStart(13)}${String(s.priv).padStart(14)}`);
}

if (CSV_PATH) {
  writeFileSync(CSV_PATH, `config,op,round,ms\n${samples.map((x) => `${x.config},${x.op},${x.round},${x.ms.toFixed(4)}`).join('\n')}\n`);
  console.log(`\nRaw samples written to ${CSV_PATH}`);
}
