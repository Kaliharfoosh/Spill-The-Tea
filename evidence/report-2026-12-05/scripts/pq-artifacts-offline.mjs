// Offline PQ evidence: (1) the ML-KEM-768 primitive as used inside X25519MLKEM768, step by step;
// (2) the committed PRODUCTION trust store: key types and recomputed key ids;
// (3) the committed PRODUCTION audit checkpoints verified with both signatures, then tampered copies (in memory only).
// No private key and no database needed. Run from the repo root: node evidence/report-2026-12-05/scripts/pq-artifacts-offline.mjs
import { readFileSync, readdirSync } from 'node:fs';
import { createPublicKey, decapsulate, diffieHellman, encapsulate, generateKeyPairSync, createHash, timingSafeEqual } from 'node:crypto';
import { readTrustStore, verifyArtifact, keyId } from '../../../backend/pq/dualSign.js';

const line = (s = '') => console.log(s);
line(`PQ artifacts, offline check  ${new Date().toISOString()}  Node ${process.version}, OpenSSL ${process.versions.openssl}`);

line('\n[1] ML-KEM-768 + X25519 hybrid, the computation inside every X25519MLKEM768 handshake');
const kem = generateKeyPairSync('ml-kem-768');
const ek = kem.publicKey.export({ format: 'der', type: 'spki' });
line(`  client: ML-KEM-768 encapsulation key  ${ek.length - 22} B raw (SPKI ${ek.length} B, OID 2.16.840.1.101.3.4.4.2)`);
const cx = generateKeyPairSync('x25519'); const sx = generateKeyPairSync('x25519');
line('  client: X25519 share                  32 B   -> key_share = 1184 + 32 = 1216 B (matches the ClientHello on the wire)');
const { sharedKey: ssServer, ciphertext } = encapsulate(kem.publicKey);
line(`  server: encapsulate -> ciphertext      ${ciphertext.length} B, + X25519 32 B = 1120 B (matches the ServerHello key_share)`);
const ssClient = decapsulate(kem.privateKey, ciphertext);
const x1 = diffieHellman({ privateKey: cx.privateKey, publicKey: sx.publicKey }), x2 = diffieHellman({ privateKey: sx.privateKey, publicKey: cx.publicKey });
line(`  ML-KEM shared secret  client ${ssClient.toString('hex').slice(0, 24)}…  server ${ssServer.toString('hex').slice(0, 24)}…  equal=${timingSafeEqual(ssClient, ssServer)}`);
line(`  X25519 shared secret  client ${x1.toString('hex').slice(0, 24)}…  server ${x2.toString('hex').slice(0, 24)}…  equal=${timingSafeEqual(x1, x2)}`);
const hybrid = Buffer.concat([ssClient, x1]);
line(`  hybrid secret = mlkem_ss || x25519_ss = ${hybrid.length} B -> TLS 1.3 key schedule; sha256 ${createHash('sha256').update(hybrid).digest('hex').slice(0, 24)}…`);
const bad = Buffer.from(ciphertext); bad[100] ^= 1;
line(`  tampered ciphertext (1 bit) -> decapsulated secret equal to the real one? ${decapsulate(kem.privateKey, bad).equals(ssServer)} (implicit rejection)`);

line('\n[2] Production trust store keys/pq-public.production.json (public keys only, committed to git)');
const raw = JSON.parse(readFileSync('keys/pq-public.production.json', 'utf8'));
for (const k of raw.keys) {
  const key = createPublicKey({ key: Buffer.from(k.publicKey, 'base64'), format: 'der', type: 'spki' });
  line(`  ${k.family.padEnd(7)} type=${key.asymmetricKeyType.padEnd(18)} SPKI ${Buffer.from(k.publicKey, 'base64').length} B  keyId(file)=${k.keyId}  keyId(recomputed)=${keyId(key)}  status=${k.status}`);
}
const trust = readTrustStore('production');

line('\n[3] Committed production audit checkpoints, verified with both PQ signatures');
const files = readdirSync('audit-checkpoints').filter((f) => f.startsWith('production-')).sort();
let last;
for (const f of files) {
  const a = JSON.parse(readFileSync(`audit-checkpoints/${f}`, 'utf8'));
  const r = verifyArtifact(a, trust, { type: 'audit-checkpoint', subject: 'audit_log', env: 'production' });
  line(`  ${f}: seq ${a.body.version}, rows 1..${a.body.payload.toId}, root ${a.body.payload.root.slice(0, 16)}…  ML-DSA-65 ${r.checks.mldsa ? 'valid' : 'BAD'}, SLH-DSA ${r.checks.slhdsa ? 'valid' : 'BAD'}  -> ${r.ok ? 'ACCEPT' : 'REJECT ' + r.reasons.join('; ')}`);
  line(`      signature sizes: ML-DSA ${Buffer.from(a.signatures.mldsa, 'base64').length} B, SLH-DSA ${Buffer.from(a.signatures.slhdsa, 'base64').length} B; file ${readFileSync(`audit-checkpoints/${f}`).length} B`);
  last = a;
}

line('\n[4] Tampered copies of the latest production checkpoint (in memory; files untouched)');
const clone = () => JSON.parse(JSON.stringify(last));
const flip = (b64, i) => { const b = Buffer.from(b64, 'base64'); b[i % b.length] ^= 1; return b.toString('base64'); };
const cases = [
  ['T-1', 'Merkle root changed by one hex digit (hide an edited row)', (a) => { a.body.payload.root = (a.body.payload.root[0] === '0' ? '1' : '0') + a.body.payload.root.slice(1); }],
  ['T-2', 'Row count lowered (hide deleted rows)', (a) => { a.body.payload.count -= 1; a.body.payload.toId -= 1; }],
  ['T-3', 'One bit flipped in the ML-DSA signature', (a) => { a.signatures.mldsa = flip(a.signatures.mldsa, 1000); }],
  ['T-4', 'One bit flipped in the SLH-DSA signature', (a) => { a.signatures.slhdsa = flip(a.signatures.slhdsa, 5000); }],
  ['T-5', 'SLH-DSA signature removed (downgrade to one family)', (a) => { delete a.signatures.slhdsa; }],
  ['T-6', 'Relabelled as a preview artifact', (a) => { a.body.env = 'preview'; }],
  ['T-7', 'Suite downgraded to ML-DSA only', (a) => { a.body.suite = 'ml-dsa-65'; }],
  ['T-8', 'Classical Ed25519 signature added', (a) => { a.signatures.ed25519 = Buffer.alloc(64).toString('base64'); }],
];
for (const [id, label, mutate] of cases) {
  const a = clone(); mutate(a);
  const r = verifyArtifact(a, trust, { type: 'audit-checkpoint', subject: 'audit_log', env: 'production' });
  line(`  ${id}  ${r.ok ? 'ACCEPT (!)' : 'REJECT'}  ML-DSA ${r.checks.mldsa === true ? 'valid' : r.checks.mldsa === false ? 'BAD' : '-'}  SLH-DSA ${r.checks.slhdsa === true ? 'valid' : r.checks.slhdsa === false ? 'BAD' : '-'}  ${label}`);
  line(`        reason: ${r.reasons[0] ?? '-'}`);
}
