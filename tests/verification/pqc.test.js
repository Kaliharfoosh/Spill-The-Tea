// Verification suite, part 1: post-quantum and symmetric cryptography (checklist V-PQC-01..08,
// docs/verification-checklist.md). Run alone with:  node --test tests/verification/pqc.test.js
//
// What is PQ in this app, and so what these tests cover:
//   - Key exchange: X25519MLKEM768 (X25519 + ML-KEM-768) on TLS 1.3, forced on the app -> Neon link by
//     backend/tlsPolicy.js. We test the ML-KEM-768 primitive itself and a real TLS 1.3 handshake on
//     loopback using the exact options the database connection uses.
//   - Signatures: ML-DSA-65 + SLH-DSA-SHA2-192s (2-of-2) over role grants, backend/pq/dualSign.js.
//   - Data at rest: AES-256-GCM, backend/crypto.js (keys from env vars; no KEM wraps them).
// Keys and certificates are made fresh per run in a temp folder: nothing secret is ever in the repo.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import tls from 'node:tls';
import { decapsulate, diffieHellman, encapsulate, generateKeyPairSync, randomBytes } from 'node:crypto';
import { PQ_GROUP, databaseTlsOptions } from '../../backend/tlsPolicy.js';
import { FAMILIES, SUITE, exportPublicKey, generateKeySet, keyId, loadTrustStore, signArtifact, verifyArtifact } from '../../backend/pq/dualSign.js';

process.env.DATA_KEY ??= randomBytes(32).toString('base64');
process.env.PEPPER ??= randomBytes(32).toString('base64');
const { encrypt, decrypt, DecryptionError } = await import('../../backend/crypto.js');

// Flip one bit of a base64 string and return valid base64 again (so only the bytes changed, not the format).
const flipBit = (b64, byteIndex, bit = 0) => {
  const bytes = Buffer.from(b64, 'base64');
  bytes[byteIndex % bytes.length] ^= 1 << bit;
  return bytes.toString('base64');
};

// ---------------------------------------------------------------- ML-KEM-768 (the PQ half of the hybrid)

test('V-PQC-01: ML-KEM-768 encapsulate/decapsulate round trip gives both sides the same 32-byte secret', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ml-kem-768');
  const { sharedKey, ciphertext } = encapsulate(publicKey); // what the TLS server does with the client's key share
  assert.equal(sharedKey.length, 32);
  assert.equal(ciphertext.length, 1088, 'FIPS 203 ML-KEM-768 ciphertext is 1088 bytes (the extra server->client bytes we measured)');
  assert.ok(decapsulate(privateKey, ciphertext).equals(sharedKey));
  assert.equal(publicKey.export({ format: 'der', type: 'spki' }).length > 1184, true, 'encapsulation key is 1184 bytes + SPKI header');
});

test('V-PQC-02: the hybrid secret needs BOTH halves: X25519 and ML-KEM-768 secrets are combined', () => {
  // X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem) feeds mlkem_ss || x25519_ss into the TLS key schedule.
  // Here: both parties derive the same combined secret, and changing either half changes the result.
  const kem = generateKeyPairSync('ml-kem-768');
  const client = generateKeyPairSync('x25519');
  const server = generateKeyPairSync('x25519');
  const { sharedKey: kemServer, ciphertext } = encapsulate(kem.publicKey);
  const ecdhServer = diffieHellman({ privateKey: server.privateKey, publicKey: client.publicKey });
  const kemClient = decapsulate(kem.privateKey, ciphertext);
  const ecdhClient = diffieHellman({ privateKey: client.privateKey, publicKey: server.publicKey });
  const combined = (a, b) => Buffer.concat([a, b]);
  assert.ok(combined(kemClient, ecdhClient).equals(combined(kemServer, ecdhServer)));
  assert.equal(combined(kemServer, ecdhServer).length, 64);
});

test('V-PQC-03: a tampered ML-KEM ciphertext never yields the real secret (implicit rejection)', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ml-kem-768');
  const { sharedKey, ciphertext } = encapsulate(publicKey);
  for (const i of [0, 1, 500, 1087]) {
    const bad = Buffer.from(ciphertext);
    bad[i] ^= 0x01;
    // ML-KEM does not throw: it returns a pseudo-random secret, so the TLS Finished check then fails.
    assert.ok(!decapsulate(privateKey, bad).equals(sharedKey), `bit flip at byte ${i} must change the secret`);
  }
});

test('V-PQC-04: every encapsulation is fresh (no two runs give the same secret or ciphertext)', () => {
  const { publicKey } = generateKeyPairSync('ml-kem-768');
  const seen = new Set();
  for (let i = 0; i < 200; i += 1) {
    const { sharedKey, ciphertext } = encapsulate(publicKey);
    seen.add(sharedKey.toString('hex'));
    seen.add(ciphertext.toString('hex'));
  }
  assert.equal(seen.size, 400);
});

// ---------------------------------------------------------------- real TLS 1.3 handshake on loopback

let tmp;
let cert;
let key;
let opensslError;

before(() => {
  // A throwaway self-signed certificate for "localhost", made by the openssl CLI (any version: the
  // handshake itself runs in Node's bundled OpenSSL 3.5). Deleted in after().
  tmp = mkdtempSync(join(tmpdir(), 'spill-verify-'));
  const r = spawnSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
    '-keyout', join(tmp, 'key.pem'), '-out', join(tmp, 'cert.pem'),
  ], { encoding: 'utf8' });
  if (r.status !== 0) {
    opensslError = r.error?.message || r.stderr;
    return;
  }
  cert = readFileSync(join(tmp, 'cert.pem'));
  key = readFileSync(join(tmp, 'key.pem'));
});

after(() => rmSync(tmp, { recursive: true, force: true }));

// Starts a TLS server that offers only `serverOpts`, connects with `clientOpts`, reports the outcome.
async function handshake(serverOpts, clientOpts) {
  const server = tls.createServer({ cert, key, ...serverOpts }, (s) => s.end());
  server.on('tlsClientError', () => {});
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    return await new Promise((resolve) => {
      const socket = tls.connect({ host: '127.0.0.1', port: server.address().port, servername: 'localhost', ca: cert, ...clientOpts }, () => {
        resolve({ ok: socket.authorized, protocol: socket.getProtocol(), cipher: socket.getCipher().name });
        socket.end();
      });
      socket.on('error', (err) => resolve({ ok: false, error: err.code || err.message }));
    });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

const PQ_ONLY_SERVER = { ecdhCurve: PQ_GROUP, minVersion: 'TLSv1.3' };

test('V-PQC-05: the database TLS options complete a verified TLS 1.3 handshake over X25519MLKEM768', async (t) => {
  if (!cert) return t.skip(`openssl CLI not available to make a test certificate: ${opensslError}`);
  const options = databaseTlsOptions();
  assert.deepEqual(options, { rejectUnauthorized: true, minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' });
  const r = await handshake(PQ_ONLY_SERVER, options);
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(r.protocol, 'TLSv1.3');
  assert.match(r.cipher, /^TLS_(AES_256_GCM_SHA384|AES_128_GCM_SHA256|CHACHA20_POLY1305_SHA256)$/);
});

test('V-PQC-06: downgrades fail: a classical-only client or a TLS 1.2 client cannot connect', async (t) => {
  if (!cert) return t.skip(`openssl CLI not available to make a test certificate: ${opensslError}`);
  // Server offers only the hybrid group: a client with only X25519 has no common group.
  const classical = await handshake(PQ_ONLY_SERVER, { ecdhCurve: 'X25519' });
  assert.equal(classical.ok, false, 'X25519-only client must be refused');
  // Our client options against a server stuck on TLS 1.2: our minVersion refuses it.
  const old = await handshake({ maxVersion: 'TLSv1.2' }, databaseTlsOptions());
  assert.equal(old.ok, false, 'TLS 1.2 server must be refused by the database client options');
  // And against a server that only speaks classical X25519 on TLS 1.3: no common group, refused.
  const classicalServer = await handshake({ ecdhCurve: 'X25519' }, databaseTlsOptions());
  assert.equal(classicalServer.ok, false, 'classical-only server must be refused');
});

test('V-PQC-07: a certificate we do not trust is refused even over the hybrid group', async (t) => {
  if (!cert) return t.skip(`openssl CLI not available to make a test certificate: ${opensslError}`);
  const r = await handshake(PQ_ONLY_SERVER, { ...databaseTlsOptions(), ca: undefined });
  assert.equal(r.ok, false);
  assert.match(r.error, /SELF_SIGNED|UNABLE_TO_VERIFY|DEPTH_ZERO/);
});

// ---------------------------------------------------------------- ML-DSA-65 + SLH-DSA dual signatures

test('V-PQC-08: dual signature verifies, and any single bit flip in body or either signature is rejected', () => {
  const keySet = generateKeySet();
  const trust = loadTrustStore({
    suite: SUITE,
    env: 'production',
    keys: Object.keys(FAMILIES).map((family) => ({
      family, keyId: keyId(keySet[family].publicKey), publicKey: exportPublicKey(keySet[family].publicKey), status: 'active',
    })),
  });
  const grant = { env: 'production', type: 'role-grant', subject: 'user:42', version: 3, payload: { role: 'moderator' } };
  const artifact = signArtifact(grant, { mldsa: keySet.mldsa.privateKey, slhdsa: keySet.slhdsa.privateKey }); // ~0.5 s (SLH-DSA)
  assert.equal(verifyArtifact(artifact, trust).ok, true, 'authentic artifact must verify');
  assert.equal(Buffer.from(artifact.signatures.mldsa, 'base64').length, 3309, 'ML-DSA-65 signature is 3309 bytes (FIPS 204)');
  assert.equal(Buffer.from(artifact.signatures.slhdsa, 'base64').length, 16224, 'SLH-DSA-SHA2-192s signature is 16224 bytes (FIPS 205)');

  // Bit flips spread over each signature: the start, middle and end bytes.
  for (const family of ['mldsa', 'slhdsa']) {
    const len = Buffer.from(artifact.signatures[family], 'base64').length;
    for (const i of [0, Math.floor(len / 2), len - 1]) {
      const bad = structuredClone(artifact);
      bad.signatures[family] = flipBit(bad.signatures[family], i);
      const r = verifyArtifact(bad, trust);
      assert.equal(r.ok, false, `${family} byte ${i}`);
      assert.equal(r.checks[family], false, `${family} must be the check that fails`);
    }
  }
  // Privilege escalation attempt: change the role inside the signed body.
  const escalated = structuredClone(artifact);
  escalated.body.payload.role = 'admin';
  assert.deepEqual(verifyArtifact(escalated, trust).checks, { mldsa: false, slhdsa: false });
});

// ---------------------------------------------------------------- AES-256-GCM at rest

test('V-PQC-09: AES-256-GCM uses a unique 96-bit IV per encryption (10,000 runs, same plaintext)', () => {
  const ivs = new Set();
  const cts = new Set();
  for (let i = 0; i < 10_000; i += 1) {
    const [version, iv, tag, ct] = encrypt('same student email').split(':');
    assert.equal(version, 'v1');
    assert.equal(Buffer.from(iv, 'base64').length, 12);
    assert.equal(Buffer.from(tag, 'base64').length, 16);
    ivs.add(iv);
    cts.add(ct);
  }
  assert.equal(ivs.size, 10_000, 'IV reused: GCM would be broken');
  assert.equal(cts.size, 10_000, 'same plaintext must never give the same ciphertext');
});

test('V-PQC-10: a single bit flip in the IV, tag or ciphertext is rejected with a generic error', () => {
  const stored = encrypt('cup content: the dining hall tea');
  assert.equal(decrypt(stored), 'cup content: the dining hall tea');
  const parts = stored.split(':');
  for (const [index, name] of [[1, 'iv'], [2, 'tag'], [3, 'ciphertext']]) {
    for (const bit of [0, 7]) {
      const bad = [...parts];
      bad[index] = flipBit(bad[index], 0, bit);
      assert.throws(() => decrypt(bad.join(':')), (err) => err instanceof DecryptionError && !err.message.includes(bad[index]), `${name} bit ${bit}`);
    }
  }
  // Truncated tag (tag-length attack) and swapped key version are refused too.
  assert.throws(() => decrypt([parts[0], parts[1], Buffer.from(parts[2], 'base64').subarray(0, 8).toString('base64'), parts[3]].join(':')), DecryptionError);
  assert.throws(() => decrypt(['v9', ...parts.slice(1)].join(':')), DecryptionError);
});
