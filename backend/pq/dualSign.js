// Dual-family post-quantum signatures (PQ-ACIL Milestone A, docs/pq-signatures-plan.md,
// explainer in docs/pq-signatures.md).
//
// Every artifact is signed twice, by two unrelated kinds of mathematics:
//   ML-DSA-65          (NIST FIPS 204, lattice)     fast, 3.3 KB signatures
//   SLH-DSA-SHA2-192s  (NIST FIPS 205, hash-based)  slow to sign (~0.5 s), 16 KB signatures, but its
//                                                   security rests only on SHA-2
// and is accepted only if BOTH signatures verify (2 of 2). A forger must break both families, so a
// future attack on lattices alone, or a leak of one private key alone, is not enough (PQ-09, PQ-10).
// It does NOT help if a thief copies both private keys: that is what revocation is for.
//
// What gets signed (the "body"):
//   { context, suite, env, type, subject, version, keyIds: { mldsa, slhdsa }, payload }
// The body is turned into bytes with canonicalize() (RFC 8785 subset), and BOTH algorithms sign the
// SAME bytes. Binding every field stops these attacks:
//   context  - a signature made for something else (another app, another protocol) can't be reused
//   suite    - downgrade: an artifact can't claim "one family is enough" (PQ-15)
//   env      - a preview artifact is refused in production (PQ-13)
//   type, subject - a grant for user 7 can't be moved to user 8, or used as a different kind of record
//   version  - an older, once-valid artifact can be refused (replay / rollback, PQ-08)
//   keyIds   - which pinned keys must have signed it; a swapped key fails (PQ-07)
//
// The verifier never takes the algorithm from the artifact. It comes from the pinned public key in
// keys/pq-public.<env>.json (outside the database), the same lesson as JWT "alg: none" (ASVS-SESS-03).
// Pure Node: node:crypto has ML-DSA and SLH-DSA since OpenSSL 3.5. No npm package.
import { readFileSync } from 'node:fs';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { canonicalize } from './canonical.js';

export const CONTEXT = 'SpillTheTea/PQ-ACIL/v1';
export const SUITE = 'ml-dsa-65+slh-dsa-sha2-192s';
// Family name in our files -> algorithm name in node:crypto.
export const FAMILIES = Object.freeze({ mldsa: 'ml-dsa-65', slhdsa: 'slh-dsa-sha2-192s' });
export const ENVIRONMENTS = Object.freeze(['local', 'preview', 'production']);

export class PqError extends Error {}

// Which environment's keys this process uses. Vercel sets VERCEL_ENV; anything else (a laptop,
// `vercel dev`, CI) is "local", so local keys can never sign something production would accept.
export function currentEnv(env = process.env) {
  return env.VERCEL_ENV === 'production' || env.VERCEL_ENV === 'preview' ? env.VERCEL_ENV : 'local';
}

// ---------- runtime support ----------

let support; // worked out once per process: SLH-DSA key generation takes ~50 ms

// { 'ml-dsa-65': true, 'slh-dsa-sha2-192s': true } on Node 24 with OpenSSL 3.5. Shown by
// /api/health so a Vercel preview proves its runtime has both (plan step A7, risk R5).
export function pqSupport() {
  if (!support) {
    support = {};
    for (const alg of Object.values(FAMILIES)) {
      try {
        generateKeyPairSync(alg);
        support[alg] = true;
      } catch {
        support[alg] = false;
      }
    }
  }
  return { ...support };
}

function requireSupport() {
  const missing = Object.entries(pqSupport()).filter(([, ok]) => !ok).map(([alg]) => alg);
  if (missing.length) {
    throw new PqError(`This Node.js has no ${missing.join(' / ')}: use Node 24 built with OpenSSL 3.5 or newer.`);
  }
}

// ---------- keys ----------

// Short, stable name for a public key: first 16 hex characters of SHA-256 over its DER encoding.
// Recomputed whenever a trust file is loaded, so a key can't be given another key's name.
// Accepts a public key, or a private key (its public half is derived from it).
const publicHalf = (key) => (key.type === 'public' ? key : createPublicKey(key));

export function keyId(key) {
  const der = publicHalf(key).export({ format: 'der', type: 'spki' });
  return createHash('sha256').update(der).digest('hex').slice(0, 16);
}

// A fresh key pair for each family: { mldsa: { publicKey, privateKey }, slhdsa: { ... } } (KeyObjects).
export function generateKeySet() {
  requireSupport();
  return Object.fromEntries(Object.entries(FAMILIES).map(([family, alg]) => [family, generateKeyPairSync(alg)]));
}

export const exportPrivateKey = (key) => key.export({ format: 'der', type: 'pkcs8' }).toString('base64');
export const exportPublicKey = (key) => publicHalf(key).export({ format: 'der', type: 'spki' }).toString('base64');

// Env var for each family's private key (base64 PKCS#8). Only in .env / Vercel, never Neon or git.
export const PRIVATE_KEY_VARS = Object.freeze({ mldsa: 'PQ_MLDSA_PRIVATE_KEY', slhdsa: 'PQ_SLHDSA_PRIVATE_KEY' });

// Reads both private keys from the environment. Errors name the variable, never its value.
export function loadPrivateKeys(env = process.env) {
  requireSupport();
  const keys = {};
  for (const [family, alg] of Object.entries(FAMILIES)) {
    const name = PRIVATE_KEY_VARS[family];
    if (!env[name]) throw new PqError(`${name} is not set (run: npm run pq-keys -- <env>)`);
    let key;
    try {
      key = createPrivateKey({ key: Buffer.from(env[name], 'base64'), format: 'der', type: 'pkcs8' });
    } catch {
      throw new PqError(`${name} is not a valid private key`);
    }
    if (key.asymmetricKeyType !== alg) throw new PqError(`${name} must be a ${alg} key`);
    keys[family] = key;
  }
  return keys;
}

// ---------- trust file: the pinned public keys (keys/pq-public.<env>.json) ----------

// Turns the JSON trust file into { env, keys: Map(keyId -> { family, publicKey, status }) }.
// Refuses anything odd instead of skipping it: a trust file is small and written by us.
export function loadTrustStore(json) {
  if (json?.suite !== SUITE) throw new PqError(`trust file is not for suite ${SUITE}`);
  if (!ENVIRONMENTS.includes(json.env)) throw new PqError('trust file has no valid env');
  if (!Array.isArray(json.keys)) throw new PqError('trust file has no keys list');
  const keys = new Map();
  for (const entry of json.keys) {
    const alg = FAMILIES[entry?.family];
    if (!alg) throw new PqError(`trust file: unknown family "${entry?.family}"`);
    if (!['active', 'revoked'].includes(entry.status)) throw new PqError(`trust file: key ${entry.keyId} has a bad status`);
    let publicKey;
    try {
      publicKey = createPublicKey({ key: Buffer.from(entry.publicKey, 'base64'), format: 'der', type: 'spki' });
    } catch {
      throw new PqError(`trust file: key ${entry.keyId} is not a valid public key`);
    }
    if (publicKey.asymmetricKeyType !== alg) throw new PqError(`trust file: key ${entry.keyId} is not ${alg}`);
    if (keyId(publicKey) !== entry.keyId) throw new PqError(`trust file: key id ${entry.keyId} does not match its key`);
    keys.set(entry.keyId, { family: entry.family, publicKey, status: entry.status });
  }
  return { env: json.env, keys };
}

export function trustFilePath(env, dir = 'keys') {
  if (!ENVIRONMENTS.includes(env)) throw new PqError(`unknown environment "${env}"`);
  return `${dir}/pq-public.${env}.json`;
}

export function readTrustStore(env, dir = 'keys') {
  return loadTrustStore(JSON.parse(readFileSync(trustFilePath(env, dir), 'utf8')));
}

// ---------- sign ----------

const TYPE_RE = /^[a-z][a-z0-9-]{0,39}$/;

function buildBody({ env, type, subject, version, payload, keyIds }) {
  if (!ENVIRONMENTS.includes(env)) throw new PqError(`unknown environment "${env}"`);
  if (!TYPE_RE.test(type ?? '')) throw new PqError('type must be lower-case letters, digits and dashes');
  if (typeof subject !== 'string' || subject.length < 1 || subject.length > 64) throw new PqError('subject must be 1-64 characters');
  if (!Number.isSafeInteger(version) || version < 0) throw new PqError('version must be a whole number >= 0');
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) throw new PqError('payload must be an object');
  return { context: CONTEXT, suite: SUITE, env, type, subject, version, keyIds, payload };
}

const bytesOf = (body) => Buffer.from(canonicalize(body), 'utf8');

// Signs one artifact with both families. privateKeys = { mldsa, slhdsa } from loadPrivateKeys() or
// generateKeySet(). Returns { body, signatures: { mldsa, slhdsa } } (signatures base64), ready to store.
export function signArtifact(fields, privateKeys) {
  const keyIds = {};
  for (const [family, alg] of Object.entries(FAMILIES)) {
    if (privateKeys?.[family]?.asymmetricKeyType !== alg) throw new PqError(`${family} private key must be ${alg}`);
    keyIds[family] = keyId(privateKeys[family]);
  }
  const body = buildBody({ ...fields, keyIds });
  const bytes = bytesOf(body);
  const signatures = {};
  for (const family of Object.keys(FAMILIES)) {
    signatures[family] = sign(null, bytes, privateKeys[family]).toString('base64');
  }
  return { body, signatures };
}

// ---------- verify ----------

const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

// Checks an artifact against the pinned trust store. Returns
//   { ok, checks: { mldsa: true|false|null, slhdsa: true|false|null }, reasons: [...] }
// ok is true ONLY when there are no reasons AND both signatures verified. Both signatures are always
// checked, even after the first fails, so the PoC can show which family caught what.
// expect (optional): { env, type, subject, version, minVersion } the caller requires.
export function verifyArtifact(artifact, trust, expect = {}) {
  const reasons = [];
  const checks = { mldsa: null, slhdsa: null };
  const body = artifact?.body;
  const signatures = artifact?.signatures;

  if (!body || typeof body !== 'object' || !signatures || typeof signatures !== 'object') {
    return { ok: false, checks, reasons: ['not an artifact'] };
  }
  const extra = Object.keys(artifact).filter((k) => k !== 'body' && k !== 'signatures');
  if (extra.length) reasons.push(`unexpected field(s): ${extra.join(', ')}`);

  if (body.context !== CONTEXT) reasons.push('wrong context');
  if (body.suite !== SUITE) reasons.push(`suite must be ${SUITE}`); // downgrade (PQ-15)
  if (body.env !== trust.env) reasons.push(`signed for ${body.env}, this is ${trust.env}`); // PQ-13
  if (expect.env && body.env !== expect.env) reasons.push(`expected env ${expect.env}`);
  if (expect.type && body.type !== expect.type) reasons.push(`expected type ${expect.type}`);
  if (expect.subject && body.subject !== expect.subject) reasons.push(`expected subject ${expect.subject}`);
  if (expect.version !== undefined && body.version !== expect.version) reasons.push(`expected version ${expect.version}`);
  if (expect.minVersion !== undefined && !(body.version >= expect.minVersion)) reasons.push(`version older than ${expect.minVersion}`); // PQ-08

  const unknownSigs = Object.keys(signatures).filter((family) => !(family in FAMILIES));
  if (unknownSigs.length) reasons.push(`unknown signature(s): ${unknownSigs.join(', ')}`);

  let bytes;
  try {
    bytes = bytesOf(body);
  } catch (err) {
    reasons.push(`body cannot be canonicalized: ${err.message}`);
    return { ok: false, checks, reasons };
  }

  for (const family of Object.keys(FAMILIES)) {
    const id = body.keyIds?.[family];
    const key = trust.keys.get(id);
    const sig = signatures[family];
    if (!key || key.family !== family) {
      reasons.push(`${family}: key ${id ?? '(none)'} is not trusted`); // PQ-07
    } else if (key.status !== 'active') {
      reasons.push(`${family}: key ${id} is revoked`); // PQ-14
    }
    if (typeof sig !== 'string' || !BASE64_RE.test(sig)) {
      reasons.push(`${family}: signature missing`); // PQ-04, PQ-05
      continue;
    }
    if (!key || key.family !== family) continue;
    try {
      checks[family] = verify(null, bytes, key.publicKey, Buffer.from(sig, 'base64'));
    } catch {
      checks[family] = false;
    }
    if (!checks[family]) reasons.push(`${family}: signature does not verify`);
  }

  const ok = reasons.length === 0 && checks.mldsa === true && checks.slhdsa === true; // 2 of 2, never OR
  return { ok, checks, reasons };
}
