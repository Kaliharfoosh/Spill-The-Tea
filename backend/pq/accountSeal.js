// Encrypt-only sealing of account details (PQ-CKMS Days 4-5, docs/pq-kem-audit.md).
//
// The running app never needs to read a student's email, student ID, birth year, faculty, study
// year or gender back (audit finding 1). So the app gets only the account compartment's PUBLIC key
// and can seal these values, never open them. The private key is kept offline and is used only by
// scripts/pq-kem-offline.js (restore check, data-subject request). Even a full compromise of the
// backend and the database then can't read these fields.
//
// This module deliberately imports seal() and nothing that can decrypt; a test fails if it (or any
// other app file) ever imports open(), rewrap(), decapsulate or the offline key tool.
//
// Used by sign-up (routes/google.js) and "About you" / stats choice (routes/account.js) since schema
// v13 (Days 6-7), which also makes the database refuse anything but an envelope in these columns.
//
// Trust: the public keys come from keys/pq-kem-public.<env>.json, which is in git and deployed with
// the code (the same pattern as the PQ signature keys), never from the database. Each key's id must
// be the hash of its key, and exactly one account key must be active.

import { readFileSync } from 'node:fs';
import { createPublicKey } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { currentEnv } from './dualSign.js';
import { ENVIRONMENTS, KeyRegistry, SUITE, keyIdOf, seal } from './kemEnvelope.js';

export const ACCOUNT_FIELDS = Object.freeze(['email', 'student_id', 'birth_year', 'faculty', 'study_year', 'gender']);
// The users column for each field (schema v13 lets these hold only account envelopes).
export const ACCOUNT_COLUMNS = Object.freeze(Object.fromEntries(ACCOUNT_FIELDS.map((f) => [f, `${f}_enc`])));
const STATUSES = ['active', 'retired', 'revoked'];

export class KemTrustError extends Error {}

// Does this stored value look like an account envelope? A shape check only (for Admin Inspect and the
// restore check): it can't tell whether the value would open, which needs the offline private key.
export function isAccountEnvelope(value) {
  if (typeof value !== 'string' || !value.startsWith('{')) return false;
  try {
    const e = JSON.parse(value);
    return e?.v === 1 && e.suite === SUITE && e.compartment === 'account' && typeof e.resource === 'string' && typeof e.kem === 'string';
  } catch {
    return false;
  }
}

export function kemTrustFilePath(env, dir = 'keys') {
  if (!ENVIRONMENTS.includes(env)) throw new KemTrustError(`unknown environment "${env}"`);
  return `${dir}/pq-kem-public.${env}.json`;
}

// Turns the JSON trust file into a KeyRegistry. Refuses anything odd instead of skipping it.
export function loadKemTrust(json, expectedEnv) {
  if (json?.suite !== SUITE) throw new KemTrustError(`KEM trust file is not for suite ${SUITE}`);
  if (!ENVIRONMENTS.includes(json.env)) throw new KemTrustError('KEM trust file has no valid env');
  if (expectedEnv && json.env !== expectedEnv) throw new KemTrustError(`KEM trust file is for ${json.env}, not ${expectedEnv}`);
  if (!Array.isArray(json.keys)) throw new KemTrustError('KEM trust file has no keys list');
  const entries = json.keys.map((k) => {
    if (k?.compartment !== 'account') throw new KemTrustError('KEM trust file: only the account compartment is used so far');
    if (!STATUSES.includes(k.status)) throw new KemTrustError(`KEM trust file: key ${k.keyId} has a bad status`);
    let publicKey;
    try {
      publicKey = createPublicKey({ key: Buffer.from(k.publicKey, 'base64'), format: 'der', type: 'spki' });
    } catch {
      throw new KemTrustError(`KEM trust file: key ${k.keyId} is not a valid public key`);
    }
    if (publicKey.asymmetricKeyType !== 'ml-kem-768') throw new KemTrustError(`KEM trust file: key ${k.keyId} is not ML-KEM-768`);
    if (keyIdOf(publicKey) !== k.keyId) throw new KemTrustError(`KEM trust file: key id ${k.keyId} does not match its key`);
    return { keyId: k.keyId, compartment: 'account', env: json.env, publicKey, status: k.status };
  });
  const registry = new KeyRegistry(entries.map((e) => e.keyId));
  for (const e of entries) registry.add(e);
  return registry;
}

// Tests may point PQ_KEM_TRUST_DIR at a temporary folder; production never does, so the trusted keys
// can only come from the deployed code (same rule as PQ_TRUST_DIR in backend/roleGrants.js). It is a
// separate variable because the signature tests point PQ_TRUST_DIR at their own folders.
function trustDir() {
  if (process.env.PQ_KEM_TRUST_DIR && process.env.NODE_ENV !== 'production') return process.env.PQ_KEM_TRUST_DIR;
  return fileURLToPath(new URL('../../keys', import.meta.url));
}

const registries = new Map();
function registryFor(env) {
  if (!registries.has(env)) {
    const file = kemTrustFilePath(env, trustDir());
    let json;
    try {
      json = JSON.parse(readFileSync(file, 'utf8'));
    } catch (err) {
      throw new KemTrustError(
        err.code === 'ENOENT'
          ? `no account public key for "${env}" (${file}). Run: npm run pq-kem -- keys ${env}`
          : `can't read ${file}`,
      );
    }
    registries.set(env, loadKemTrust(json, env));
  }
  return registries.get(env);
}

// For tests that switch trust folders.
export function resetAccountSealCache() {
  registries.clear();
}

// Seals one account field of one user with the active account public key of `env`. Returns the
// envelope as a JSON string, ready to store. Throws if the field is unknown or there's no valid key.
// The migration passes the environment explicitly (it may run on a laptop against Neon); the app
// uses sealAccountField(), which takes the environment it runs in.
export function sealAccountFieldFor(env, userId, field, value) {
  if (!Number.isSafeInteger(userId) || userId < 1) throw new TypeError('userId must be a positive whole number');
  if (!ACCOUNT_FIELDS.includes(field)) throw new TypeError(`"${field}" is not an account field`);
  if (typeof value !== 'string') throw new TypeError('account values are strings');
  const publicEntry = registryFor(env).activeKey('account', env);
  return JSON.stringify(seal(value, { resource: `users/${userId}/${field}`, publicEntry }));
}

// The id of the active account key for `env`; throws (with what to do) if there is none. The v13
// migration calls it before changing anything.
export function activeAccountKeyId(env) {
  return registryFor(env).activeKey('account', env).keyId;
}

export function sealAccountField(userId, field, value) {
  return sealAccountFieldFor(currentEnv(), userId, field, value);
}
