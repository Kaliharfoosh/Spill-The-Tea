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
// STATUS: built and tested, not yet called by any route. Days 6-7 switch the account columns over
// (schema change, reviewed by Habiba first).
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
const STATUSES = ['active', 'retired', 'revoked'];

export class KemTrustError extends Error {}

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

// Tests may point PQ_TRUST_DIR at a temporary folder; production never does, so the trusted keys can
// only come from the deployed code (same rule as backend/roleGrants.js).
function trustDir() {
  if (process.env.PQ_TRUST_DIR && process.env.NODE_ENV !== 'production') return process.env.PQ_TRUST_DIR;
  return fileURLToPath(new URL('../../keys', import.meta.url));
}

let cached;
function registry() {
  if (!cached) {
    const env = currentEnv();
    cached = { env, registry: loadKemTrust(JSON.parse(readFileSync(kemTrustFilePath(env, trustDir()), 'utf8')), env) };
  }
  return cached;
}

// For tests that switch trust folders.
export function resetAccountSealCache() {
  cached = undefined;
}

// Seals one account field of one user with the active account public key. Returns the envelope as
// a JSON string, ready to store. Throws if the field is unknown or there's no valid active key.
export function sealAccountField(userId, field, value) {
  if (!Number.isSafeInteger(userId) || userId < 1) throw new TypeError('userId must be a positive whole number');
  if (!ACCOUNT_FIELDS.includes(field)) throw new TypeError(`"${field}" is not an account field`);
  if (typeof value !== 'string') throw new TypeError('account values are strings');
  const { env, registry: reg } = registry();
  const publicEntry = reg.activeKey('account', env);
  return JSON.stringify(seal(value, { resource: `users/${userId}/${field}`, publicEntry }));
}
