// Post-quantum envelope encryption with compartment keys (PQ-CKMS, Mayan's plan, Days 2-3 PoC).
// See docs/pq-kem-audit.md for why it exists and what it does and doesn't protect.
//
// STATUS: proof of concept on synthetic data. Nothing in the app imports this module yet, and no
// production key, table or row is touched by it.
//
// How one value is sealed (all from node:crypto, Node 24.7+ with OpenSSL 3.5; no extra library):
//   1. A fresh random 32-byte data key (DEK) encrypts the value with AES-256-GCM.
//   2. ML-KEM-768 (FIPS 203) encapsulates to the compartment's PUBLIC key: a 32-byte shared secret
//      and a 1,088-byte KEM ciphertext.
//   3. HKDF-SHA384 (RFC 5869) turns the shared secret into a 32-byte key-encryption key (KEK), with a
//      random salt and a domain-separated "info" that includes the full context below.
//   4. AES-256-GCM wraps the DEK with the KEK.
//   5. The envelope keeps the KEM ciphertext, salt, both nonces and tags, the wrapped DEK, the data
//      ciphertext, and the context. Only the compartment's PRIVATE key can open it.
//
// The context (version, suite, environment, compartment, resource id) is written with canonicalize()
// (RFC 8785, the same encoder the PQ signature work uses) and bound into every layer: the HKDF info
// and the GCM additional data of both the wrap and the data. The key id is bound into the KEK and the
// wrap only, so a key rotation rewraps the 32-byte DEK and never re-encrypts the value. An envelope
// copied to another row, compartment or environment fails to open, even with the right key.
//
// Opening fails closed with one EnvelopeError for every problem (bad shape, unknown suite, wrong key,
// wrong context, any changed byte). ML-KEM never fails on a tampered KEM ciphertext: it returns a
// different, random-looking secret ("implicit rejection"), so the wrap's GCM tag is what catches it.
// Nothing secret is ever put in an error, a log line or the envelope.

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
} from 'node:crypto';
// encapsulate/decapsulate exist only from Node 24.7; read them from the namespace so this module still
// loads on an older Node (kemSupported() is then false and the tests skip instead of crashing).
import * as nodeCrypto from 'node:crypto';
import { canonicalize } from './canonical.js';

export const SUITE = 'MLKEM768-HKDFSHA384-A256GCM';
export const ENVELOPE_VERSION = 1;
export const COMPARTMENTS = Object.freeze(['account', 'content', 'moderation', 'audit']);
export const ENVIRONMENTS = Object.freeze(['local', 'preview', 'production']);

const KEM_CT_BYTES = 1088; // FIPS 203, ML-KEM-768
const DEK_BYTES = 32;
const SALT_BYTES = 32;
const NONCE_BYTES = 12; // 96-bit GCM nonces (SP 800-38D), fresh and random for every encryption
const TAG_BYTES = 16; // 128-bit GCM tags
const MAX_RESOURCE = 200;
const INFO_LABEL = 'spill-the-tea/pq-ckms/v1/kek';

// True when this Node can do ML-KEM (Node 24.7+ built with OpenSSL 3.5). The tests skip without it.
export function kemSupported() {
  try {
    if (typeof nodeCrypto.encapsulate !== 'function') return false;
    generateKeyPairSync('ml-kem-768');
    return typeof nodeCrypto.encapsulate === 'function' && typeof nodeCrypto.decapsulate === 'function';
  } catch {
    return false;
  }
}

// One error for everything that can go wrong when opening. `reason` is a short code for tests and
// for the PoC's evidence; it never carries key material or plaintext.
export class EnvelopeError extends Error {
  constructor(reason) {
    super('envelope rejected');
    this.name = 'EnvelopeError';
    this.reason = reason;
  }
}

// ---------- keys ----------

// The key id: the first 16 bytes of SHA-384 over the public key (SPKI DER), as hex. Anyone holding
// the public key can recompute it, so a swapped public key can't keep the old id.
export function keyIdOf(publicKey) {
  const der = publicKey.export({ format: 'der', type: 'spki' });
  return createHash('sha384').update(der).digest('hex').slice(0, 32);
}

// The key id of a private key, remembered per key object (hashing the public key costs more than the
// rest of open()). A WeakMap keeps nothing alive and holds no key bytes, only the public id.
const privateIds = new WeakMap();
function keyIdOfPrivate(privateKey) {
  let id = privateIds.get(privateKey);
  if (!id) {
    id = keyIdOf(createPublicKey(privateKey));
    privateIds.set(privateKey, id);
  }
  return id;
}

// A fresh ML-KEM-768 key pair for one compartment in one environment. The public half can be
// published; the private half must only ever exist where that compartment is decrypted.
export function generateCompartmentKey(compartment, env) {
  checkName(compartment, COMPARTMENTS, 'compartment');
  checkName(env, ENVIRONMENTS, 'environment');
  const { publicKey, privateKey } = generateKeyPairSync('ml-kem-768');
  return {
    public: { keyId: keyIdOf(publicKey), compartment, env, publicKey },
    privateKey,
  };
}

// PEM in and out, for the PoC to store keys outside this process (never in the repo or database).
export const exportPublicPem = (rec) => rec.publicKey.export({ format: 'pem', type: 'spki' });
export const exportPrivatePem = (key) => key.export({ format: 'pem', type: 'pkcs8' });
export const importPublicPem = (pem) => createPublicKey(pem);
export const importPrivatePem = (pem) => createPrivateKey(pem);

// ---------- public-key registry (Days 10-11 extend it with signed manifests) ----------

// Holds the public keys an encrypting service may use. Trust comes from the pinned key ids, which
// are configured outside the database (an env var or a signed manifest), not from the stored keys:
// a registry row whose key doesn't hash to a pinned id is refused (public-key substitution).
export class KeyRegistry {
  constructor(pinnedKeyIds) {
    this.pins = new Set(pinnedKeyIds);
    this.entries = new Map();
  }

  add({ keyId, compartment, env, publicKey, status = 'active' }) {
    if (!['active', 'retired', 'revoked'].includes(status)) throw new Error('unknown key status');
    this.entries.set(keyId, { keyId, compartment, env, publicKey, status });
  }

  setStatus(keyId, status) {
    const entry = this.entries.get(keyId);
    if (!entry) throw new Error('unknown key');
    if (!['active', 'retired', 'revoked'].includes(status)) throw new Error('unknown key status');
    entry.status = status;
  }

  // The one key new values in this compartment and environment must be sealed to.
  activeKey(compartment, env) {
    const active = [...this.entries.values()].filter((e) => e.compartment === compartment && e.env === env && e.status === 'active');
    if (active.length !== 1) throw new EnvelopeError(active.length ? 'several active keys' : 'no active key');
    const entry = active[0];
    if (!this.pins.has(entry.keyId)) throw new EnvelopeError('key not pinned');
    if (keyIdOf(entry.publicKey) !== entry.keyId) throw new EnvelopeError('public key substituted');
    return entry;
  }
}

// ---------- sealing and opening ----------

// The context, as canonical bytes (RFC 8785). The data layer is bound to the resource context; the
// KEK and the wrap are bound to the resource context PLUS the key id.
function contextBytes({ compartment, env, resource }, keyId) {
  const ctx = { compartment, env, resource, suite: SUITE, v: ENVELOPE_VERSION };
  if (keyId !== undefined) ctx.keyId = keyId;
  return Buffer.from(canonicalize(ctx), 'utf8');
}

function aad(purpose, context) {
  return Buffer.concat([Buffer.from(`${INFO_LABEL}/${purpose}\0`, 'utf8'), context]);
}

function deriveKek(sharedSecret, salt, context) {
  const info = Buffer.concat([Buffer.from(`${INFO_LABEL}\0`, 'utf8'), context]);
  return Buffer.from(hkdfSync('sha384', sharedSecret, salt, info, 32));
}

function gcmEncrypt(key, plaintext, additional) {
  const iv = randomBytes(NONCE_BYTES);
  const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(additional);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv, ct, tag: cipher.getAuthTag() };
}

function gcmDecrypt(key, { iv, ct, tag }, additional, reason) {
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
    decipher.setAAD(additional);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    throw new EnvelopeError(reason);
  }
}

// Wraps a DEK for one public key: fresh encapsulation, fresh salt, fresh nonce.
function wrapDek(dek, publicEntry, context) {
  const { sharedKey, ciphertext } = nodeCrypto.encapsulate(publicEntry.publicKey);
  const salt = randomBytes(SALT_BYTES);
  const kek = deriveKek(sharedKey, salt, context);
  try {
    const w = gcmEncrypt(kek, dek, aad('wrap', context));
    return { kem: ciphertext, salt, wrapIv: w.iv, wrapped: w.ct, wrapTag: w.tag };
  } finally {
    kek.fill(0);
    sharedKey.fill(0);
  }
}

function unwrapDek(env, privateKey, context) {
  const sharedKey = nodeCrypto.decapsulate(privateKey, env.kem); // never throws on a tampered KEM ciphertext
  const kek = deriveKek(sharedKey, env.salt, context);
  try {
    return gcmDecrypt(kek, { iv: env.wrapIv, ct: env.wrapped, tag: env.wrapTag }, aad('wrap', context), 'unwrap failed');
  } finally {
    kek.fill(0);
    sharedKey.fill(0);
  }
}

// Seals one value (string or Buffer) for one resource, e.g. resource "users/42/email".
// publicEntry is a registry entry (KeyRegistry.activeKey) or generateCompartmentKey().public.
export function seal(plaintext, { resource, publicEntry }) {
  const data = typeof plaintext === 'string' ? Buffer.from(plaintext, 'utf8') : plaintext;
  if (!Buffer.isBuffer(data)) throw new TypeError('seal() takes a string or a Buffer');
  checkResource(resource);
  const { compartment, env, keyId } = publicEntry;
  checkName(compartment, COMPARTMENTS, 'compartment');
  checkName(env, ENVIRONMENTS, 'environment');
  const dataContext = contextBytes({ compartment, env, resource });
  const wrapContext = contextBytes({ compartment, env, resource }, keyId);

  const dek = randomBytes(DEK_BYTES);
  try {
    const body = gcmEncrypt(dek, data, aad('data', dataContext));
    const wrap = wrapDek(dek, publicEntry, wrapContext);
    return toEnvelope({ compartment, env, resource, keyId }, wrap, body);
  } finally {
    dek.fill(0);
  }
}

// Opens an envelope. `expect` is what the CALLER says this value is (the row it was read from, the
// compartment this service serves, its environment): it is never taken from the envelope alone.
export function open(envelope, { privateKey, expect }) {
  const env = parseEnvelope(envelope);
  if (env.resource !== expect.resource) throw new EnvelopeError('wrong resource');
  if (env.compartment !== expect.compartment) throw new EnvelopeError('wrong compartment');
  if (env.env !== expect.env) throw new EnvelopeError('wrong environment');
  if (privateKey?.type !== 'private') throw new EnvelopeError('not a private key');
  if (keyIdOfPrivate(privateKey) !== env.keyId) throw new EnvelopeError('wrong key');

  const dek = unwrapDek(env, privateKey, contextBytes(env, env.keyId));
  try {
    return gcmDecrypt(dek, { iv: env.iv, ct: env.ct, tag: env.tag }, aad('data', contextBytes(env)), 'data failed').toString('utf8');
  } finally {
    dek.fill(0);
  }
}

// Key rotation (Days 10-11 build on this): moves an envelope to a new key of the same compartment
// and environment WITHOUT re-encrypting the value. The DEK is unwrapped with the old private key and
// wrapped again with a fresh encapsulation, salt and nonce for the new key; the data ciphertext,
// nonce and tag stay exactly as they were. (The value is decrypted once in memory, only to check that
// this DEK really belongs to this data, and thrown away.) Rewrapping can't undo a past leak of the old private key
// (the old envelopes may already have been copied), so a compromised key also means re-encrypting.
export function rewrap(envelope, { oldPrivateKey, newPublicEntry, expect }) {
  const env = parseEnvelope(envelope);
  if (env.resource !== expect.resource) throw new EnvelopeError('wrong resource');
  if (env.compartment !== expect.compartment) throw new EnvelopeError('wrong compartment');
  if (env.env !== expect.env) throw new EnvelopeError('wrong environment');
  if (newPublicEntry.compartment !== env.compartment || newPublicEntry.env !== env.env) {
    throw new EnvelopeError('rotation must stay in the same compartment and environment');
  }
  if (oldPrivateKey?.type !== 'private') throw new EnvelopeError('not a private key');
  if (keyIdOfPrivate(oldPrivateKey) !== env.keyId) throw new EnvelopeError('wrong key');

  const dek = unwrapDek(env, oldPrivateKey, contextBytes(env, env.keyId));
  try {
    // Check the DEK really opens this value before moving it (decrypt-and-discard; nothing is kept).
    gcmDecrypt(dek, { iv: env.iv, ct: env.ct, tag: env.tag }, aad('data', contextBytes(env)), 'data failed').fill(0);
    const wrap = wrapDek(dek, newPublicEntry, contextBytes(env, newPublicEntry.keyId));
    return toEnvelope({ ...env, keyId: newPublicEntry.keyId }, wrap, { iv: env.iv, ct: env.ct, tag: env.tag });
  } finally {
    dek.fill(0);
  }
}

// ---------- envelope shape ----------

const b64 = (buf) => buf.toString('base64url');
const FIELDS = ['v', 'suite', 'env', 'compartment', 'resource', 'keyId', 'kem', 'salt', 'wrapIv', 'wrapped', 'wrapTag', 'iv', 'ct', 'tag'];

function toEnvelope(meta, wrap, body) {
  return {
    v: ENVELOPE_VERSION,
    suite: SUITE,
    env: meta.env,
    compartment: meta.compartment,
    resource: meta.resource,
    keyId: meta.keyId,
    kem: b64(wrap.kem),
    salt: b64(wrap.salt),
    wrapIv: b64(wrap.wrapIv),
    wrapped: b64(wrap.wrapped),
    wrapTag: b64(wrap.wrapTag),
    iv: b64(body.iv),
    ct: b64(body.ct),
    tag: b64(body.tag),
  };
}

// Strict: exactly these fields, known version and suite, exact byte lengths. Anything else is refused
// before any key is used.
function parseEnvelope(e) {
  if (!e || typeof e !== 'object' || Array.isArray(e)) throw new EnvelopeError('malformed');
  const keys = Object.keys(e).sort();
  if (keys.length !== FIELDS.length || !FIELDS.every((f) => Object.hasOwn(e, f))) throw new EnvelopeError('malformed');
  if (e.v !== ENVELOPE_VERSION) throw new EnvelopeError('unknown version');
  if (e.suite !== SUITE) throw new EnvelopeError('unknown suite');
  if (!COMPARTMENTS.includes(e.compartment) || !ENVIRONMENTS.includes(e.env)) throw new EnvelopeError('malformed');
  if (typeof e.resource !== 'string' || !isResource(e.resource)) throw new EnvelopeError('malformed');
  if (typeof e.keyId !== 'string' || !/^[0-9a-f]{32}$/.test(e.keyId)) throw new EnvelopeError('malformed');
  const bytes = (field, length) => {
    if (typeof e[field] !== 'string' || !/^[A-Za-z0-9_-]*$/.test(e[field])) throw new EnvelopeError('malformed');
    const buf = Buffer.from(e[field], 'base64url');
    if (length !== undefined && buf.length !== length) throw new EnvelopeError('malformed');
    return buf;
  };
  return {
    v: e.v,
    suite: e.suite,
    env: e.env,
    compartment: e.compartment,
    resource: e.resource,
    keyId: e.keyId,
    kem: bytes('kem', KEM_CT_BYTES),
    salt: bytes('salt', SALT_BYTES),
    wrapIv: bytes('wrapIv', NONCE_BYTES),
    wrapped: bytes('wrapped', DEK_BYTES),
    wrapTag: bytes('wrapTag', TAG_BYTES),
    iv: bytes('iv', NONCE_BYTES),
    ct: bytes('ct'),
    tag: bytes('tag', TAG_BYTES),
  };
}

function isResource(r) {
  return r.length > 0 && r.length <= MAX_RESOURCE && /^[a-z0-9_]+(\/[A-Za-z0-9_-]+)+$/.test(r);
}

function checkResource(r) {
  if (typeof r !== 'string' || !isResource(r)) throw new TypeError('resource must look like "users/42/email"');
}

function checkName(value, allowed, what) {
  if (!allowed.includes(value)) throw new TypeError(`unknown ${what}`);
}
