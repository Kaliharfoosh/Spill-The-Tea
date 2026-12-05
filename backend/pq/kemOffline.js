// The OFFLINE side of the account compartment (PQ-CKMS Days 4-5, docs/pq-kem-audit.md).
// Used only by scripts/pq-kem-offline.js on a team member's laptop. The app never imports this file
// (a test checks that), so the running backend has no code path that can unlock the private key.
//
// The private key file: the ML-KEM-768 private key (PKCS#8 DER) encrypted with AES-256-GCM under a
// key derived from a passphrase with scrypt (N = 2^17, r = 8, p = 1: about 128 MB and a fraction of
// a second per try, which makes guessing slow). The header (format, env, compartment, key id, KDF
// settings) is the GCM additional data, so changing any of it makes the file refuse to unlock.
// Nothing here prints or logs a key or a passphrase.

import { createCipheriv, createDecipheriv, createPrivateKey, createPublicKey, randomBytes, scryptSync } from 'node:crypto';
import { relative, isAbsolute, resolve } from 'node:path';
import { canonicalize } from './canonical.js';
import { COMPARTMENTS, ENVIRONMENTS, keyIdOf } from './kemEnvelope.js';

export const PRIVATE_FORMAT = 'spill-the-tea/pq-kem-private/v1';
const KDF = Object.freeze({ name: 'scrypt', N: 2 ** 17, r: 8, p: 1 });
const MAXMEM = 256 * 1024 * 1024;
export const MIN_PASSPHRASE = 12;

export class OfflineKeyError extends Error {}

export function checkPassphrase(passphrase) {
  if (typeof passphrase !== 'string' || passphrase.length < MIN_PASSPHRASE) {
    throw new OfflineKeyError(`the passphrase must be at least ${MIN_PASSPHRASE} characters`);
  }
  if (passphrase.length > 1024) throw new OfflineKeyError('the passphrase is too long');
}

function header({ env, compartment, keyId, salt }) {
  return { compartment, env, format: PRIVATE_FORMAT, kdf: { ...KDF, salt }, keyId };
}

function deriveFileKey(passphrase, salt) {
  return scryptSync(passphrase.normalize('NFC'), Buffer.from(salt, 'base64url'), 32, { N: KDF.N, r: KDF.r, p: KDF.p, maxmem: MAXMEM });
}

// Returns the object to write to the private key file.
export function protectPrivateKey(privateKey, passphrase, { env, compartment }) {
  checkPassphrase(passphrase);
  if (!ENVIRONMENTS.includes(env) || !COMPARTMENTS.includes(compartment)) throw new OfflineKeyError('unknown environment or compartment');
  const keyId = keyIdOf(createPublicKey(privateKey));
  const salt = randomBytes(16).toString('base64url');
  const head = header({ env, compartment, keyId, salt });
  const fileKey = deriveFileKey(passphrase, salt);
  const der = privateKey.export({ format: 'der', type: 'pkcs8' });
  try {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', fileKey, iv, { authTagLength: 16 });
    cipher.setAAD(Buffer.from(canonicalize(head), 'utf8'));
    const ct = Buffer.concat([cipher.update(der), cipher.final()]);
    return { ...head, iv: iv.toString('base64url'), ct: ct.toString('base64url'), tag: cipher.getAuthTag().toString('base64url') };
  } finally {
    fileKey.fill(0);
    der.fill(0);
  }
}

// Unlocks a private key file. Every failure (wrong passphrase, changed file, wrong env) gives the
// same message, so the error doesn't tell a guesser which part was wrong.
export function unlockPrivateKey(file, passphrase, expected) {
  const fail = () => new OfflineKeyError('could not unlock the private key (wrong passphrase, wrong file, or the file was changed)');
  if (file?.format !== PRIVATE_FORMAT || file?.kdf?.name !== 'scrypt' || file.kdf.N !== KDF.N || file.kdf.r !== KDF.r || file.kdf.p !== KDF.p) throw fail();
  if (expected?.env && file.env !== expected.env) throw new OfflineKeyError(`this private key is for ${file.env}, not ${expected.env}`);
  if (expected?.compartment && file.compartment !== expected.compartment) throw new OfflineKeyError(`this private key is for the ${file.compartment} compartment`);
  if (typeof passphrase !== 'string' || passphrase.length === 0) throw fail();
  const head = header({ env: file.env, compartment: file.compartment, keyId: file.keyId, salt: file.kdf.salt });
  let fileKey;
  let der;
  try {
    fileKey = deriveFileKey(passphrase, file.kdf.salt);
    const decipher = createDecipheriv('aes-256-gcm', fileKey, Buffer.from(file.iv, 'base64url'), { authTagLength: 16 });
    decipher.setAAD(Buffer.from(canonicalize(head), 'utf8'));
    decipher.setAuthTag(Buffer.from(file.tag, 'base64url'));
    der = Buffer.concat([decipher.update(Buffer.from(file.ct, 'base64url')), decipher.final()]);
    const privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
    if (keyIdOf(createPublicKey(privateKey)) !== file.keyId) throw new Error('key id');
    return privateKey;
  } catch {
    throw fail();
  } finally {
    fileKey?.fill(0);
    der?.fill(0);
  }
}

// True when `path` is inside `folder` (used to refuse writing a private key into the repository).
export function isInside(path, folder) {
  const rel = relative(resolve(folder), resolve(path));
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

// Reads a passphrase from the terminal without showing it. PQ_KEM_PASSPHRASE is accepted for the
// automated tests only; typing it is safer (it doesn't end up in shell history).
export async function askPassphrase(question) {
  if (process.env.PQ_KEM_PASSPHRASE) return process.env.PQ_KEM_PASSPHRASE;
  const { stdin, stdout } = process;
  if (!stdin.isTTY) throw new OfflineKeyError('run this in a terminal so the passphrase can be typed (it is not shown)');
  stdout.write(question);
  stdin.setRawMode(true);
  stdin.resume();
  stdin.setEncoding('utf8');
  return new Promise((resolvePromise) => {
    let value = '';
    const finish = (result) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.removeListener('data', onData);
      stdout.write('\n');
      resolvePromise(result);
    };
    function onData(chunk) {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') return finish(value);
        if (ch === '\u0003') { // Ctrl+C
          finish('');
          process.exit(130);
        }
        if (ch === '\u007f' || ch === '\b') value = value.slice(0, -1);
        else value += ch;
      }
      return undefined;
    }
    stdin.on('data', onData);
  });
}
