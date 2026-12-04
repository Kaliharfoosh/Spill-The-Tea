// Crypto module (WP 1.4, Task A). The only file that touches encryption keys.
// Every route that stores or reads sensitive data calls these helpers, so data-at-rest
// security can be checked in one place. Uses only Node's built-in node:crypto.
//
//   encrypt / decrypt    AES-256-GCM for email, student ID, TOTP secret, cup content.
//   authorTag            "I wrote this cup" without storing who wrote it (CLAUDE.md rule 1).
//   reporterTag          one report per person per cup, reporter stays anonymous (rule 8).
//   reactionTag          one reaction per person per cup, reactor stays anonymous.
//   blindIndex           "is this email taken?" even though emails are encrypted.
//   witnessTag           one "I saw this" per person per cup, witness stays anonymous.
//   googleSubTag         finds a student's account from their Google sign-in, without storing Google's id.
//   safeEqual            constant-time compare of two tags.
//
// Keys come only from env vars (DATA_KEY, PEPPER), never the database or the repo.
// Generate them with: node scripts/gen-keys.js
//
// Key versions (WP 5.2, key rotation). Every ciphertext starts with the version of the key that made
// it ("v1:", "v2:" ...). DATA_KEY_VERSION says which version DATA_KEY is (1 if not set). During a
// rotation, DATA_KEY_PREVIOUS holds the old key, so values still marked with the previous version
// can be read while scripts/rotate-data-key.js re-encrypts them. New values always use DATA_KEY.
// Steps: docs/key-rotation.md.
import { createCipheriv, createDecipheriv, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const ALGORITHM = 'aes-256-gcm';
const KEY_BYTES = 32; // 256-bit key
const IV_BYTES = 12; // 96-bit IV: the size GCM is designed for
const TAG_BYTES = 16; // 128-bit authentication tag: the full, strongest GCM tag

// Strict base64: Node's decoder silently skips bad characters and ignores spare bits,
// so two different strings could decode to the same bytes. Re-encoding and comparing
// means a changed character is always noticed (part of the tamper check).
function fromBase64(text, what) {
  const bytes = Buffer.from(text, 'base64');
  if (bytes.toString('base64') !== text) throw new Error(`${what} is not valid base64`);
  return bytes;
}

// Read a key from the environment on every call (cheap), so a missing key fails loudly
// at the first use instead of the app quietly running without encryption.
// Error messages name the variable but never print its value.
function loadKey(name) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set. Run "node scripts/gen-keys.js" and put it in .env`);
  let key;
  try {
    key = fromBase64(value.trim(), name);
  } catch {
    throw new Error(`${name} must be base64. Run "node scripts/gen-keys.js" for a valid one`);
  }
  if (key.length !== KEY_BYTES) throw new Error(`${name} must be ${KEY_BYTES} bytes (base64), got ${key.length}`);
  return key;
}

function dataKey() {
  const key = loadKey('DATA_KEY');
  // Two jobs, two keys: if one leaks, the other still protects its data.
  if (key.equals(loadKey('PEPPER'))) throw new Error('DATA_KEY and PEPPER must be different keys');
  return key;
}

// The version number of DATA_KEY: a plain whole number, 1 when DATA_KEY_VERSION isn't set.
function keyVersion() {
  const raw = (process.env.DATA_KEY_VERSION ?? '1').trim() || '1';
  if (!/^[1-9][0-9]{0,3}$/.test(raw)) throw new Error('DATA_KEY_VERSION must be a whole number such as 1 or 2');
  return Number(raw);
}

// The label new values get, e.g. "v2". The rotation script uses it to find values still to re-encrypt.
export function currentKeyVersion() {
  return `v${keyVersion()}`;
}

// The key for a stored value's version: DATA_KEY for the current version, DATA_KEY_PREVIOUS (if set)
// for the one before it, and nothing for anything else. Older keys are retired for good.
function keyFor(label) {
  const current = keyVersion();
  const match = /^v([1-9][0-9]{0,3})$/.exec(label);
  if (!match) return null;
  const version = Number(match[1]);
  if (version === current) return dataKey();
  if (version === current - 1) return previousKey();
  return null;
}

// The old key during a rotation, or null when DATA_KEY_PREVIOUS isn't set.
function previousKey() {
  if (!process.env.DATA_KEY_PREVIOUS) return null;
  const old = loadKey('DATA_KEY_PREVIOUS');
  if (old.equals(loadKey('PEPPER'))) throw new Error('DATA_KEY_PREVIOUS and PEPPER must be different keys');
  return old;
}

// ---------- encryption at rest ----------

// AES-256-GCM with a fresh random IV every call. Returns one string that fits a TEXT column:
//   v1:<iv>:<tag>:<ciphertext>   (base64 parts; v1 is the key version, see currentKeyVersion)
// GCM gives confidentiality and integrity: the tag makes decrypt() refuse changed data.
export function encrypt(plaintext) {
  if (typeof plaintext !== 'string') throw new TypeError('encrypt() takes a string');
  const iv = randomBytes(IV_BYTES); // never reuse an IV with the same key: GCM breaks if you do
  const version = currentKeyVersion();
  const cipher = createCipheriv(ALGORITHM, dataKey(), iv, { authTagLength: TAG_BYTES });
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return [version, iv.toString('base64'), tag.toString('base64'), ciphertext.toString('base64')].join(':');
}

// Reverses encrypt(). Throws if the value was changed, was cut short, or was encrypted with
// another key. The error is deliberately generic: it never says which part was wrong and
// never includes the payload, so it can't help an attacker or leak data into a log.
export class DecryptionError extends Error {}

export function decrypt(payload) {
  // Setup errors (a missing or bad key, a bad version number) keep their own clear message.
  dataKey();
  keyVersion();
  previousKey();
  try {
    if (typeof payload !== 'string') throw new Error('not a string');
    const parts = payload.split(':');
    if (parts.length !== 4) throw new Error('bad format');
    const key = keyFor(parts[0]); // unknown or retired version: refused like any other bad value
    if (!key) throw new Error('no key for this version');
    const iv = fromBase64(parts[1], 'iv');
    const tag = fromBase64(parts[2], 'tag');
    const ciphertext = fromBase64(parts[3], 'ciphertext');
    // A short tag would be easier to forge, so only the full 16-byte tag is accepted.
    if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) throw new Error('bad lengths');
    const decipher = createDecipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
    decipher.setAuthTag(tag);
    // final() checks the tag and throws if anything was tampered with.
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    throw new DecryptionError('Decryption failed: the value was changed, is damaged, or used another key');
  }
}

// ---------- anonymous tags (HMAC-SHA256 with the secret PEPPER) ----------

// Ids are database SERIAL numbers. Only plain positive integers are accepted, so the text
// that gets hashed is never ambiguous ("1" + ":" + "23" can't be faked by "1:2" + "3").
function idText(id, what) {
  const text = typeof id === 'number' ? String(id) : id;
  if (typeof text !== 'string' || !/^[1-9][0-9]*$/.test(text) || !Number.isSafeInteger(Number(text))) {
    throw new TypeError(`${what} must be a positive integer id`);
  }
  return text;
}

// The prefix ("author", "report", ...) keeps each kind of tag separate: a user's author tag
// for a cup never equals their report or reaction tag for the same cup.
function tag(prefix, ...parts) {
  return createHmac('sha256', loadKey('PEPPER')).update(`${prefix}:${parts.join(':')}`).digest('hex');
}

// Why HMAC with a secret pepper, not a plain SHA-256(user id)? There are only a few thousand
// user ids, so anyone with the database could hash them all in a millisecond and match tags
// to users. Without PEPPER (kept outside the database) a tag can't be computed or reversed.

// Stored on the cup instead of a user_id. To prove ownership, recompute and compare with safeEqual.
export function authorTag(userId, postId) {
  return tag('author', idText(userId, 'userId'), idText(postId, 'postId'));
}

// Stored on a report (unique per cup), so a user can report a cup once without being named.
export function reporterTag(userId, postId) {
  return tag('report', idText(userId, 'userId'), idText(postId, 'postId'));
}

// Stored per reaction (unique per cup), so a user can react once without being named.
export function reactionTag(userId, postId) {
  return tag('reaction', idText(userId, 'userId'), idText(postId, 'postId'));
}

// Stored per "I saw this" mark (unique per cup), so a user can say they witnessed a cup once without
// being named. Its own prefix: never equal to the same user's reaction or author tag for that cup.
export function witnessTag(userId, postId) {
  return tag('witness', idText(userId, 'userId'), idText(postId, 'postId'));
}

// The key of a write throttle row in rate_limits (backend/rateLimit.js throttle()). An HMAC, not
// "cups:user:42": a row saying "user 42 posted at 14:05" next to a cup posted at 14:00 would help
// unmask its writer (threat I2). Without PEPPER the tag can't be linked back to the user.
export function throttleTag(scope, userId) {
  return tag('throttle', scope, idText(userId, 'userId'));
}

// Encrypted emails use a random IV, so the same email encrypts differently every time and the
// database can't spot a duplicate. This HMAC of the normalised email is stored beside it in a
// UNIQUE column: equal emails give equal indexes, but the index can't be turned back into an email.
export function blindIndex(email) {
  if (typeof email !== 'string' || email.trim() === '') throw new TypeError('blindIndex() takes an email string');
  return tag('email', email.trim().toLowerCase());
}

// Stored in rate_limits instead of the raw IP address (WP 1.9, added by Habiba), so that table can't
// be used to see who visited from where. The same IP always gives the same tag, so repeated failed
// logins from one address still add up.
export function ipTag(ip) {
  if (typeof ip !== 'string' || ip.trim() === '') throw new TypeError('ipTag() takes an IP address string');
  return tag('ip', ip.trim().toLowerCase());
}

// Stored as users.google_sub_hash instead of Google's account id ("sub") (WP 2.1, added by Habiba).
// Finds a returning student's account without keeping Google's own identifier for them.
export function googleSubTag(sub) {
  if (typeof sub !== 'string' || sub.trim() === '') throw new TypeError('googleSubTag() takes a Google account id string');
  return tag('google', sub.trim());
}

// Compare two tags in constant time, so the response time doesn't reveal how many leading
// characters matched (which would let someone guess a tag one character at a time).
export function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const left = Buffer.from(a, 'utf8');
  const right = Buffer.from(b, 'utf8');
  // timingSafeEqual needs equal lengths. Our tags always have the same length (64 hex
  // characters), so returning early here reveals nothing useful.
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}
