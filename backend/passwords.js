// Admin passwords (WP 2.1). Students have no password at all: they sign in with Google, and the
// database's one_way_to_sign_in constraint refuses a student row with a password.
//
// ASVS-AUTH-01: bcrypt with cost 12 (each guess costs an attacker about a quarter of a second).
// ASVS-AUTH-02: 12-64 characters, spaces allowed (passphrases), and REFUSED above 72 bytes: bcrypt
//   silently ignores everything after byte 72, so a long passphrase would really be a shorter one.
// ASVS-AUTH-03: refuse the most common passwords, checked against an offline list (no network call,
//   so the password never leaves the server).
//
// bcryptjs is a pure-JavaScript bcrypt: same algorithm and hash format as the native one, but it needs
// no compiler, so it installs the same on Windows, CI and Vercel.

import { readFileSync } from 'node:fs';
import bcrypt from 'bcryptjs';

export const BCRYPT_COST = 12;
export const MIN_LENGTH = 12;
export const MAX_LENGTH = 64;
export const MAX_BYTES = 72;

// One password per line, compared in lower case. Loaded once when the module starts.
const COMMON = new Set(
  readFileSync(new URL('./common-passwords.txt', import.meta.url), 'utf8')
    .split(/\r?\n/)
    .map((line) => line.trim().toLowerCase())
    .filter((line) => line && !line.startsWith('#')),
);

// Returns null if the password is acceptable, or a short reason the user can be shown.
// The reason never repeats the password.
export function passwordProblem(password) {
  if (typeof password !== 'string') return 'Password is required';
  const length = [...password].length; // count characters, not UTF-16 units, so emoji count once
  if (length < MIN_LENGTH) return `Use at least ${MIN_LENGTH} characters`;
  if (length > MAX_LENGTH) return `Use at most ${MAX_LENGTH} characters`;
  if (Buffer.byteLength(password, 'utf8') > MAX_BYTES) return `Use at most ${MAX_BYTES} bytes (fewer emoji or accented letters)`;
  if (COMMON.has(password.toLowerCase())) return 'That password is too common';
  return null;
}

export function hashPassword(password) {
  return bcrypt.hash(password, BCRYPT_COST);
}

export function checkPassword(password, hash) {
  return bcrypt.compare(password, hash);
}

// Used when the username doesn't exist: we still run one bcrypt compare, so a wrong username takes
// as long as a wrong password and the response time doesn't reveal which usernames exist (ASVS-AUTH-04).
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password-just-for-timing', BCRYPT_COST);
export async function spendSameTime(password) {
  await bcrypt.compare(typeof password === 'string' ? password : '', DUMMY_HASH);
  return false;
}
