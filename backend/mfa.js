// TOTP multi-factor authentication (WP 3.1, standalone part). Brief requirement 3.
// A 6-digit code from a secret shared between the user's phone and our server, new every
// 30 seconds (RFC 6238). Libraries: speakeasy (codes) and qrcode (enrolment picture).
//
//   newSecret(label)          a fresh secret and the otpauth:// link for an authenticator app
//   qrDataUrl(otpauthUrl)     that link as a QR code picture (data: URL) for the enrol page
//   checkCode(secret, code)   is this code right? Returns the time step it matched, or null
//   sealSecret / openSecret   encrypt the secret for users.totp_secret_enc, and back
//
// Not here yet (they need login, WP 2.1): the login step in backend/auth.js, the React MFA pages,
// and blocking Verifier / Moderator / Admin routes until MFA is on.
// Habiba's WP 3.5 builds on this: replay protection (saves the step checkCode returns in
// users.last_totp_step), step-up before sensitive changes, and recovery codes.
//
// Privacy: the secret and the codes are never logged (CLAUDE.md rule 6), and the secret is stored
// only as AES-256-GCM ciphertext (rule 4).
import speakeasy from 'speakeasy';
import QRCode from 'qrcode';
import { encrypt, decrypt } from './crypto.js';

const ISSUER = 'Spill The Tea'; // the name the authenticator app shows above the code
const DIGITS = 6;
const STEP_SECONDS = 30; // a new code every 30 seconds
// Accept the step before and after the current one, so a phone clock that is a little off still
// works. Each extra step makes a guess slightly more likely to hit, so we allow only ±1.
const WINDOW = 1;
const SECRET_LENGTH = 32; // characters of random secret: well above RFC 4226's 128-bit minimum

// The label is the user's handle, never their email or name: anyone who sees the phone's
// authenticator app would otherwise learn who the account belongs to.
const HANDLE = /^[a-z0-9_]{3,32}$/; // same rule as users.handle in the schema

export function newSecret(label) {
  if (typeof label !== 'string' || !HANDLE.test(label)) throw new TypeError('newSecret() takes a user handle');
  const { base32: secret } = speakeasy.generateSecret({ length: SECRET_LENGTH });
  const otpauthUrl = speakeasy.otpauthURL({
    secret,
    encoding: 'base32',
    label: `${ISSUER}:${label}`,
    issuer: ISSUER,
    algorithm: 'sha1', // what every authenticator app supports
    digits: DIGITS,
    period: STEP_SECONDS,
  });
  return { secret, otpauthUrl };
}

// The QR picture is made here on our server. Many tutorials use an online QR service instead,
// which would send every user's secret to a third party.
export function qrDataUrl(otpauthUrl) {
  if (typeof otpauthUrl !== 'string' || !otpauthUrl.startsWith('otpauth://totp/')) {
    return Promise.reject(new TypeError('qrDataUrl() takes an otpauth://totp/ link'));
  }
  return QRCode.toDataURL(otpauthUrl, { errorCorrectionLevel: 'M' });
}

// Returns the time step the code matched (a whole number), or null if the code is wrong.
// Returning the step is what makes replay protection possible: WP 3.5 stores it and refuses
// the same or an older step, so a code that worked once can't be used again.
// `now` (milliseconds) is only passed by tests; the app always uses the real clock.
export function checkCode(secret, code, now = Date.now()) {
  if (typeof secret !== 'string' || secret === '') throw new TypeError('checkCode() needs the decrypted secret');
  // Exactly 6 digits, nothing else. Checked here because speakeasy would read "12345x" as 12345.
  if (typeof code !== 'string' || !/^[0-9]{6}$/.test(code)) return null;
  const time = Math.floor(now / 1000);
  const match = speakeasy.totp.verifyDelta({
    secret,
    encoding: 'base32',
    token: code,
    time,
    step: STEP_SECONDS,
    window: WINDOW,
    digits: DIGITS,
    algorithm: 'sha1',
  });
  if (!match) return null;
  return Math.floor(time / STEP_SECONDS) + match.delta; // delta is -1, 0 or +1
}

// The only way a TOTP secret goes into or out of the database. WP 1.11 adds the field name
// ('users.totp_secret_enc') as GCM additional data here, in one place.
export function sealSecret(secret) {
  if (typeof secret !== 'string' || secret === '') throw new TypeError('sealSecret() takes a secret');
  return encrypt(secret);
}

export function openSecret(secretEnc) {
  return decrypt(secretEnc);
}
