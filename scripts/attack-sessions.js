#!/usr/bin/env node
// Test sessions for the attack suite (WP 2.3). LOCAL DATABASE ONLY.
// (The plan calls it test-sessions.js. It is named attack-sessions.js because `node --test` runs every
// file called test-*.js as a test, and this script must only ever run when someone asks for it.)
//
//   npm run test-sessions                 # prints PowerShell lines:  $env:SID_SIPPER="..."
//   npm run test-sessions -- --bash       # prints bash lines:        export SID_SIPPER=...
//
// Students sign in with Google, so the attack suite can't log them in over HTTP. This script writes
// the rows a real sign-in would write, straight into the local PGlite (./.pglite), and prints one
// __Host-sid cookie value per role for scripts/attack.mjs.
//
// What it makes (re-running replaces the old sessions, so old tokens stop working):
//   test_sipper, test_spiller, test_witness      normal students, "About you" filled in
//   test_verifier, test_moderator, test_admin    MFA on, session has passed the TOTP step
//   SID_<ROLE>_NOMFA    Verifier/Moderator/Admin account WITHOUT MFA set up (WP 3.1 check:
//                       their extra powers must answer 403 "mfa-required")
//   SID_<ROLE>_PENDING  same MFA account as SID_<ROLE>, but this session never typed a code
//                       (requireMfaStep must answer 403 on everything behind the gate)
//
// Safety:
// - Refuses to run with NODE_ENV=production or with DATABASE_URL set, so it can never touch Neon.
// - It is a script, never an HTTP route: nothing on the site can create these accounts.
// - Only the SHA-256 hash of each token is stored (same as a real login, backend/session.js).
//   The tokens are printed because that is the point of the script; they only work on your laptop.
// - Stop the dev server first: PGlite lets only one process open ./.pglite at a time.

import { randomBytes } from 'node:crypto';
import { getDb } from '../backend/db/connection.js';
import { startSession, hashToken } from '../backend/session.js';
import { encrypt } from '../backend/crypto.js';
import { sealAccountFieldFor } from '../backend/pq/accountSeal.js';
import { hashPassword } from '../backend/passwords.js';
import { needsMfa } from '../backend/permissions.js';

if (process.env.NODE_ENV === 'production' || process.env.DATABASE_URL) {
  console.error('attack-sessions: refused. This script only runs against the local PGlite database.');
  console.error('Unset DATABASE_URL and NODE_ENV (or remove them from .env) and run it again.');
  process.exit(1);
}

const bash = process.argv.includes('--bash');
const db = await getDb();
if (db.kind !== 'pglite') {
  console.error(`attack-sessions: refused. Expected the local PGlite database, got "${db.kind}".`);
  process.exit(1);
}

// A random base32 TOTP secret. Nobody needs the code: the session is marked as passed directly.
function randomTotpSecret() {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  return [...randomBytes(32)].map((b) => alphabet[b % 32]).join('');
}

// Create the account, or reset it if it is already there from an earlier run.
async function upsertUser(handle, role, { mfa }) {
  let id;
  if (role === 'admin') {
    // Admins sign in with a password (one_way_to_sign_in). A long random one nobody knows.
    const passwordHash = await hashPassword(randomBytes(24).toString('base64url'));
    ({ rows: [{ id }] } = await db.query(
      `INSERT INTO users (handle, role, password_hash, password_changed_at) VALUES ($1, 'admin', $2, now())
       ON CONFLICT (handle) DO UPDATE SET role = 'admin', disabled = false RETURNING id`,
      [handle, passwordHash],
    ));
  } else {
    ({ rows: [{ id }] } = await db.query(
      `INSERT INTO users (handle, role, google_sub_hash) VALUES ($1, $2, $3)
       ON CONFLICT (handle) DO UPDATE SET role = EXCLUDED.role, disabled = false RETURNING id`,
      [handle, role, `test-sub-${handle}`],
    ));
    // "About you" done: the birth year is an account envelope for this id (schema v13), sealed with
    // this laptop's local account public key (npm run pq-kem -- keys local).
    await db.query('UPDATE users SET birth_year_enc = $2 WHERE id = $1', [id, sealAccountFieldFor('local', id, 'birth_year', '2000')]);
  }
  if (mfa) {
    await db.query('UPDATE users SET totp_secret_enc = $2, mfa_enabled = true WHERE id = $1', [id, encrypt(randomTotpSecret())]);
  } else {
    await db.query('UPDATE users SET mfa_enabled = false, totp_secret_enc = NULL WHERE id = $1', [id]);
  }
  // Old tokens from an earlier run stop working.
  await db.query('DELETE FROM sessions WHERE user_id = $1', [id]);
  return id;
}

async function session(userId, { passedMfa }) {
  const token = await startSession(userId);
  if (passedMfa) await db.query('UPDATE sessions SET mfa_at = now() WHERE token_hash = $1', [hashToken(token)]);
  // Accounts without MFA: this sign-in has skipped the MFA setup screen (v10), so the attack suite
  // tests the permission matrix, not the setup screen.
  else await db.query('UPDATE sessions SET mfa_setup_skipped = true WHERE token_hash = $1', [hashToken(token)]);
  return token;
}

const out = [];
for (const role of ['sipper', 'spiller', 'moderator', 'admin']) {
  const NAME = role.toUpperCase();
  if (!needsMfa(role)) {
    const id = await upsertUser(`test_${role}`, role, { mfa: false });
    out.push([`SID_${NAME}`, await session(id, { passedMfa: false })]);
    continue;
  }
  const id = await upsertUser(`test_${role}`, role, { mfa: true });
  out.push([`SID_${NAME}`, await session(id, { passedMfa: true })]);
  out.push([`SID_${NAME}_PENDING`, await session(id, { passedMfa: false })]);
  const noMfaId = await upsertUser(`test_${role}_nomfa`, role, { mfa: false });
  out.push([`SID_${NAME}_NOMFA`, await session(noMfaId, { passedMfa: false })]);
}

// Make sure PGlite has written everything to ./.pglite before the process exits.
await db.query('CHECKPOINT');

console.log(bash ? '# paste into the same terminal that runs the attack suite' : '# paste into the same PowerShell window that runs the attack suite');
for (const [name, token] of out) console.log(bash ? `export ${name}=${token}` : `$env:${name}="${token}"`);
console.log(`# ${out.length} sessions, valid for 12 hours (30 minutes idle). Re-run to get fresh ones.`);
process.exit(0);
