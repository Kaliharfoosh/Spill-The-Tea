// Spill Inspection console (WP 3.4). Shows rows of users, posts, reports and sessions exactly as the
// database stores them, to prove encryption at rest (brief requirement 4): even the Admin sees only
// ciphertext, HMAC tags and hashes (threats I1, I2, I4 in docs/threat-model.md). New cups also carry
// author_handle, the public pseudonym the feed shows; it is shown here as stored, like everything else.
//
// Used by two things, so they always show the same view:
//   npm run inspect            scripts/inspect.js, straight to the database
//   GET /api/admin/inspect     Admin only (data:inspect), backend/routes/admin.js, Inspect tab
//
// Rules for this view:
// - NEVER decrypt. Encrypted fields are shown as stored, shortened for reading: v1:iv:tag:ciphertext
//   for DATA_KEY values, and {"v":1,"suite":"MLKEM768-…"} envelopes for the six account fields (v13),
//   which nobody online could decrypt anyway (offline key). This module doesn't even import decrypt().
// - Tags and hashes (author_tag, reporter_tag, email_hash, google_sub_hash, token_hash) are shown
//   shortened: enough to see they are random-looking HMAC/SHA-256 output, never the full value.
// - The password hash is never sent, only whether one is set.
// - No session times (created_at, last_seen_at): with them a cup's hour could be matched against who
//   was online (threat I2). Cup times are shown as stored: already rounded down to the hour.
// - A check counts every encrypted field that does NOT look like our ciphertext. It must be 0.

import { query } from './db/connection.js';
import { ACCOUNT_COLUMNS, isAccountEnvelope } from './pq/accountSeal.js';
import { isHoneyAdmin, isHoneyCup } from './honeytokens.js';

export const INSPECT_LIMIT = 20; // newest rows per table; enough for the demo
// Any key version (v1, v2, ...): after a key rotation (WP 5.2, docs/key-rotation.md) values start with v2.
const CIPHERTEXT = /^v[1-9][0-9]{0,3}:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]*$/;

// Encrypted columns. The four the plan names are email, student ID, TOTP secret and cup content.
// Since v13 the six account columns (email, student ID, birth year, faculty, study year, gender) hold
// ML-KEM account envelopes; the TOTP secret and cup content stay on DATA_KEY (backend/crypto.js).
export const ENCRYPTED = Object.freeze({
  users: ['email_enc', 'student_id_enc', 'birth_year_enc', 'faculty_enc', 'study_year_enc', 'gender_enc', 'totp_secret_enc'],
  posts: ['content_enc'],
});

// "v1:abcd…(88 chars)" style: the start of the value plus its full length.
export function shorten(value, keep = 24) {
  if (value === null || value === undefined) return null;
  const text = String(value);
  return text.length <= keep ? text : `${text.slice(0, keep)}…(${text.length} chars)`;
}

export const looksEncrypted = (value) => typeof value === 'string' && CIPHERTEXT.test(value);
const ACCOUNT = new Set(Object.values(ACCOUNT_COLUMNS));
// The right form for each column: an account envelope, or DATA_KEY ciphertext.
const looksRight = (column, value) => (ACCOUNT.has(column) ? isAccountEnvelope(value) : looksEncrypted(value));

export async function inspectRows({ limit = INSPECT_LIMIT, db = { query } } = {}) {
  let { rows: users } = await db.query(
    `SELECT id, handle, role, ${ENCRYPTED.users.join(', ')}, email_hash, google_sub_hash,
            password_hash IS NOT NULL AS has_password, mfa_enabled, stats_consent, disabled
       FROM users ORDER BY id DESC LIMIT $1`,
    [limit],
  );
  let { rows: posts } = await db.query(
    `SELECT id, content_enc, author_tag, author_handle, status, verdict, created_at
       FROM posts ORDER BY id DESC LIMIT $1`,
    [limit],
  );
  let { rows: reports } = await db.query(
    'SELECT id, post_id, reporter_tag, resolved FROM reports ORDER BY id DESC LIMIT $1',
    [limit],
  );
  // Honeytokens (backend/honeytokens.js) are left out of this view, so it can't be used to tell the
  // fake Admin and the fake cup apart from real ones.
  users = users.filter((u) => !isHoneyAdmin(u.handle));
  posts = posts.filter((p) => !isHoneyCup(p.id));
  reports = reports.filter((r) => !isHoneyCup(r.post_id));

  // Sessions have no id column, and ordering by time would need the times we hide; the hash order is
  // as good as random, which is fine for a sample.
  const { rows: sessions } = await db.query(
    `SELECT token_hash, user_id, session_version, mfa_at IS NOT NULL AS mfa_passed
       FROM sessions ORDER BY token_hash LIMIT $1`,
    [limit],
  );

  // The check runs on the full values, before anything is shortened.
  let encryptedFields = 0;
  let notEncrypted = 0;
  for (const [rows, cols] of [[users, ENCRYPTED.users], [posts, ENCRYPTED.posts]]) {
    for (const row of rows) {
      for (const col of cols) {
        if (row[col] === null || row[col] === undefined) continue; // empty is fine: nothing stored
        encryptedFields += 1;
        if (!looksRight(col, row[col])) notEncrypted += 1;
      }
    }
  }

  return {
    limit,
    check: { encryptedFields, notEncrypted },
    users: users.map((u) => ({
      id: u.id,
      handle: u.handle,
      role: u.role,
      ...Object.fromEntries(ENCRYPTED.users.map((col) => [col, shorten(u[col], 32)])),
      email_hash: shorten(u.email_hash, 12),
      google_sub_hash: shorten(u.google_sub_hash, 12),
      password: u.has_password ? 'bcrypt hash (not shown)' : null,
      mfa_enabled: u.mfa_enabled,
      stats_consent: u.stats_consent,
      disabled: u.disabled,
    })),
    posts: posts.map((p) => ({
      id: p.id,
      content_enc: shorten(p.content_enc, 32),
      author_tag: shorten(p.author_tag, 12),
      author_handle: p.author_handle ?? null,
      status: p.status,
      verdict: p.verdict ?? null,
      created_at: p.created_at instanceof Date ? p.created_at.toISOString() : p.created_at,
    })),
    reports: reports.map((r) => ({
      id: r.id,
      post_id: r.post_id,
      reporter_tag: shorten(r.reporter_tag, 12),
      resolved: r.resolved,
    })),
    sessions: sessions.map((s) => ({
      token_hash: shorten(s.token_hash, 12),
      user_id: s.user_id,
      session_version: s.session_version,
      mfa_passed: s.mfa_passed,
    })),
  };
}
