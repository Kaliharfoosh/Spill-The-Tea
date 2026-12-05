// Signed role grants (PQ-ACIL Milestone B, docs/pq-signatures-plan.md section 5).
//
// The problem: users.role decides who is a Moderator or Admin. Anyone who can write to the database
// (a stolen connection string, an SQL injection bug, a careless hand-typed UPDATE) could make
// themselves a Moderator, and requirePerm() would believe it.
//
// The fix: every role change made by an Admin also stores a GRANT, "user N has role R at version V",
// dual-signed with ML-DSA-65 and SLH-DSA-SHA2-192s (backend/pq/dualSign.js). The private keys are only
// in env vars, never in the database. On every request from a Moderator or Admin, loadSession()
// calls checkGrant(): the user's NEWEST grant must verify against the public keys pinned in git
// (keys/pq-public.<env>.json) and match users.role and users.role_version. If not, the request gets
// Sipper powers only (never the unsigned role) and the failure is logged.
//
//   attack                                   what stops it
//   set users.role = 'moderator' by hand     no grant for it (PQ-02)
//   also insert a fake grant row             it has no valid signatures (PQ-07)
//   put back an old moderator role_version   the newest grant is the later demotion (PQ-08)
//   delete that newer grant                  role_grants is append-only (trigger + no DELETE grant)
//
// Rollout switch, PQ_ENFORCE (env var):
//   unset / "off"  grants are neither signed nor checked (CI, a laptop without keys, before rollout)
//   "monitor"      grants are signed and checked, failures are only logged (first deploy)
//   "enforce"      failures lose their extra powers
// Any other value counts as "enforce": a typo must not silently switch the protection off.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { MFA_ROLES } from './permissions.js';
import { logSafe } from './log.js';
import { isHoneyAdmin } from './honeytokens.js';
import {
  PqError, currentEnv, keyId, loadPrivateKeys, loadTrustStore, signArtifact, trustFilePath, verifyArtifact,
} from './pq/dualSign.js';

// Roles whose powers depend on a signed grant: the same roles that need MFA (moderator, admin).
export const SIGNED_ROLES = MFA_ROLES;
export const GRANT_TYPE = 'role-grant';

export function pqMode(env = process.env) {
  const value = (env.PQ_ENFORCE ?? '').trim().toLowerCase();
  if (value === '' || value === 'off') return 'off';
  if (value === 'monitor') return 'monitor';
  return 'enforce';
}

// ---------- keys (read once per server instance) ----------

let cachedKeys;
let cachedTrust;

// Where the pinned public keys are. Tests may point PQ_TRUST_DIR at a temporary folder; production
// never does (refused, like useTestDb), so the trusted keys can only come from the deployed code.
// On Vercel the keys/ folder is shipped with the function by "includeFiles" in vercel.json.
function trustDir() {
  if (process.env.PQ_TRUST_DIR && process.env.NODE_ENV !== 'production') return process.env.PQ_TRUST_DIR;
  return fileURLToPath(new URL('../keys', import.meta.url));
}

function trust() {
  cachedTrust ??= loadTrustStore(JSON.parse(readFileSync(trustFilePath(currentEnv(), trustDir()), 'utf8')));
  return cachedTrust;
}

// The signing keys must belong to the pinned trust store, or every grant we sign would fail its own
// check and lock people out. Checked once, with a clear error, instead of signing junk.
function signingKeys() {
  if (!cachedKeys) {
    const keys = loadPrivateKeys();
    for (const [family, key] of Object.entries(keys)) {
      const entry = trust().keys.get(keyId(key));
      if (entry?.family !== family || entry.status !== 'active') {
        throw new PqError(`${family} signing key is not an active key in ${trustFilePath(currentEnv(), 'keys')}`);
      }
    }
    cachedKeys = keys;
  }
  return cachedKeys;
}

// Tests change env vars between cases; forget what was read.
export function resetRoleGrantCache() {
  cachedKeys = undefined;
  cachedTrust = undefined;
}

// ---------- sign ----------

// The next role_version is one more than both the stored version AND the newest grant:
//   GREATEST(role_version, COALESCE((SELECT max(version) FROM role_grants WHERE user_id = $1), 0)) + 1
// Someone with database access could rewind users.role_version; numbering from the grants as well
// means the next grant never collides with an old one. Written out in full in each query (here and in
// routes/admin.js) rather than pasted in, so every query stays one fixed SQL string.

// Stores a signed grant for "user userId has role at version". Call it in the SAME transaction as
// the UPDATE that set users.role and users.role_version, so a failure rolls the role change back.
// Does nothing while PQ_ENFORCE is off. Signing takes about half a second (SLH-DSA).
export async function recordGrant(db, userId, role, version) {
  if (pqMode() === 'off') return false;
  const artifact = signArtifact(
    { env: currentEnv(), type: GRANT_TYPE, subject: `user:${userId}`, version, payload: { role } },
    signingKeys(),
  );
  await db.query(
    'INSERT INTO role_grants (user_id, version, role, artifact) VALUES ($1, $2, $3, $4)',
    [userId, version, role, JSON.stringify(artifact)],
  );
  return true;
}

// ---------- check ----------

// Is this user's current role backed by a valid grant? user = { id, role, roleVersion }.
// Returns { ok, reasons }. Only the newest grant counts: an older one, even a valid one, is history.
export async function checkGrant(db, user) {
  const { rows } = await db.query(
    'SELECT version, role, artifact FROM role_grants WHERE user_id = $1 ORDER BY version DESC LIMIT 1',
    [user.id],
  );
  const grant = rows[0];
  if (!grant) return { ok: false, reasons: ['no signed grant'] };

  const artifact = typeof grant.artifact === 'string' ? JSON.parse(grant.artifact) : grant.artifact;
  let result;
  try {
    result = verifyArtifact(artifact, trust(), {
      env: currentEnv(), type: GRANT_TYPE, subject: `user:${user.id}`, version: user.roleVersion,
    });
  } catch (err) {
    return { ok: false, reasons: [err instanceof PqError ? err.message : 'grant could not be checked'] };
  }
  const reasons = [...result.reasons];
  // The plain columns are only for reading; the signed body is what counts. All three must agree.
  if (artifact?.body?.payload?.role !== user.role) reasons.push(`signed role is not ${user.role}`);
  if (grant.version !== user.roleVersion) reasons.push(`newest grant is v${grant.version}, user is at v${user.roleVersion}`);
  if (grant.role !== user.role) reasons.push('grant row role does not match');
  return { ok: result.ok && reasons.length === 0, reasons };
}

// Used by loadSession() for every request. Returns the role the request may act with:
//   - student roles and PQ_ENFORCE=off: the stored role, unchanged;
//   - Moderator/Admin with a valid grant: unchanged;
//   - otherwise: logged, and in enforce mode 'sipper' (the least-privileged role).
export async function effectiveRole(db, user, requestId) {
  const mode = pqMode();
  if (mode === 'off' || !SIGNED_ROLES.includes(user.role)) return user.role;
  let result;
  try {
    result = await checkGrant(db, user);
  } catch {
    result = { ok: false, reasons: ['grant check failed'] }; // e.g. trust file missing: fail closed
  }
  if (result.ok) return user.role;
  // Who it is (the account id of a Moderator/Admin) and why. No key material, no handle.
  logSafe('pq.grant.invalid', { requestId, actorId: user.id, role: user.role, mode, reason: result.reasons[0] }, 'warn');
  return mode === 'enforce' ? 'sipper' : user.role;
}

// ---------- bootstrap (scripts/pq-bootstrap.js, and tests) ----------

// Signs a first grant for every Moderator and Admin who has NO grant yet (accounts from before v11),
// raising role_version in the same transaction. Run once when switching PQ_ENFORCE on.
//
// A Moderator/Admin who HAS grants but fails the check is NOT signed: that is what tampering looks
// like (someone set users.role by hand), and signing it would make the attack permanent. They are
// returned in `skipped` for a person to look at. Only after a key rotation, when every old grant
// fails because its key is gone, pass { resign: true } to re-sign them all; check the list first.
//
// The first run trusts whoever is a Moderator/Admin at that moment, so run --dry-run, compare the
// list with the people who should have those roles, and only then run it for real.
// db needs query() and transaction() (backend/db/connection.js). Safe to run twice.
// Returns { signed: [{ id, handle, role, version }], skipped: [{ id, handle, role, reason }] }.
export async function bootstrapGrants(db, { dryRun = false, resign = false } = {}) {
  if (pqMode() === 'off') throw new PqError('PQ_ENFORCE is off: set it to monitor or enforce first');
  signingKeys(); // fail before touching anything if the keys are wrong
  const { rows } = await db.query(
    `SELECT u.id, u.handle, u.role, u.role_version, EXISTS (SELECT 1 FROM role_grants g WHERE g.user_id = u.id) AS has_grant
     FROM users u WHERE u.role = ANY($1) AND NOT u.disabled ORDER BY u.id`,
    [SIGNED_ROLES],
  );
  const signed = [];
  const skipped = [];
  for (const row of rows) {
    // The fake Admin (backend/honeytokens.js) must never get a real signed grant: if anyone ever got a
    // session for it, it would then have real Admin powers.
    if (isHoneyAdmin(row.handle)) {
      skipped.push({ id: row.id, handle: row.handle, role: row.role, reason: 'honeytoken' });
      continue;
    }
    const check = await checkGrant(db, { id: row.id, role: row.role, roleVersion: row.role_version });
    if (check.ok) continue;
    if (row.has_grant && !resign) {
      skipped.push({ id: row.id, handle: row.handle, role: row.role, reason: check.reasons[0] });
      continue;
    }
    if (dryRun) {
      signed.push({ id: row.id, handle: row.handle, role: row.role, version: null });
      continue;
    }
    const result = await db.transaction(async (tx) => {
      // "AND role = $2": skip a user whose role changed since we read it.
      const { rows: [user] } = await tx.query(
        `UPDATE users SET role_version = GREATEST(role_version, COALESCE((SELECT max(version) FROM role_grants WHERE user_id = $1), 0)) + 1
         WHERE id = $1 AND role = $2 RETURNING role_version`,
        [row.id, row.role],
      );
      if (!user) return null;
      await recordGrant(tx, row.id, row.role, user.role_version);
      return { id: row.id, handle: row.handle, role: row.role, version: user.role_version };
    });
    if (result) signed.push(result);
  }
  return { signed, skipped };
}
