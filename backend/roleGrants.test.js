// Tests for signed role grants (PQ-ACIL Milestone B, docs/pq-signatures-plan.md section 5).
// Real app on an in-memory PGlite (backend/testApp.js). Signing keys and the trust file are made fresh
// in a temporary folder for each run, so no key is ever written in the repo and CI needs no secret.
// Each grant costs ~0.5 s of SLH-DSA signing, so this file takes several seconds.
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startTestApp, testTotp, TEST_TOTP_SECRET } from './testApp.js';
import { hashToken, startSession, SESSION_COOKIE } from './session.js';
import { encrypt } from './crypto.js';
import { FAMILIES, PRIVATE_KEY_VARS, SUITE, exportPrivateKey, exportPublicKey, generateKeySet, keyId } from './pq/dualSign.js';
import { bootstrapGrants, checkGrant, pqMode, recordGrant, resetRoleGrantCache } from './roleGrants.js';
import { getDb } from './db/connection.js';

let t;
let dir;
let keys;

// The trust file for environment "local" (tests never set VERCEL_ENV), listing these key pairs.
function writeTrust(...keySets) {
  writeFileSync(join(dir, 'pq-public.local.json'), JSON.stringify({
    suite: SUITE,
    env: 'local',
    keys: keySets.flatMap((set) => Object.keys(FAMILIES).map((family) => ({
      family, keyId: keyId(set[family].publicKey), publicKey: exportPublicKey(set[family].publicKey), status: 'active',
    }))),
  }));
  resetRoleGrantCache();
}
function useSigningKeys(set) {
  for (const family of Object.keys(FAMILIES)) process.env[PRIVATE_KEY_VARS[family]] = exportPrivateKey(set[family].privateKey);
  resetRoleGrantCache();
}

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'pq-grants-'));
  process.env.PQ_TRUST_DIR = dir;
  keys = generateKeySet();
  writeTrust(keys);
  useSigningKeys(keys);
  t = await startTestApp();
});
after(async () => {
  await t.stop();
  rmSync(dir, { recursive: true, force: true });
});
beforeEach(() => {
  process.env.PQ_ENFORCE = 'enforce';
});

// The Admin signs in with a password (one_way_to_sign_in), so insert the row the seed would.
async function makeAdmin() {
  const { rows: [user] } = await t.db.query(
    `INSERT INTO users (handle, role, password_hash, totp_secret_enc, mfa_enabled)
     VALUES ('admin_' || floor(random() * 1e9)::int, 'admin', 'not-a-real-bcrypt-hash', $1, true) RETURNING id`,
    [encrypt(TEST_TOTP_SECRET)],
  );
  const token = await startSession(user.id);
  await t.db.query(`UPDATE sessions SET mfa_at = now() - interval '1 hour' WHERE token_hash = $1`, [hashToken(token)]);
  return { id: user.id, cookie: `${SESSION_COOKIE}=${token}` };
}
async function stepUp(user) {
  await t.db.query('UPDATE users SET last_totp_step = NULL WHERE id = $1', [user.id]);
  return testTotp();
}
const setRole = async (admin, target, role) =>
  t.call(`/api/users/${target.id}/role`, { method: 'POST', cookie: admin.cookie, body: { role }, headers: { 'X-MFA-Code': await stepUp(admin) } });
const me = async (user) => (await t.call('/api/me', { cookie: user.cookie })).body;
const canModerate = async (user) => (await t.call('/api/queue', { cookie: user.cookie })).status === 200;
const canAdmin = async (user) => (await t.call('/api/admin/users', { cookie: user.cookie })).status === 200;
const userRow = async (id) => (await t.db.query('SELECT role, role_version FROM users WHERE id = $1', [id])).rows[0];
const grantsOf = async (id) => (await t.db.query('SELECT version, role FROM role_grants WHERE user_id = $1 ORDER BY version', [id])).rows;
// A new session for a user (role changes sign the user out everywhere).
async function signIn(id) {
  const token = await startSession(id);
  await t.db.query(`UPDATE sessions SET mfa_at = now() - interval '1 hour' WHERE token_hash = $1`, [hashToken(token)]);
  return { id, cookie: `${SESSION_COOKIE}=${token}` };
}
// An Admin with a valid grant (version 1), as the seed or the bootstrap would give them.
async function signedAdmin() {
  const admin = await makeAdmin();
  await t.db.query('UPDATE users SET role_version = 1 WHERE id = $1', [admin.id]);
  await recordGrant(t.db, admin.id, 'admin', 1);
  return admin;
}
// A student with MFA set up, so that once made a Moderator they pass the MFA rule for extra powers.
async function student(role = 'spiller') {
  const user = await t.makeUser(role);
  await t.db.query('UPDATE users SET totp_secret_enc = $2, mfa_enabled = true WHERE id = $1', [user.id, encrypt(TEST_TOTP_SECRET)]);
  return user;
}

// ---------- the switch ----------

test('PQ_ENFORCE: unset or off is off, monitor is monitor, anything else (even a typo) is enforce', () => {
  assert.equal(pqMode({}), 'off');
  assert.equal(pqMode({ PQ_ENFORCE: 'off' }), 'off');
  assert.equal(pqMode({ PQ_ENFORCE: ' Monitor ' }), 'monitor');
  assert.equal(pqMode({ PQ_ENFORCE: 'enforce' }), 'enforce');
  assert.equal(pqMode({ PQ_ENFORCE: 'enforec' }), 'enforce');
});

test('with PQ_ENFORCE off, an unsigned Moderator works as before (CI and other tests)', async () => {
  process.env.PQ_ENFORCE = 'off';
  const moderator = await t.makeUser('moderator');
  assert.equal(await canModerate(moderator), true);
});

// ---------- PQ-02: a role set by hand in the database gives nothing ----------

test('PQ-02: a user made Moderator straight in the database has only Sipper powers', async () => {
  const user = await t.makeUser('sipper');
  await t.db.query(`UPDATE users SET role = 'moderator' WHERE id = $1`, [user.id]); // the attack
  const session = await signIn(user.id);
  assert.equal(await canModerate(session), false, 'no queue');
  assert.equal((await me(session)).role, 'sipper', 'the app treats them as a Sipper');
});

test('monitor mode only logs: the unsigned Moderator keeps their powers', async () => {
  process.env.PQ_ENFORCE = 'monitor';
  const moderator = await t.makeUser('moderator');
  assert.equal(await canModerate(moderator), true);
});

test('an unsigned Admin cannot use the Admin pages in enforce mode', async () => {
  const admin = await makeAdmin();
  assert.equal(await canAdmin(admin), false);
});

// ---------- the normal way: Admin role changes are signed ----------

test('an Admin role change stores a signed grant, and the new Moderator gets their powers', async () => {
  const admin = await signedAdmin();
  assert.equal(await canAdmin(admin), true, 'bootstrapped Admin is valid');

  const target = await student();
  assert.equal((await setRole(admin, target, 'moderator')).status, 204);
  assert.deepEqual(await userRow(target.id), { role: 'moderator', role_version: 1 });
  assert.deepEqual(await grantsOf(target.id), [{ version: 1, role: 'moderator' }]);
  const check = await checkGrant(t.db, { id: target.id, role: 'moderator', roleVersion: 1 });
  assert.deepEqual(check, { ok: true, reasons: [] });

  const moderator = await signIn(target.id);
  assert.equal(await canModerate(moderator), true);
});

test('PQ-08: after a demotion, putting the old Moderator version back gives nothing', async () => {
  const admin = await signedAdmin();
  const target = await student();
  await setRole(admin, target, 'moderator'); // v1 moderator (valid then)
  await setRole(admin, target, 'sipper'); // v2 sipper
  assert.deepEqual(await grantsOf(target.id), [{ version: 1, role: 'moderator' }, { version: 2, role: 'sipper' }]);

  // The attack: restore the role and version that matched the old, validly signed grant.
  await t.db.query(`UPDATE users SET role = 'moderator', role_version = 1 WHERE id = $1`, [target.id]);
  const session = await signIn(target.id);
  assert.equal(await canModerate(session), false);
  const check = await checkGrant(t.db, { id: target.id, role: 'moderator', roleVersion: 1 });
  assert.match(check.reasons.join(), /newest grant is v2/);
});

test('grants are append-only while the user exists, but go when the account is deleted', async () => {
  const admin = await signedAdmin();
  const NOPE = (err) => /append-only/.test(err.message);
  await assert.rejects(t.db.query(`UPDATE role_grants SET role = 'moderator' WHERE user_id = $1`, [admin.id]), NOPE);
  await assert.rejects(t.db.query('DELETE FROM role_grants WHERE user_id = $1', [admin.id]), NOPE, 'cannot delete a newer grant');
  await assert.rejects(t.db.query('TRUNCATE role_grants'), NOPE);

  const leaver = await student();
  await setRole(admin, leaver, 'sipper');
  assert.equal((await grantsOf(leaver.id)).length, 1);
  await t.db.query('DELETE FROM users WHERE id = $1', [leaver.id]); // account deletion (account.js)
  assert.equal((await grantsOf(leaver.id)).length, 0);
});

test('a grant edited in the database fails its signatures (with the trigger out of the way)', async () => {
  const admin = await signedAdmin();
  const target = await student();
  await setRole(admin, target, 'sipper');
  // Pretend an attacker owns the database: switch off the guard, rewrite the signed role, switch back.
  await t.db.exec(`ALTER TABLE role_grants DISABLE TRIGGER role_grants_no_change;
    UPDATE role_grants SET role = 'moderator', artifact = jsonb_set(artifact, '{body,payload,role}', '"moderator"')
      WHERE user_id = ${Number(target.id)};
    UPDATE users SET role = 'moderator' WHERE id = ${Number(target.id)};
    ALTER TABLE role_grants ENABLE TRIGGER role_grants_no_change;`);
  const session = await signIn(target.id);
  assert.equal(await canModerate(session), false);
  const check = await checkGrant(t.db, { id: target.id, role: 'moderator', roleVersion: 1 });
  assert.match(check.reasons.join(), /signature does not verify/);
});

test('PQ-16: two role changes at once leave one consistent, signed state', async () => {
  const admin = await signedAdmin();
  const target = await student();
  const codeA = await stepUp(admin);
  const send = (role) => t.call(`/api/users/${target.id}/role`, { method: 'POST', cookie: admin.cookie, body: { role }, headers: { 'X-MFA-Code': codeA } });
  // Same code twice: the step-up grace window lets the second one through once the first passed.
  const results = await Promise.all([send('moderator'), send('sipper')]);
  const ok = results.filter((r) => r.status === 204).length;
  assert.ok(ok >= 1, `at least one change wins (${results.map((r) => r.status)})`);
  const row = await userRow(target.id);
  const newest = (await grantsOf(target.id)).at(-1);
  assert.deepEqual({ role: newest.role, version: newest.version }, { role: row.role, version: row.role_version });
  assert.equal((await checkGrant(t.db, { id: target.id, role: row.role, roleVersion: row.role_version })).ok, true);
});

// ---------- failures stay closed ----------

test('if the signing keys are missing, the role change fails and nothing changes', async () => {
  const admin = await signedAdmin();
  const target = await student();
  delete process.env.PQ_SLHDSA_PRIVATE_KEY;
  resetRoleGrantCache();
  try {
    assert.equal((await setRole(admin, target, 'moderator')).status, 500);
    assert.deepEqual(await userRow(target.id), { role: 'spiller', role_version: 0 }, 'rolled back');
    assert.deepEqual(await grantsOf(target.id), []);
  } finally {
    useSigningKeys(keys);
  }
});

test('grants signed with keys that are not in the trust file are refused', async () => {
  const admin = await signedAdmin();
  const rogue = generateKeySet();
  writeTrust(keys, rogue); // trust both while signing ...
  useSigningKeys(rogue);
  const target = await student();
  assert.equal((await setRole(admin, target, 'moderator')).status, 204);
  writeTrust(keys); // ... then the rogue keys are dropped from the pinned file
  useSigningKeys(keys);
  assert.equal(await canModerate(await signIn(target.id)), false);
  // Without --resign the bootstrap only lists it: a failing grant could be tampering.
  const look = await bootstrapGrants(await getDb());
  assert.ok(look.skipped.some((s) => s.id === target.id));
  assert.equal(await canModerate(await signIn(target.id)), false);
  // After a real key change, --resign re-signs it with the trusted keys.
  const { signed } = await bootstrapGrants(await getDb(), { resign: true });
  assert.ok(signed.some((s) => s.id === target.id && s.role === 'moderator'));
  assert.equal(await canModerate(await signIn(target.id)), true);
});

test('bootstrap signs accounts with no grant yet, refuses tampered ones, and is safe to run twice', async () => {
  // A Moderator from before v11: no grant at all.
  const legacy = await student('moderator');
  // A tampered account: a real Sipper grant, then users.role set to moderator by hand.
  const admin = await signedAdmin();
  const victim = await student();
  await setRole(admin, victim, 'sipper');
  await t.db.query(`UPDATE users SET role = 'moderator' WHERE id = $1`, [victim.id]);

  const preview = await bootstrapGrants(await getDb(), { dryRun: true });
  assert.ok(preview.signed.some((s) => s.id === legacy.id), 'dry run lists the legacy Moderator');
  assert.equal((await grantsOf(legacy.id)).length, 0, 'dry run changes nothing');

  const first = await bootstrapGrants(await getDb());
  assert.ok(first.signed.some((s) => s.id === legacy.id && s.role === 'moderator'));
  assert.ok(first.skipped.some((s) => s.id === victim.id), 'the tampered account is listed, not signed');
  assert.ok(!first.signed.some((s) => s.id === victim.id));
  assert.equal(await canModerate(await signIn(legacy.id)), true);
  assert.equal(await canModerate(await signIn(victim.id)), false);

  const second = await bootstrapGrants(await getDb());
  assert.ok(!second.signed.some((s) => s.id === legacy.id), 'already valid: skipped quietly');
});

test('a rewound role_version cannot make the next grant collide with an old one', async () => {
  const admin = await signedAdmin();
  const target = await student();
  await setRole(admin, target, 'moderator'); // v1
  await setRole(admin, target, 'sipper'); // v2
  await t.db.query('UPDATE users SET role_version = 0 WHERE id = $1', [target.id]); // the rewind
  assert.equal((await setRole(admin, target, 'spiller')).status, 204);
  assert.deepEqual(await userRow(target.id), { role: 'spiller', role_version: 3 });
});

test('a preview grant is refused by a server running as production (PQ-13)', async () => {
  const admin = await signedAdmin();
  const target = await student();
  await setRole(admin, target, 'moderator'); // signed for "local"
  // A production server has its own trust file; even with the same keys, the env inside the grant differs.
  writeFileSync(join(dir, 'pq-public.production.json'), JSON.stringify({
    suite: SUITE, env: 'production',
    keys: Object.keys(FAMILIES).map((family) => ({
      family, keyId: keyId(keys[family].publicKey), publicKey: exportPublicKey(keys[family].publicKey), status: 'active',
    })),
  }));
  process.env.VERCEL_ENV = 'production';
  resetRoleGrantCache();
  try {
    const check = await checkGrant(t.db, { id: target.id, role: 'moderator', roleVersion: 1 });
    assert.match(check.reasons.join(), /signed for local, this is production/);
  } finally {
    delete process.env.VERCEL_ENV;
    resetRoleGrantCache();
  }
});
