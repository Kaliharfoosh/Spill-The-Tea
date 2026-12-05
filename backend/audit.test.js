// Unit tests for the audit log helper (WP 2.4). Run with: npm test
// The first group uses a fake database that only records the SQL, to check what we send.
// The last group runs on a fresh in-memory PGlite (real Postgres, never DATABASE_URL).
// The routes that call it are tested in backend/admin.test.js.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { PGlite } from '@electric-sql/pglite';
import { logAudit, listAudit, audit, isAuditFilter, AUDIT_ACTIONS } from './audit.js';
import { SCHEMA, checkSchemaVersion } from './db/schema.js';

// Records the INSERTs and SELECTs we send. The chain's lock and "previous hash" queries (backend/auditChain.js)
// are answered but not recorded, so each test sees just the statement it is about.
function fakeDb() {
  const calls = [];
  const db = {
    calls,
    query: async (sql, params) => {
      if (/pg_advisory_xact_lock|WHERE hash IS NOT NULL/.test(sql)) return { rows: [] };
      calls.push({ sql, params });
      return { rows: [{ id: 1, at: new Date() }] };
    },
    transaction: (work) => work(db),
  };
  return db;
}

const ok = { actorId: 3, action: 'cup.serve', target: 'cup:7' };

// ---------- what logAudit sends ----------

test('logAudit inserts one row with placeholders, never values inside the SQL', async () => {
  const db = fakeDb();
  const requestId = randomUUID();
  await logAudit({ ...ok, requestId }, db);
  assert.equal(db.calls.length, 1);
  const { sql, params } = db.calls[0];
  assert.match(sql, /^INSERT INTO audit_log \(actor_id, action, target, request_id, at, prev_hash, hash\)\s+VALUES \(\$1, \$2, \$3, \$4, \$5, \$6, \$7\)/);
  assert.deepEqual(params.slice(0, 4), [3, 'cup.serve', 'cup:7', requestId]);
  assert.match(params[6], /^[0-9a-f]{96}$/, 'a SHA-384 chain hash');
  assert.doesNotMatch(sql, /cup:7|cup\.serve/);
});

test('the request ID is optional', async () => {
  const db = fakeDb();
  await logAudit(ok, db);
  assert.equal(db.calls[0].params[3], null);
});

test('the actions use the same names as the logSafe events in the routes', () => {
  for (const action of ['cup.serve', 'cup.drain', 'reports.resolved', 'cup.verdict.steeped', 'cup.verdict.weak',
    'role.changed.spiller', 'role.changed.moderator', 'user.disabled', 'mfa.reset']) {
    assert.ok(Object.hasOwn(AUDIT_ACTIONS, action), action);
  }
  assert.ok(Object.isFrozen(AUDIT_ACTIONS));
});

test('nobody can be recorded as made Admin, and cup events with an author or reporter do not exist', () => {
  for (const action of ['role.changed.admin', 'cup.created', 'cup.edited', 'cup.deleted', 'cup.reported']) {
    assert.ok(!Object.hasOwn(AUDIT_ACTIONS, action), action);
  }
});

test('an action that is not on the list is refused and nothing is written', async () => {
  const db = fakeDb();
  for (const action of ['cup.unmask', 'cup.created', 'author.reveal', 'role.changed.admin', 'role.changed', 'toString', '__proto__', '', undefined]) {
    await assert.rejects(logAudit({ ...ok, action }, db), TypeError, `${String(action)} was accepted`);
  }
  assert.equal(db.calls.length, 0);
});

test('a target that is not "user:<id>" or "cup:<id>" is refused', async () => {
  const db = fakeDb();
  const bad = ['cup:0', 'cup:-1', 'cup:01', 'cup:7 ', 'cup:7;DROP TABLE users', 'post:7', 'student@bue.edu.eg', 'cup:abc', `cup:${2 ** 60}`, '', null, 7];
  for (const target of bad) await assert.rejects(logAudit({ ...ok, target }, db), TypeError, `${String(target)} was accepted`);
  assert.equal(db.calls.length, 0);
});

test('role-wide runbook actions take a role target, and only a real role (WP 5.2)', async () => {
  const db = fakeDb();
  await logAudit({ actorId: 1, action: 'sessions.revoked.role', target: 'role:moderator' }, db);
  assert.deepEqual(db.calls[0].params.slice(0, 4), [1, 'sessions.revoked.role', 'role:moderator', null]);
  for (const target of ['role:unmask', 'role:Admin', 'role:', 'role:moderator;x', 'user:5']) {
    await assert.rejects(logAudit({ actorId: 1, action: 'sessions.revoked.role', target }, db), TypeError, target);
  }
  await assert.rejects(logAudit({ actorId: 1, action: 'sessions.revoked', target: 'role:sipper' }, db), /needs a user target/);
  await assert.rejects(logAudit({ actorId: 1, action: 'mfa.reset', target: 'role:sipper' }, db), /needs a user target/);
  assert.equal(db.calls.length, 1);
});

test('each action only takes its own kind of target', async () => {
  const db = fakeDb();
  await assert.rejects(logAudit({ actorId: 1, action: 'cup.drain', target: 'user:5' }, db), /needs a cup target/);
  await assert.rejects(logAudit({ actorId: 1, action: 'role.changed.spiller', target: 'cup:5' }, db), /needs a user target/);
  assert.equal(db.calls.length, 0);
});

test('the actor must be a real user id, and the request ID must be ours', async () => {
  const db = fakeDb();
  for (const actorId of [0, -1, 1.5, '3', null, undefined]) await assert.rejects(logAudit({ ...ok, actorId }, db), TypeError);
  for (const requestId of ['hello', 'not-a-uuid\n{"fake":"line"}', 42]) await assert.rejects(logAudit({ ...ok, requestId }, db), TypeError);
  assert.equal(db.calls.length, 0);
});

test('there is no way to pass extra text: unknown fields never reach the database', async () => {
  const db = fakeDb();
  await logAudit({ ...ok, note: 'written by user 12', author: 12, reporter: 4, code: '123456' }, db);
  assert.deepEqual(db.calls[0].params.slice(0, 4), [3, 'cup.serve', 'cup:7', null]);
});

test('audit(req) refuses a request with nobody logged in', async () => {
  await assert.rejects(audit({ id: randomUUID() }, 'cup.serve', 'cup:7'), TypeError);
});

// ---------- filters and listAudit ----------

test('filters are exact actions or their families, nothing else', () => {
  for (const f of ['cup.serve', 'cup.verdict', 'cup', 'role.changed', 'role.changed.spiller', 'user.disabled', 'user']) assert.ok(isAuditFilter(f), f);
  for (const f of ['role.%', "x' OR '1'='1", 'role.changed.admin', 'cup.created', '', null, 'constructor']) assert.ok(!isAuditFilter(f), String(f));
});

test('listAudit checks its filters before querying', async () => {
  const db = fakeDb();
  await assert.rejects(listAudit({ action: "x' OR '1'='1" }, db), TypeError);
  await assert.rejects(listAudit({ action: 'role.%' }, db), TypeError);
  await assert.rejects(listAudit({ limit: 0 }, db), TypeError);
  await assert.rejects(listAudit({ limit: 500 }, db), TypeError);
  await assert.rejects(listAudit({ beforeId: -3 }, db), TypeError);
  assert.equal(db.calls.length, 0);
  await listAudit({ action: 'role.changed', beforeId: 10, limit: 5 }, db);
  assert.deepEqual(db.calls[0].params, ['role.changed', 10, 5]);
});

// ---------- on real Postgres (PGlite in memory) ----------

async function freshDb() {
  const db = new PGlite();
  await checkSchemaVersion(db);
  await db.exec(SCHEMA);
  // Two students, so actor and target handles can be shown.
  await db.query(`INSERT INTO users (handle, role, google_sub_hash) VALUES ('mod_one', 'moderator', 'sub-1'), ('new_witness', 'sipper', 'sub-2')`);
  return db;
}

test('on Postgres: rows are saved and listed newest first, with handles, filtered by action or family', async () => {
  const db = await freshDb();
  const requestId = randomUUID();
  await logAudit({ actorId: 1, action: 'role.changed.spiller', target: 'user:2', requestId }, db);
  await logAudit({ actorId: 1, action: 'cup.serve', target: 'cup:7' }, db);
  await logAudit({ actorId: 1, action: 'cup.drain', target: 'cup:7' }, db);
  await logAudit({ actorId: 1, action: 'cup.verdict.weak', target: 'cup:8' }, db);

  const all = await listAudit({}, db);
  assert.deepEqual(all.map((r) => r.action), ['cup.verdict.weak', 'cup.drain', 'cup.serve', 'role.changed.spiller']);
  const promotion = all[3];
  assert.equal(promotion.request_id, requestId);
  assert.equal(promotion.actor_handle, 'mod_one');
  assert.equal(promotion.target_handle, 'new_witness');
  assert.equal(all[0].target_handle, null, 'a cup target is never linked to a person');

  assert.deepEqual((await listAudit({ action: 'role.changed' }, db)).map((r) => r.target), ['user:2']);
  assert.deepEqual((await listAudit({ action: 'cup.verdict' }, db)).map((r) => r.action), ['cup.verdict.weak']);
  assert.deepEqual((await listAudit({ action: 'cup.drain' }, db)).map((r) => r.action), ['cup.drain']);
  assert.equal((await listAudit({ action: 'cup' }, db)).length, 3);
  await db.close();
});

test('on Postgres: paging with beforeId and limit', async () => {
  const db = await freshDb();
  for (let i = 1; i <= 5; i++) await logAudit({ actorId: 1, action: 'cup.serve', target: `cup:${i}` }, db);
  const first = await listAudit({ limit: 2 }, db);
  assert.deepEqual(first.map((r) => r.target), ['cup:5', 'cup:4']);
  const next = await listAudit({ limit: 2, beforeId: Number(first.at(-1).id) }, db);
  assert.deepEqual(next.map((r) => r.target), ['cup:3', 'cup:2']);
  await db.close();
});

test('on Postgres: the audit_log table has no column that could hold an author, reporter or free text', async () => {
  const db = await freshDb();
  const { rows } = await db.query(
    `SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'audit_log'`,
  );
  assert.deepEqual(rows.map((r) => r.column_name).sort(), ['action', 'actor_id', 'at', 'hash', 'id', 'prev_hash', 'request_id', 'target'], 'the v12 chain columns hold only hashes');
  await db.close();
});
