// Tests for the tamper-evident audit log (PQ-ACIL Milestone C, backend/auditChain.js).
// Each test runs on a fresh in-memory PGlite (real Postgres, never DATABASE_URL) with throwaway keys.
// Tampering is done the way a database owner could: switch the append-only trigger off, change rows,
// switch it back on.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { SCHEMA, checkSchemaVersion } from './db/schema.js';
import { logAudit } from './audit.js';
import {
  createCheckpoint, merkleRoot, readAuditRows, rowHash, verifyAuditLog, verifyChain, verifyCheckpoint,
} from './auditChain.js';
import { nextSeq, readCheckpoints, writeCheckpoint } from './auditCheckpoints.js';
import { FAMILIES, SUITE, exportPublicKey, generateKeySet, keyId, loadTrustStore, signArtifact } from './pq/dualSign.js';

function trustFor(env, keySet, status = 'active') {
  return loadTrustStore({
    suite: SUITE,
    env,
    keys: Object.keys(FAMILIES).map((family) => ({
      family, keyId: keyId(keySet[family].publicKey), publicKey: exportPublicKey(keySet[family].publicKey), status,
    })),
  });
}
const privateOf = (keySet) => ({ mldsa: keySet.mldsa.privateKey, slhdsa: keySet.slhdsa.privateKey });

// One key set for the whole file: SLH-DSA key generation and signing are slow.
const keySet = generateKeySet();
const keys = privateOf(keySet);
const trust = trustFor('local', keySet);
const env = 'local';

async function freshDb() {
  const db = new PGlite();
  await checkSchemaVersion(db);
  await db.exec(SCHEMA);
  return db;
}

async function write(db, n, start = 1) {
  for (let i = start; i < start + n; i++) await logAudit({ actorId: 1, action: 'cup.serve', target: `cup:${i}` }, db);
}

// As the owner: bypass the append-only trigger for one statement.
async function tamper(db, sql, params) {
  await db.exec('ALTER TABLE audit_log DISABLE TRIGGER USER');
  await db.query(sql, params);
  await db.exec('ALTER TABLE audit_log ENABLE TRIGGER USER');
}

// ---------- the chain ----------

test('every new row is linked to the one before it, and the chain checks out', async () => {
  const db = await freshDb();
  await write(db, 4);
  const rows = await readAuditRows(db);
  assert.equal(rows.length, 4);
  assert.equal(rows[0].prev_hash, null, 'the first chained row links to nothing');
  for (let i = 1; i < rows.length; i++) assert.equal(rows[i].prev_hash, rows[i - 1].hash);
  for (const row of rows) assert.equal(rowHash(row), row.hash, 'the stored hash is the hash of the stored row');
  assert.deepEqual(verifyChain(rows), { ok: true, legacy: 0, chained: 4, head: rows[3].hash, problems: [] });
  await db.close();
});

test('rows from before v12 (no hash) are allowed only before the chain starts', async () => {
  const db = await freshDb();
  await db.query(`INSERT INTO audit_log (actor_id, action, target) VALUES (1, 'cup.serve', 'cup:1')`); // legacy
  await write(db, 2, 2);
  let check = verifyChain(await readAuditRows(db));
  assert.equal(check.ok, true);
  assert.equal(check.legacy, 1);
  assert.equal(check.chained, 2);

  // A row slipped in later without a hash (e.g. raw SQL, bypassing logAudit) is reported.
  await db.query(`INSERT INTO audit_log (actor_id, action, target) VALUES (1, 'cup.drain', 'cup:9')`);
  check = verifyChain(await readAuditRows(db));
  assert.equal(check.ok, false);
  assert.match(check.problems[0].reason, /without a hash after the chain started/);
  await db.close();
});

test('editing a row breaks its hash', async () => {
  const db = await freshDb();
  await write(db, 4);
  await tamper(db, `UPDATE audit_log SET action = 'cup.drain' WHERE id = 2`);
  const check = verifyChain(await readAuditRows(db));
  assert.equal(check.ok, false);
  assert.deepEqual(check.problems.map((p) => p.id), [2], 'reported once, at the edited row');
  assert.match(check.problems[0].reason, /edited/);
  await db.close();
});

test('deleting, inserting or reordering rows breaks the links', async () => {
  const deleted = await freshDb();
  await write(deleted, 4);
  await tamper(deleted, 'DELETE FROM audit_log WHERE id = 2');
  let check = verifyChain(await readAuditRows(deleted));
  assert.deepEqual(check.problems.map((p) => p.id), [3]);
  assert.match(check.problems[0].reason, /removed, added or moved/);
  await deleted.close();

  const inserted = await freshDb();
  await write(inserted, 3);
  const rows = await readAuditRows(inserted);
  // A fake row with a correct-looking hash, linked to row 1, put in as id 99 is still out of place.
  const fake = { prev_hash: rows[0].hash, at: rows[0].at, actor_id: 1, action: 'user.disabled', target: 'user:5', request_id: null };
  await inserted.query(
    'INSERT INTO audit_log (id, actor_id, action, target, at, prev_hash, hash) VALUES (99, $1, $2, $3, $4, $5, $6)',
    [1, 'user.disabled', 'user:5', fake.at, fake.prev_hash, rowHash(fake)],
  );
  check = verifyChain(await readAuditRows(inserted));
  assert.deepEqual(check.problems.map((p) => p.id), [99]);
  await inserted.close();

  const swapped = await freshDb();
  await write(swapped, 3);
  await tamper(swapped, `UPDATE audit_log SET id = CASE id WHEN 2 THEN 3 WHEN 3 THEN 2 END + 100 WHERE id IN (2, 3)`);
  check = verifyChain(await readAuditRows(swapped));
  assert.equal(check.ok, false);
  await swapped.close();
});

test('writes at the same moment still form one unbroken chain (the advisory lock)', async () => {
  const db = await freshDb();
  await Promise.all(Array.from({ length: 12 }, (_, i) => logAudit({ actorId: 1, action: 'cup.serve', target: `cup:${i + 1}` }, db)));
  const check = verifyChain(await readAuditRows(db));
  assert.equal(check.ok, true, JSON.stringify(check.problems));
  assert.equal(check.chained, 12);
  await db.close();
});

test('a failed insert writes nothing and leaves the chain intact', async () => {
  const db = await freshDb();
  await write(db, 2);
  const before = await readAuditRows(db);
  const failing = { query: db.query.bind(db), transaction: (work) => db.transaction(async (tx) => {
    await work(tx);
    throw new Error('the request failed after the audit row');
  }) };
  await assert.rejects(logAudit({ actorId: 1, action: 'cup.serve', target: 'cup:3' }, failing), /request failed/);
  await write(db, 1, 4);
  const after = await readAuditRows(db);
  assert.equal(after.length, 3);
  assert.equal(verifyChain(after).ok, true);
  assert.equal(after[2].prev_hash, before[1].hash, 'the rolled-back row left no trace in the chain');
  await db.close();
});

// ---------- Merkle root ----------

test('the Merkle root changes when any row changes, and leaves and nodes cannot be confused', () => {
  const row = (id, action = 'cup.serve') => ({ id, at: new Date(0), actor_id: 1, action, target: 'cup:1', request_id: null, prev_hash: null, hash: null });
  const rows = [1, 2, 3, 4, 5].map((id) => row(id));
  const root = merkleRoot(rows);
  assert.match(root, /^[0-9a-f]{96}$/);
  assert.equal(merkleRoot(rows), root, 'same rows, same root');
  assert.notEqual(merkleRoot(rows.slice(0, 4)), root, 'a removed row');
  assert.notEqual(merkleRoot([...rows.slice(0, 2), row(3, 'cup.drain'), ...rows.slice(3)]), root, 'an edited row');
  assert.notEqual(merkleRoot([rows[1], rows[0], ...rows.slice(2)]), root, 'a reordering');
  assert.notEqual(merkleRoot([]), merkleRoot([row(1)]));
});

// ---------- signed checkpoints ----------

test('a checkpoint is dual-signed and matches the untouched log', async () => {
  const db = await freshDb();
  await db.query(`INSERT INTO audit_log (actor_id, action, target) VALUES (1, 'cup.serve', 'cup:1')`); // legacy row: covered too
  await write(db, 3, 2);
  const artifact = await createCheckpoint(db, { env, seq: 1, keys, trust });
  assert.equal(artifact.body.type, 'audit-checkpoint');
  assert.equal(artifact.body.subject, 'audit_log');
  assert.equal(artifact.body.version, 1);
  assert.deepEqual(Object.keys(artifact.body.payload).sort(), ['chainHead', 'count', 'root', 'toId']);
  assert.equal(artifact.body.payload.count, 4);
  assert.ok(artifact.signatures.mldsa && artifact.signatures.slhdsa);

  await write(db, 2, 5); // newer rows don't affect an older checkpoint
  const rows = await readAuditRows(db);
  assert.deepEqual(verifyCheckpoint(artifact, { trust, env, seq: 1, rows }), { ok: true, reasons: [] });
  const report = verifyAuditLog(rows, [{ seq: 1, artifact }], { trust, env });
  assert.equal(report.ok, true);
  assert.equal(report.uncovered, 2);
  await db.close();
});

test('rewriting the log and recomputing every hash passes the chain but fails the signed checkpoint', async () => {
  const db = await freshDb();
  await write(db, 4);
  const artifact = await createCheckpoint(db, { env, seq: 1, keys, trust });

  // The attacker changes row 2 and re-links every row after it: the chain alone looks perfect.
  const rows = await readAuditRows(db);
  let prev = rows[0].hash;
  await db.exec('ALTER TABLE audit_log DISABLE TRIGGER USER');
  for (const row of rows.slice(1)) {
    const changed = { ...row, prev_hash: prev, action: row.id === 2 ? 'cup.drain' : row.action };
    const hash = rowHash(changed);
    await db.query('UPDATE audit_log SET action = $2, prev_hash = $3, hash = $4 WHERE id = $1', [row.id, changed.action, prev, hash]);
    prev = hash;
  }
  await db.exec('ALTER TABLE audit_log ENABLE TRIGGER USER');

  const now = await readAuditRows(db);
  assert.equal(verifyChain(now).ok, true, 'the chain was rebuilt');
  const check = verifyCheckpoint(artifact, { trust, env, seq: 1, rows: now });
  assert.equal(check.ok, false);
  assert.ok(check.reasons.some((r) => /Merkle root differs/.test(r)));
  await db.close();
});

test('deleting the newest covered rows is caught by the checkpoint count', async () => {
  const db = await freshDb();
  await write(db, 4);
  const artifact = await createCheckpoint(db, { env, seq: 1, keys, trust });
  await tamper(db, 'DELETE FROM audit_log WHERE id >= 3');
  const rows = await readAuditRows(db);
  assert.equal(verifyChain(rows).ok, true, 'cutting the end leaves a valid chain');
  const check = verifyCheckpoint(artifact, { trust, env, seq: 1, rows });
  assert.equal(check.ok, false);
  assert.ok(check.reasons.some((r) => /signed 4 rows up to id 4, the database has 2/.test(r)));
  await db.close();
});

test('a fake checkpoint, a moved checkpoint, or one from another environment is refused', async () => {
  const db = await freshDb();
  await write(db, 3);
  const rows = await readAuditRows(db);
  const real = await createCheckpoint(db, { env, seq: 2, keys, trust });

  // Signed with the attacker's own keys, which are not in the pinned trust file.
  const attacker = privateOf(generateKeySet());
  const fake = signArtifact({ env, type: 'audit-checkpoint', subject: 'audit_log', version: 2, payload: real.body.payload }, attacker);
  assert.equal(verifyCheckpoint(fake, { trust, env, seq: 2, rows }).ok, false);

  // Payload edited after signing (e.g. to bless a shorter log).
  const edited = structuredClone(real);
  edited.body.payload.count = 2;
  assert.equal(verifyCheckpoint(edited, { trust, env, seq: 2, rows }).ok, false);

  // The real checkpoint 2 saved as checkpoint 3: its signed version says 2.
  assert.equal(verifyCheckpoint(real, { trust, env, seq: 3, rows }).ok, false);

  // A local checkpoint checked as production.
  assert.equal(verifyCheckpoint(real, { trust: trustFor('production', keySet), env: 'production', seq: 2, rows }).ok, false);

  // One of the two signatures removed: both are required.
  const half = structuredClone(real);
  delete half.signatures.slhdsa;
  assert.equal(verifyCheckpoint(half, { trust, env, seq: 2, rows }).ok, false);
  await db.close();
});

test('checkpoints refuse a broken chain, and keys that are not in the trust file', async () => {
  const db = await freshDb();
  await write(db, 3);
  await assert.rejects(createCheckpoint(db, { env, seq: 1, keys: privateOf(generateKeySet()), trust }), /not an active key/);
  await tamper(db, `UPDATE audit_log SET target = 'cup:99' WHERE id = 2`);
  await assert.rejects(createCheckpoint(db, { env, seq: 1, keys, trust }), /chain is broken at row 2/);
  await db.close();
});

test('a later checkpoint that covers fewer rows than an earlier one is reported', async () => {
  const db = await freshDb();
  await write(db, 3);
  const first = await createCheckpoint(db, { env, seq: 1, keys, trust });
  await write(db, 2, 4);
  const second = await createCheckpoint(db, { env, seq: 2, keys, trust });
  const rows = await readAuditRows(db);
  assert.equal(verifyAuditLog(rows, [{ seq: 1, artifact: first }, { seq: 2, artifact: second }], { trust, env }).ok, true);
  // Files swapped round: the order check catches it even though each signature is valid.
  const swapped = verifyAuditLog(rows, [{ seq: 1, artifact: second }, { seq: 2, artifact: first }], { trust, env });
  assert.equal(swapped.ok, false);
  await db.close();
});

// ---------- checkpoint files ----------

test('checkpoint files are numbered, read back in order, and never overwritten', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'checkpoints-'));
  try {
    const db = await freshDb();
    await write(db, 2);
    assert.equal(nextSeq(env, dir), 1);
    const one = await createCheckpoint(db, { env, seq: 1, keys, trust });
    writeCheckpoint(env, 1, one, dir);
    assert.equal(nextSeq(env, dir), 2);
    assert.throws(() => writeCheckpoint(env, 1, one, dir), /already exists/);
    assert.deepEqual(readdirSync(dir), ['local-000001.json']);
    const [read] = readCheckpoints(env, dir);
    assert.equal(read.seq, 1);
    assert.deepEqual(read.artifact, one);
    assert.deepEqual(readCheckpoints('production', dir), [], 'other environments are kept apart');
    assert.equal(verifyAuditLog(await readAuditRows(db), readCheckpoints(env, dir), { trust, env }).ok, true);
    await db.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
