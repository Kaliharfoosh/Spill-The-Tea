#!/usr/bin/env node
// npm run audit-poc - live proof of the tamper-evident audit log (PQ-ACIL Milestone C).
//
// Builds a throwaway in-memory database, writes audit rows through logAudit(), signs a checkpoint, then
// tampers with the log the way a database OWNER could (switch the append-only trigger off, change
// rows, switch it back on) and shows what the verifier says each time.
// Needs no .env, touches no real database, prints no key. Exits 1 if any result differs from what is
// expected, so it doubles as a check. Takes a few seconds (each checkpoint costs one SLH-DSA signature).
import { PGlite } from '@electric-sql/pglite';
import { SCHEMA } from '../backend/db/schema.js';
import { logAudit } from '../backend/audit.js';
import { createCheckpoint, readAuditRows, rowHash, summarize, verifyAuditLog } from '../backend/auditChain.js';
import { FAMILIES, SUITE, exportPublicKey, generateKeySet, keyId, loadTrustStore, signArtifact } from '../backend/pq/dualSign.js';

const env = 'production'; // pretend: the keys are made here, in memory
const trustFor = (keySet) => loadTrustStore({
  suite: SUITE,
  env,
  keys: Object.keys(FAMILIES).map((family) => ({
    family, keyId: keyId(keySet[family].publicKey), publicKey: exportPublicKey(keySet[family].publicKey), status: 'active',
  })),
});
const privateOf = (keySet) => ({ mldsa: keySet.mldsa.privateKey, slhdsa: keySet.slhdsa.privateKey });
const ours = generateKeySet();
const keys = privateOf(ours);
const trust = trustFor(ours);

const EVENTS = [
  ['role.changed.moderator', 'user:4'], ['cup.serve', 'cup:11'], ['cup.drain', 'cup:12'],
  ['user.disabled', 'user:9'], ['mfa.reset', 'user:5'], ['cup.verdict.steeped', 'cup:13'],
];

// A fresh copy of the same story for every scenario: 1 row from before v12, 6 chained rows,
// checkpoint 1 signed, then 2 more rows that no checkpoint covers yet.
async function story() {
  const db = new PGlite();
  await db.exec(SCHEMA);
  await db.query(`INSERT INTO audit_log (actor_id, action, target) VALUES (1, 'cup.serve', 'cup:10')`); // pre-v12 row
  for (const [action, target] of EVENTS) await logAudit({ actorId: 1, action, target }, db);
  const checkpoint = await createCheckpoint(db, { env, seq: 1, keys, trust });
  await logAudit({ actorId: 1, action: 'cup.serve', target: 'cup:14' }, db);
  await logAudit({ actorId: 1, action: 'cup.serve', target: 'cup:15' }, db);
  return { db, checkpoints: [{ seq: 1, artifact: checkpoint }] };
}

async function asOwner(db, work) {
  await db.exec('ALTER TABLE audit_log DISABLE TRIGGER USER');
  await work();
  await db.exec('ALTER TABLE audit_log ENABLE TRIGGER USER');
}

// Re-link every chained row after an edit, as a careful attacker would (no secret is needed for that).
async function relinkFrom(db) {
  const rows = await readAuditRows(db);
  let prev = null;
  for (const row of rows) {
    if (row.hash === null) continue;
    const hash = rowHash({ ...row, prev_hash: prev });
    await db.query('UPDATE audit_log SET prev_hash = $2, hash = $3 WHERE id = $1', [row.id, prev, hash]);
    prev = hash;
  }
}

const scenarios = [
  ['C-1', 'Untouched log', true, async () => {}],
  ['C-2', 'Edit one row (Admin disabled user:9 -> user:8)', false, async (db) => asOwner(db, () =>
    db.query(`UPDATE audit_log SET target = 'user:8' WHERE action = 'user.disabled'`))],
  ['C-3', 'Edit one row AND recompute every hash after it', false, async (db) => asOwner(db, async () => {
    await db.query(`UPDATE audit_log SET target = 'user:8' WHERE action = 'user.disabled'`);
    await relinkFrom(db);
  })],
  ['C-4', 'Delete a covered row and re-link the chain', false, async (db) => asOwner(db, async () => {
    await db.query(`DELETE FROM audit_log WHERE action = 'mfa.reset'`);
    await relinkFrom(db);
  })],
  ['C-5', 'Delete the pre-v12 row (it has no hash)', false, async (db) => asOwner(db, () =>
    db.query('DELETE FROM audit_log WHERE hash IS NULL'))],
  ['C-6', 'Insert a fake row linked into the signed part of the chain', false, async (db) => {
    // Linked to row 7 (the last signed row), as if it had happened before rows 8 and 9.
    const { rows: [seven] } = await db.query('SELECT hash FROM audit_log WHERE id = 7');
    const fake = { prev_hash: seven.hash, at: new Date().toISOString(), actor_id: 1, action: 'role.changed.moderator', target: 'user:66', request_id: null };
    await db.query('INSERT INTO audit_log (id, actor_id, action, target, at, prev_hash, hash) VALUES (100, $1, $2, $3, $4, $5, $6)',
      [1, fake.action, fake.target, fake.at, fake.prev_hash, rowHash(fake)]);
  }],
  ['C-7', 'Forge a new checkpoint for the edited log with the attacker\'s own keys', false, async (db, state) => {
    await asOwner(db, async () => {
      await db.query(`UPDATE audit_log SET target = 'user:8' WHERE action = 'user.disabled'`);
      await relinkFrom(db);
    });
    const attacker = privateOf(generateKeySet());
    const rows = await readAuditRows(db);
    state.checkpoints[0].artifact = signArtifact(
      { env, type: 'audit-checkpoint', subject: 'audit_log', version: 1, payload: summarize(rows.filter((r) => r.id <= 7)) },
      attacker,
    );
  }],
  ['C-8', 'LIMIT: delete the 2 rows newer than the last checkpoint', true, async (db) => asOwner(db, () =>
    db.query('DELETE FROM audit_log WHERE id > 7'))],
];

console.log('Tamper-evident audit log proof of concept (PQ-ACIL Milestone C)');
console.log(`Node ${process.version}, OpenSSL ${process.versions.openssl}, suite ${SUITE}`);
console.log('Story: 1 row from before v12, 6 chained rows, checkpoint 1 signed (rows 1-7), then 2 more rows.\n');

let failures = 0;
for (const [id, name, expectOk, attack] of scenarios) {
  const state = await story();
  await attack(state.db, state);
  const report = verifyAuditLog(await readAuditRows(state.db), state.checkpoints, { trust, env });
  const reasons = [
    ...report.chain.problems.map((p) => `chain: row ${p.id}: ${p.reason}`),
    ...report.checkpoints.flatMap((c) => c.reasons.map((r) => `checkpoint ${c.seq}: ${r}`)),
  ];
  const good = report.ok === expectOk;
  if (!good) failures += 1;
  console.log(`${good ? 'as expected' : 'UNEXPECTED '}  ${id.padEnd(4)} ${report.ok ? 'INTACT  ' : 'DETECTED'}  ${name}`);
  for (const reason of reasons.slice(0, 3)) console.log(`${' '.repeat(28)}${reason}`);
  await state.db.close();
}
console.log('\nC-8 is the honest limit: rows newer than the newest checkpoint are protected only by the chain,');
console.log('which an owner can rebuild. Checkpoint often (runbook scenario G) to keep that window short.');
console.log(failures ? `\n${failures} result(s) differ from what was expected.` : '\nEvery result is as expected.');
process.exitCode = failures ? 1 : 0;
