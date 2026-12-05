// Tamper-evident audit log (PQ-ACIL Milestone C, docs/pq-signatures-plan.md section 6).
//
// The problem: audit_log is append-only because a trigger says so (WP 1.10). But the live app connects
// as the database OWNER (the restricted spill_app role was not set up, docs/db-roles.md), and an owner
// can switch the trigger off, edit or delete rows, and switch it back on. Nobody would notice.
//
// The fix has two layers:
//
// 1. HASH CHAIN. Every new row stores hash = SHA-384(its fields + prev_hash), where prev_hash is the
//    hash of the row before it. Edit a row and its hash no longer matches; delete or reorder rows and
//    the next row's prev_hash points at something that isn't there. On its own this only catches
//    clumsy tampering: there is no secret, so an attacker can recompute every hash after their edit.
//
// 2. SIGNED CHECKPOINTS. scripts/audit-checkpoint.js computes a Merkle root over EVERY row up to now
//    (one hash that changes if any row changes, appears or disappears), dual-signs it with ML-DSA-65
//    and SLH-DSA-SHA2-192s (backend/pq/dualSign.js) and writes it to a file that is committed to git,
//    outside the database. Rewriting the log now also needs the private signing keys (env vars only)
//    AND rewriting git history. scripts/verify-artifacts.js recomputes every root and checks it.
//
//   attack                                       what catches it
//   edit a row's action/target/actor             row hash no longer matches (chain) + root changes
//   edit a row and recompute all hashes after it the signed checkpoint root no longer matches
//   delete rows, or the newest rows              count and root in the checkpoint don't match
//   insert a fake row in the middle              prev_hash links break + root changes
//   write a fake checkpoint                      it has no valid signatures (PQ-07)
//
// Honest limit: rows written AFTER the newest checkpoint are protected only by the chain, so an owner
// who recomputes the hashes can still rewrite them. Checkpoint often (the runbook says daily, and
// before every demo) to keep that window small.
//
// Privacy: only fields already in the row are hashed, and checkpoints reveal only the number of rows
// and hashes. The random request_id in each row makes guessing a row from its hash impractical.
import { createHash } from 'node:crypto';
import { canonicalize } from './pq/canonical.js';
import { keyId, PqError, signArtifact, verifyArtifact } from './pq/dualSign.js';

export const CHECKPOINT_TYPE = 'audit-checkpoint';
export const CHECKPOINT_SUBJECT = 'audit_log';
// One audit row is written at a time: logAudit() and checkpoints take this lock inside a transaction,
// so every row sees the true previous hash and committed rows always form an unbroken prefix.
// (7331 is the schema/migration lock.)
export const AUDIT_LOCK = 7332;

const HASH_RE = /^[0-9a-f]{96}$/;
const sha384 = (data) => createHash('sha384').update(data).digest();

// ---------- rows ----------

// The database gives ids as strings (BIGSERIAL) and times as Date objects. Turn a row into plain
// values that canonicalize() accepts, the same way every time, so the hashes are reproducible.
export function normalizeRow(row) {
  const id = Number(String(row.id));
  if (!Number.isSafeInteger(id) || id < 1) throw new PqError(`audit row has a bad id: ${String(row.id).slice(0, 20)}`);
  const at = row.at instanceof Date ? row.at : new Date(row.at);
  if (Number.isNaN(at.getTime())) throw new PqError(`audit row ${id} has a bad time`);
  return {
    id,
    at: at.toISOString(),
    actor_id: row.actor_id ?? null,
    action: row.action,
    target: row.target ?? null,
    request_id: row.request_id ?? null,
    prev_hash: row.prev_hash ?? null,
    hash: row.hash ?? null,
  };
}

// The hash stored in a row. "v: 1" lets a later format change be told apart. The id is left out
// because Postgres picks it during the INSERT; prev_hash already fixes the row's place in the chain.
export function rowHash({ prev_hash, at, actor_id, action, target, request_id }) {
  return sha384(canonicalize({ v: 1, prev_hash, at, actor_id, action, target, request_id })).toString('hex');
}

// Every audit row, oldest first. upToId limits it to the rows a checkpoint covered.
export async function readAuditRows(db, upToId = null) {
  const { rows } = await db.query(
    `SELECT id, at, actor_id, action, target, request_id, prev_hash, hash FROM audit_log
      WHERE ($1::bigint IS NULL OR id <= $1) ORDER BY id`,
    [upToId],
  );
  return rows.map(normalizeRow);
}

// ---------- writing a chained row (called by logAudit in backend/audit.js) ----------

// Inserts one audit row with its chain hash. `db` must have query() and transaction(); the lock is
// held until the transaction ends, so two requests can never both link to the same previous row.
// `at` is set here, not by Postgres, because it is part of the hash and must be exactly what is stored.
export async function insertChained(db, { actorId, action, target, requestId }) {
  return db.transaction(async (tx) => {
    await tx.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_LOCK]);
    const { rows: [last] } = await tx.query(
      'SELECT hash FROM audit_log WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1',
    );
    const fields = {
      prev_hash: last?.hash ?? null, // null only for the very first chained row
      at: new Date().toISOString(),
      actor_id: actorId,
      action,
      target,
      request_id: requestId,
    };
    const hash = rowHash(fields);
    const { rows } = await tx.query(
      `INSERT INTO audit_log (actor_id, action, target, request_id, at, prev_hash, hash)
       VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id, at`,
      [actorId, action, target, requestId, fields.at, fields.prev_hash, hash],
    );
    return rows[0];
  });
}

// ---------- checking the chain ----------

// rows: from readAuditRows (oldest first). Returns { ok, legacy, chained, head, problems }.
// Rows from before v12 (both hashes NULL) are allowed only BEFORE the first chained row.
export function verifyChain(rows) {
  const problems = [];
  let legacy = 0;
  let chained = 0;
  let head = null; // hash of the newest chained row
  for (const row of rows) {
    if (row.hash === null && row.prev_hash === null) {
      if (chained > 0) problems.push({ id: row.id, reason: 'row without a hash after the chain started' });
      else legacy += 1;
      continue;
    }
    if (row.hash === null || !HASH_RE.test(row.hash)) {
      problems.push({ id: row.id, reason: 'row hash is missing or malformed' });
      continue;
    }
    // The first chained row links to nothing; every later one links to the row before it.
    if (row.prev_hash !== head) {
      problems.push({ id: row.id, reason: 'prev_hash does not match the row before (a row was removed, added or moved)' });
    }
    if (rowHash(row) !== row.hash) problems.push({ id: row.id, reason: 'hash does not match the row (the row was edited)' });
    head = row.hash; // continue from what is stored, so one bad row is reported once, not for every row after it
    chained += 1;
  }
  return { ok: problems.length === 0, legacy, chained, head, problems };
}

// ---------- Merkle root (RFC 6962 style) ----------

// Leaf and node hashes start with different bytes (0x00, 0x01), so a pair of leaves can never be
// passed off as one leaf. An odd node at the end of a level moves up unchanged.
export function leafHash(row) {
  return sha384(Buffer.concat([Buffer.from([0]), Buffer.from(canonicalize(normalizeRow(row)))]));
}

export function merkleRoot(rows) {
  if (rows.length === 0) return sha384(Buffer.alloc(0)).toString('hex');
  let level = rows.map(leafHash);
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(i + 1 < level.length ? sha384(Buffer.concat([Buffer.from([1]), level[i], level[i + 1]])) : level[i]);
    }
    level = next;
  }
  return level[0].toString('hex');
}

// What a checkpoint says about the rows it covers.
export function summarize(rows) {
  return {
    toId: rows.length ? rows.at(-1).id : 0,
    count: rows.length,
    root: merkleRoot(rows),
    chainHead: verifyChain(rows).head,
  };
}

// ---------- checkpoints ----------

// The signing keys must be active keys of the pinned trust store, or the checkpoint would fail its own
// check. Same rule as signed role grants.
export function checkSigningKeys(keys, trust) {
  for (const [family, key] of Object.entries(keys)) {
    const entry = trust.keys.get(keyId(key));
    if (entry?.family !== family || entry.status !== 'active') {
      throw new PqError(`${family} signing key is not an active key in the ${trust.env} trust file`);
    }
  }
}

// Signs a checkpoint over every audit row so far. seq is the checkpoint number (1, 2, 3...): the
// signed version, so an old checkpoint can't be passed off as the newest one.
// db needs query() and transaction(). Refuses to sign a broken chain: that would bless the tampering.
export async function createCheckpoint(db, { env, seq, keys, trust }) {
  checkSigningKeys(keys, trust);
  const rows = await db.transaction(async (tx) => {
    await tx.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_LOCK]); // no row half-written
    return readAuditRows(tx);
  });
  const chain = verifyChain(rows);
  if (!chain.ok) throw new PqError(`audit chain is broken at row ${chain.problems[0].id}: ${chain.problems[0].reason}`);
  const payload = summarize(rows);
  return signArtifact({ env, type: CHECKPOINT_TYPE, subject: CHECKPOINT_SUBJECT, version: seq, payload }, keys);
}

// Checks one checkpoint against the database as it is now. rows: every audit row (readAuditRows).
// Returns { ok, reasons }.
export function verifyCheckpoint(artifact, { trust, env, seq, rows }) {
  const result = verifyArtifact(artifact, trust, { env, type: CHECKPOINT_TYPE, subject: CHECKPOINT_SUBJECT, version: seq });
  const reasons = [...result.reasons];
  const signed = artifact?.body?.payload;
  if (!result.ok || !signed || !Number.isSafeInteger(signed.toId)) return { ok: false, reasons: reasons.length ? reasons : ['bad checkpoint'] };

  const now = summarize(rows.filter((row) => row.id <= signed.toId));
  if (now.count !== signed.count) reasons.push(`signed ${signed.count} rows up to id ${signed.toId}, the database has ${now.count}`);
  if (now.root !== signed.root) reasons.push('Merkle root differs: a covered row was edited, removed or added');
  if (now.chainHead !== signed.chainHead) reasons.push('chain head differs');
  return { ok: reasons.length === 0, reasons };
}

// Checks the chain and a list of checkpoints [{ seq, artifact }] (oldest first). Checkpoints must
// cover a growing part of the log: a later one covering fewer rows means rows went missing.
export function verifyAuditLog(rows, checkpoints, { trust, env }) {
  const chain = verifyChain(rows);
  const results = [];
  let lastSeq = 0;
  let lastToId = 0;
  for (const { seq, artifact } of checkpoints) {
    const check = verifyCheckpoint(artifact, { trust, env, seq, rows });
    if (seq <= lastSeq) check.reasons.push(`checkpoint ${seq} is out of order`);
    const toId = artifact?.body?.payload?.toId;
    if (Number.isSafeInteger(toId) && toId < lastToId) check.reasons.push(`checkpoint ${seq} covers fewer rows than the one before`);
    check.ok = check.ok && check.reasons.length === 0;
    results.push({ seq, toId: toId ?? null, ...check });
    lastSeq = seq;
    if (Number.isSafeInteger(toId)) lastToId = Math.max(lastToId, toId);
  }
  const lastCovered = lastToId;
  const uncovered = rows.filter((row) => row.id > lastCovered).length;
  return { ok: chain.ok && results.every((r) => r.ok), chain, checkpoints: results, uncovered };
}
