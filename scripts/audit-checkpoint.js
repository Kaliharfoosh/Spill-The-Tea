#!/usr/bin/env node
// npm run audit-checkpoint - sign a checkpoint of the audit log (PQ-ACIL Milestone C).
//
//   npm run audit-checkpoint -- --env local          local PGlite (./.pglite; stop the dev server first)
//   npm run audit-checkpoint -- --env production     the database in DATABASE_URL, production keys
//
// It reads every audit_log row, checks the hash chain, computes a Merkle root over all rows, signs
// { toId, count, root, chainHead } with ML-DSA-65 AND SLH-DSA-SHA2-192s, and writes
// audit-checkpoints/<env>-<seq>.json. Then COMMIT that file: git is the copy outside the database.
// A broken chain is refused (signing it would bless the tampering): run verify-artifacts and follow
// docs/runbook.md scenario G instead.
//
// Needs in the environment (.env): PQ_MLDSA_PRIVATE_KEY and PQ_SLHDSA_PRIVATE_KEY for THAT environment,
// and keys/pq-public.<env>.json. Prints counts and hashes only, never keys or rows.
import { ENVIRONMENTS, PqError, loadPrivateKeys, readTrustStore } from '../backend/pq/dualSign.js';
import { createCheckpoint } from '../backend/auditChain.js';
import { nextSeq, writeCheckpoint } from '../backend/auditCheckpoints.js';
import { openScriptDb } from './script-db.js';

const args = process.argv.slice(2);
const env = args[args.indexOf('--env') + 1];
if (args.indexOf('--env') === -1 || !ENVIRONMENTS.includes(env)) {
  console.error('Usage: npm run audit-checkpoint -- --env <local|preview|production>');
  process.exit(2);
}

let close = async () => {};
try {
  const keys = loadPrivateKeys();
  const trust = readTrustStore(env);
  const opened = await openScriptDb();
  close = opened.close;
  const seq = nextSeq(env);
  const artifact = await createCheckpoint(opened.db, { env, seq, keys, trust });
  const file = writeCheckpoint(env, seq, artifact);
  const { toId, count, root } = artifact.body.payload;
  console.log(`Checkpoint ${seq} for ${env}: ${count} row(s) up to id ${toId}`);
  console.log(`  Merkle root (SHA-384) ${root}`);
  console.log(`  written to ${file}: commit it.`);
} catch (err) {
  console.error(err instanceof PqError ? err.message : `Failed: ${err.code ?? err.message}`);
  process.exitCode = 1;
} finally {
  await close();
}
