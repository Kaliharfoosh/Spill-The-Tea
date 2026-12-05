#!/usr/bin/env node
// npm run verify-artifacts - is the audit log exactly what was signed? (PQ-ACIL Milestone C)
//
//   npm run verify-artifacts -- --env local
//   npm run verify-artifacts -- --env production      (DATABASE_URL in .env; reads only)
//
// Checks, in a READ ONLY transaction:
//   1. the hash chain over every audit_log row (edits, removals, insertions, reordering);
//   2. every audit-checkpoints/<env>-*.json: both signatures against keys/pq-public.<env>.json, then
//      the signed row count, Merkle root and chain head against the rows as they are now.
// Needs no private keys, so anyone with read access can run it. Exit code 0 = all good, 4 = tampering
// found (docs/runbook.md scenario G). Prints row ids and reasons only, never row contents.
import { ENVIRONMENTS, PqError, readTrustStore } from '../backend/pq/dualSign.js';
import { readAuditRows, verifyAuditLog } from '../backend/auditChain.js';
import { readCheckpoints } from '../backend/auditCheckpoints.js';
import { openScriptDb } from './script-db.js';

const args = process.argv.slice(2);
const env = args[args.indexOf('--env') + 1];
if (args.indexOf('--env') === -1 || !ENVIRONMENTS.includes(env)) {
  console.error('Usage: npm run verify-artifacts -- --env <local|preview|production>');
  process.exit(2);
}

let close = async () => {};
try {
  const trust = readTrustStore(env);
  const opened = await openScriptDb();
  close = opened.close;
  // One consistent snapshot, and a guarantee that checking can never change anything.
  const rows = await opened.db.transaction(async (tx) => {
    await tx.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY');
    return readAuditRows(tx);
  });
  const checkpoints = readCheckpoints(env);
  const report = verifyAuditLog(rows, checkpoints, { trust, env });

  const { chain } = report;
  console.log(`audit_log: ${rows.length} row(s): ${chain.legacy} from before the chain, ${chain.chained} chained`);
  console.log(`  hash chain   ${chain.ok ? 'OK' : `BROKEN (${chain.problems.length} problem(s))`}`);
  for (const p of chain.problems.slice(0, 20)) console.log(`    row ${p.id}: ${p.reason}`);
  if (!checkpoints.length) console.log(`  checkpoints  none yet for ${env} (npm run audit-checkpoint -- --env ${env})`);
  for (const c of report.checkpoints) {
    console.log(`  checkpoint ${c.seq} (rows up to id ${c.toId ?? '?'})  ${c.ok ? 'OK, both signatures valid' : 'FAILED'}`);
    for (const reason of c.reasons) console.log(`    ${reason}`);
  }
  if (report.uncovered) console.log(`  ${report.uncovered} row(s) newer than the last checkpoint: protected by the chain only`);
  console.log(report.ok ? 'RESULT: audit log intact' : 'RESULT: TAMPERING DETECTED (docs/runbook.md scenario G)');
  if (!report.ok) process.exitCode = 4;
} catch (err) {
  console.error(err instanceof PqError ? err.message : `Failed: ${err.code ?? err.message}`);
  process.exitCode = 1;
} finally {
  await close();
}
