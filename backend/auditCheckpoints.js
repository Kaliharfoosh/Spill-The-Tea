// Checkpoint FILES for the audit log (PQ-ACIL Milestone C): audit-checkpoints/<env>-<seq>.json, committed
// to git. Git is the copy outside the database: someone who rewrites audit_log can't also rewrite these
// without the signing keys, and changing old commits shows up on every clone.
// Used by scripts/audit-checkpoint.js (write) and scripts/verify-artifacts.js (read).
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ENVIRONMENTS } from './pq/dualSign.js';

export const CHECKPOINT_DIR = 'audit-checkpoints';

const fileName = (env, seq) => `${env}-${String(seq).padStart(6, '0')}.json`;

// [{ seq, file, artifact }] for one environment, oldest first. The number in the name is only used to
// sort and to say which file failed: the signed version inside must match it, or verify reports it.
export function readCheckpoints(env, dir = CHECKPOINT_DIR) {
  if (!existsSync(dir)) return [];
  if (!ENVIRONMENTS.includes(env)) throw new Error(`unknown environment "${env}"`);
  const pattern = new RegExp(`^${env}-(\\d{6})\\.json$`);
  return readdirSync(dir)
    .map((name) => ({ name, match: pattern.exec(name) }))
    .filter(({ match }) => match)
    .map(({ name, match }) => {
      const file = join(dir, name);
      let artifact = null;
      try {
        artifact = JSON.parse(readFileSync(file, 'utf8'));
      } catch {
        // unreadable: verifyArtifact reports it as a bad checkpoint
      }
      return { seq: Number(match[1]), file, artifact };
    })
    .sort((a, b) => a.seq - b.seq);
}

export function nextSeq(env, dir = CHECKPOINT_DIR) {
  const all = readCheckpoints(env, dir);
  return all.length ? all.at(-1).seq + 1 : 1;
}

export function writeCheckpoint(env, seq, artifact, dir = CHECKPOINT_DIR) {
  if (!ENVIRONMENTS.includes(env) || !Number.isSafeInteger(seq) || seq < 1) throw new Error('bad checkpoint name');
  mkdirSync(dir, { recursive: true });
  const file = join(dir, fileName(env, seq));
  if (existsSync(file)) throw new Error(`${file} already exists`); // never overwrite history
  writeFileSync(file, `${JSON.stringify(artifact, null, 2)}\n`, { flag: 'wx' });
  return file;
}
