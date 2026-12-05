#!/usr/bin/env node
// Signing keys for the dual-family signatures (PQ-ACIL, docs/pq-signatures-plan.md section 3).
//
//   npm run pq-keys -- local                  new ML-DSA-65 + SLH-DSA-SHA2-192s pair for this laptop
//   npm run pq-keys -- preview                ... for Vercel Preview
//   npm run pq-keys -- production             ... for Vercel Production
//   npm run pq-keys -- production --revoke <keyId>    mark a key revoked (runbook: key leaked)
//   add --dir <folder> to write the trust file somewhere else (tests)
//
// What it does:
//   - PUBLIC keys are added to keys/pq-public.<env>.json as "active". That file is the pinned trust
//     store: commit it (preview / production) so the verifier trusts keys from git, never from Neon.
//     keys/pq-public.local.json is git-ignored: every developer has their own local keys.
//   - PRIVATE keys are printed to stdout as two .env lines. Copy them into .env (local) or into
//     Vercel > Settings > Environment Variables with ONLY that environment ticked. Never paste them
//     in chat, a commit, a PR, a log or a screenshot (CLAUDE.md rule 9).
// Rotation: running it again adds a new active pair next to the old one, so old artifacts still
// verify until they are re-signed. Then revoke the old key ids.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  ENVIRONMENTS, FAMILIES, PRIVATE_KEY_VARS, SUITE, PqError,
  exportPrivateKey, exportPublicKey, generateKeySet, keyId, loadTrustStore, trustFilePath,
} from '../backend/pq/dualSign.js';

const args = process.argv.slice(2);
const option = (name) => {
  const at = args.indexOf(name);
  return at === -1 ? undefined : args[at + 1];
};
const env = args[0];
const dir = option('--dir') ?? 'keys';
const revoke = option('--revoke');
const today = new Date().toISOString().slice(0, 10);

if (!ENVIRONMENTS.includes(env)) {
  console.error(`Usage: npm run pq-keys -- <${ENVIRONMENTS.join('|')}> [--revoke <keyId>] [--dir <folder>]`);
  process.exit(2);
}

const file = trustFilePath(env, dir);
const store = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : { suite: SUITE, env, keys: [] };

try {
  if (revoke) {
    const entry = store.keys.find((k) => k.keyId === revoke);
    if (!entry) throw new PqError(`no key ${revoke} in ${file}`);
    entry.status = 'revoked';
    entry.revokedAt = today;
    loadTrustStore(store); // refuse to write a file the verifier would reject
    save();
    console.error(`Revoked ${entry.family} key ${revoke} in ${file}. Deploy it so the verifier refuses that key.`);
  } else {
    const keys = generateKeySet();
    for (const family of Object.keys(FAMILIES)) {
      store.keys.push({
        family,
        keyId: keyId(keys[family].publicKey),
        publicKey: exportPublicKey(keys[family].publicKey),
        status: 'active',
        addedAt: today,
      });
    }
    loadTrustStore(store);
    save();
    // Private keys go to stdout only, so `> file` can capture them without the notes below.
    for (const family of Object.keys(FAMILIES)) {
      console.log(`${PRIVATE_KEY_VARS[family]}=${exportPrivateKey(keys[family].privateKey)}`);
    }
    console.error(`\nPublic keys added to ${file}:`);
    for (const family of Object.keys(FAMILIES)) console.error(`  ${FAMILIES[family].padEnd(18)} ${keyId(keys[family].publicKey)}`);
    console.error(env === 'local'
      ? 'Put the two lines above into .env (git-ignored).'
      : `Put the two lines above into Vercel env vars for ${env} ONLY, then commit ${file}.`);
  }
} catch (err) {
  console.error(err instanceof PqError ? err.message : err);
  process.exit(1);
}

function save() {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify(store, null, 2)}\n`);
}
