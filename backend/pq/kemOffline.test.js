// Tests for PQ-CKMS Days 4-5: the encrypt-only app path (backend/pq/accountSeal.js), the offline
// private key file (backend/pq/kemOffline.js) and the offline tool (scripts/pq-kem-offline.js).
// Synthetic data and throw-away keys in temporary folders only. Skipped on a Node without ML-KEM.

import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SUITE, generateCompartmentKey, kemSupported, open } from './kemEnvelope.js';
import { OfflineKeyError, isInside, protectPrivateKey, unlockPrivateKey } from './kemOffline.js';

const skip = !kemSupported() && 'needs Node 24.7+ with ML-KEM (node:crypto)';
const opts = { skip };
const REPO = fileURLToPath(new URL('../..', import.meta.url));
const SCRIPT = join(REPO, 'scripts', 'pq-kem-offline.js');
const PASS = 'test passphrase, not a real one';
const tmp = mkdtempSync(join(tmpdir(), 'pq-kem-'));
after(() => rmSync(tmp, { recursive: true, force: true }));

// A trust folder with one active account key for `env`; returns the private key.
function trustFolder(name, env = 'local', mutate = (store) => store) {
  const dir = join(tmp, name);
  const k = generateCompartmentKey('account', env);
  const store = {
    suite: SUITE,
    env,
    keys: [{ compartment: 'account', keyId: k.public.keyId, publicKey: k.public.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'), status: 'active' }],
  };
  spawnSync(process.execPath, ['-e', `require('fs').mkdirSync(${JSON.stringify(dir)}, { recursive: true })`]);
  writeFileSync(join(dir, `pq-kem-public.${env}.json`), JSON.stringify(mutate(store)));
  return { dir, privateKey: k.privateKey, keyId: k.public.keyId };
}

async function sealWith(dir, ...args) {
  process.env.PQ_KEM_TRUST_DIR = dir;
  delete process.env.VERCEL_ENV;
  const mod = await import('./accountSeal.js');
  mod.resetAccountSealCache();
  try {
    return mod.sealAccountField(...args);
  } finally {
    mod.resetAccountSealCache();
    delete process.env.PQ_KEM_TRUST_DIR;
  }
}

// ---------- the encrypt-only app path ----------

test('the app seals an account field with the public key; only the offline private key opens it', opts, async () => {
  const { dir, privateKey } = trustFolder('ok');
  const stored = await sealWith(dir, 42, 'email', 'student42@example.test');
  assert.ok(!stored.includes('student42'));
  const env = JSON.parse(stored);
  assert.equal(env.compartment, 'account');
  assert.equal(env.resource, 'users/42/email');
  assert.equal(open(env, { privateKey, expect: { resource: 'users/42/email', compartment: 'account', env: 'local' } }), 'student42@example.test');
});

test('only the six account fields can be sealed, for a real user id', opts, async () => {
  const { dir } = trustFolder('fields');
  await assert.rejects(sealWith(dir, 42, 'password', 'x'), TypeError);
  await assert.rejects(sealWith(dir, 0, 'email', 'x'), TypeError);
  await assert.rejects(sealWith(dir, 42, 'email', 7), TypeError);
});

test('a bad trust file stops sealing instead of using an untrusted key', opts, async () => {
  const { KemTrustError } = await import('./accountSeal.js');
  // Public-key substitution: the entry keeps its id, but the key is someone else's.
  const attacker = generateCompartmentKey('account', 'local').public.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const swapped = trustFolder('swapped', 'local', (s) => ({ ...s, keys: [{ ...s.keys[0], publicKey: attacker }] }));
  await assert.rejects(sealWith(swapped.dir, 1, 'email', 'x'), KemTrustError);
  // Wrong suite, wrong environment in the file, unknown compartment, unknown status.
  for (const [name, mutate] of [
    ['suite', (s) => ({ ...s, suite: 'MLKEM512' })],
    ['env', (s) => ({ ...s, env: 'production' })],
    ['compartment', (s) => ({ ...s, keys: [{ ...s.keys[0], compartment: 'content' }] })],
    ['status', (s) => ({ ...s, keys: [{ ...s.keys[0], status: 'maybe' }] })],
  ]) {
    const bad = trustFolder(`bad-${name}`, 'local', mutate);
    await assert.rejects(sealWith(bad.dir, 1, 'email', 'x'), KemTrustError, name);
  }
  // No active key (revoked) and no trust file at all.
  const revoked = trustFolder('revoked', 'local', (s) => ({ ...s, keys: [{ ...s.keys[0], status: 'revoked' }] }));
  await assert.rejects(sealWith(revoked.dir, 1, 'email', 'x'), /envelope rejected/);
  await assert.rejects(sealWith(join(tmp, 'nothing-here'), 1, 'email', 'x'), /no account public key for "local"/);
});

test('no app code can decrypt account data: nothing imports open, rewrap or the offline key tool', opts, () => {
  // Every .js file under backend/ except tests and the two crypto modules themselves.
  const files = [];
  const walk = (folder) => {
    for (const name of readdirSync(folder)) {
      const path = join(folder, name);
      if (statSync(path).isDirectory()) walk(path);
      else if (name.endsWith('.js') && !name.endsWith('.test.js')) files.push(path);
    }
  };
  walk(join(REPO, 'backend'));
  // The two crypto modules themselves, and the test helper (it opens values to check them; no app
  // file imports it).
  const exempt = ['backend/pq/kemEnvelope.js', 'backend/pq/kemOffline.js', 'backend/testApp.js'];
  for (const path of files) {
    const rel = relative(REPO, path).split('\\').join('/');
    if (exempt.includes(rel)) continue;
    // Code only: comments may explain these rules without breaking them.
    const source = readFileSync(path, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
    assert.ok(!/kemOffline/.test(source), `${rel} must not import the offline key tool`);
    assert.ok(!/decapsulate/.test(source), `${rel} must not decapsulate`);
    for (const m of source.matchAll(/import\s*\{([^}]*)\}\s*from\s*['"][^'"]*kemEnvelope\.js['"]/g)) {
      const names = m[1].split(',').map((n) => n.trim().split(/\s+as\s+/)[0]);
      assert.ok(!names.includes('open') && !names.includes('rewrap'), `${rel} imports a decrypting function from kemEnvelope.js`);
    }
    assert.ok(!/import\s*\*\s*as\s+\w+\s+from\s*['"][^'"]*kemEnvelope\.js['"]/.test(source), `${rel} must import named functions only`);
  }
});

// ---------- the offline private key file ----------

test('the private key file unlocks only with the right passphrase and is bound to its header', opts, () => {
  const k = generateCompartmentKey('account', 'preview');
  const file = protectPrivateKey(k.privateKey, PASS, { env: 'preview', compartment: 'account' });
  assert.ok(!JSON.stringify(file).includes('PRIVATE KEY'));
  assert.equal(file.keyId, k.public.keyId);
  const unlocked = unlockPrivateKey(file, PASS, { env: 'preview', compartment: 'account' });
  assert.equal(unlocked.export({ format: 'der', type: 'pkcs8' }).toString('hex'), k.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('hex'));

  assert.throws(() => unlockPrivateKey(file, 'wrong passphrase!!', {}), OfflineKeyError);
  assert.throws(() => unlockPrivateKey(file, PASS, { env: 'production' }), /for preview, not production/);
  // Changing the header (here: claiming another key id or environment) breaks the GCM check.
  assert.throws(() => unlockPrivateKey({ ...file, keyId: 'a'.repeat(32) }, PASS, {}), OfflineKeyError);
  assert.throws(() => unlockPrivateKey({ ...file, env: 'local' }, PASS, {}), OfflineKeyError);
  const ct = Buffer.from(file.ct, 'base64url');
  ct[5] ^= 1;
  assert.throws(() => unlockPrivateKey({ ...file, ct: ct.toString('base64url') }, PASS, {}), OfflineKeyError);
  // Weaker KDF settings in a file are refused, not used.
  assert.throws(() => unlockPrivateKey({ ...file, kdf: { ...file.kdf, N: 1024 } }, PASS, {}), OfflineKeyError);
  assert.throws(() => protectPrivateKey(k.privateKey, 'short', { env: 'preview', compartment: 'account' }), /at least 12/);
});

test('isInside tells whether a path is inside a folder', () => {
  assert.equal(isInside('/a/b/c.json', '/a/b'), true);
  assert.equal(isInside('/a/b', '/a/b'), true);
  assert.equal(isInside('/a/bc/c.json', '/a/b'), false);
  assert.equal(isInside('/a/c.json', '/a/b'), false);
});

// ---------- the offline tool, end to end ----------

function run(...args) {
  const r = spawnSync(process.execPath, [SCRIPT, ...args], { env: { ...process.env, PQ_KEM_PASSPHRASE: PASS }, encoding: 'utf8' });
  return { code: r.status, out: r.stdout + r.stderr };
}

test('offline tool: keys, sample (public key only), check and show', opts, () => {
  const dir = join(tmp, 'tool-keys');
  const key = join(tmp, 'tool.private.json');
  const sealed = join(tmp, 'sealed.jsonl');

  let r = run('keys', 'local', '--dir', dir, '--key', key);
  assert.equal(r.code, 0, r.out);
  assert.ok(!r.out.includes(PASS));
  const store = JSON.parse(readFileSync(join(dir, 'pq-kem-public.local.json'), 'utf8'));
  assert.equal(store.keys.length, 1);
  assert.equal(JSON.parse(readFileSync(key, 'utf8')).keyId, store.keys[0].keyId);

  r = run('sample', 'local', sealed, '3', '--dir', dir);
  assert.equal(r.code, 0, r.out);
  const lines = readFileSync(sealed, 'utf8').trim().split('\n');
  assert.equal(lines.length, 18);
  assert.ok(!readFileSync(sealed, 'utf8').includes('example.test'));

  r = run('check', 'local', sealed, '--key', key);
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /18 of 18 values open/);
  assert.ok(!r.out.includes('example.test')); // check prints counts, never values

  r = run('show', 'local', sealed, '--user', '2', '--key', key);
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /student2@example\.test/);
  assert.ok(!r.out.includes('student1@'));

  // A value moved to another user's line is refused, and the check fails.
  const moved = lines.map((l, i) => (i === 0 ? JSON.stringify({ ...JSON.parse(l), resource: 'users/9/email' }) : l));
  writeFileSync(sealed, `${moved.join('\n')}\n`);
  r = run('check', 'local', sealed, '--key', key);
  assert.equal(r.code, 1);
  assert.match(r.out, /17 of 18 values open with this key; 1 refused/);
});

test('offline tool refuses: a key inside the project, overwriting, a second active key, a wrong passphrase', opts, () => {
  const dir = join(tmp, 'tool-refuse');
  const key = join(tmp, 'refuse.private.json');
  assert.match(run('keys', 'local', '--dir', dir, '--key', join(REPO, 'oops.private.json')).out, /OUTSIDE the project folder/);
  assert.equal(run('keys', 'local', '--dir', dir, '--key', key).code, 0);
  assert.match(run('keys', 'local', '--dir', join(tmp, 'tool-refuse-2'), '--key', key).out, /already exists/);
  assert.match(run('keys', 'local', '--dir', dir, '--key', join(tmp, 'second.json')).out, /already has an active account key/);

  const sealed = join(tmp, 'refuse.jsonl');
  assert.equal(run('sample', 'local', sealed, '1', '--dir', dir).code, 0);
  const wrong = spawnSync(process.execPath, [SCRIPT, 'check', 'local', sealed, '--key', key], {
    env: { ...process.env, PQ_KEM_PASSPHRASE: 'a different passphrase' },
    encoding: 'utf8',
  });
  assert.equal(wrong.status, 1);
  assert.match(wrong.stderr, /could not unlock the private key/);
});
