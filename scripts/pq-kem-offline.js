#!/usr/bin/env node
// The offline account key (PQ-CKMS Days 4-5, docs/pq-kem-audit.md section 6). Run on the laptop of
// the team member who holds the key, never on Vercel.
//
//   npm run pq-kem -- keys <env>                          new account key pair for local | preview | production
//   npm run pq-kem -- sample <env> <file> [users]         fake sealed account data (until Days 6-7 use the database)
//   npm run pq-kem -- check <env> <file>                  restore check: how many values open (prints counts only)
//   npm run pq-kem -- show <env> <file> --user <id>       data-subject request: one person's values
//
// Options: --key <file> (private key file; default below), --dir <folder> (trust file folder, tests).
//
// keys:   the PUBLIC key goes into keys/pq-kem-public.<env>.json (commit it for preview and
//         production; the local one is git-ignored). The PRIVATE key is encrypted with a passphrase you
//         type (not shown) and written OUTSIDE the repository, by default to
//         ~/.spill-the-tea/pq-kem-account.<env>.private.json. It is refused inside the project folder,
//         so it can't be committed by accident. Keep a second copy somewhere safe (USB stick, password
//         manager): if both the file and the passphrase are lost, sealed account data can't be read.
// sample: seals synthetic users with the app's own encrypt-only code (backend/pq/accountSeal.js) and
//         writes one JSON line per value. It needs only the public key.
// check / show: unlock the private key with the passphrase, open values. check prints counts only.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateCompartmentKey, kemSupported, open, ENVIRONMENTS, SUITE } from '../backend/pq/kemEnvelope.js';
import { askPassphrase, checkPassphrase, isInside, protectPrivateKey, unlockPrivateKey } from '../backend/pq/kemOffline.js';

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const option = (name) => {
  const at = args.indexOf(name);
  return at === -1 ? undefined : args[at + 1];
};
const [command, env, file, count] = args.filter((a, i) => !a.startsWith('--') && !args[i - 1]?.startsWith('--'));
const dir = option('--dir') ?? join(REPO, 'keys');
const keyFile = resolve(option('--key') ?? join(homedir(), '.spill-the-tea', `pq-kem-account.${env}.private.json`));
const trustFile = join(dir, `pq-kem-public.${env}.json`);

function usage(message) {
  if (message) console.error(message);
  console.error('Usage: npm run pq-kem -- keys <env> | sample <env> <file> [users] | check <env> <file> | show <env> <file> --user <id>');
  console.error(`       <env> is one of: ${ENVIRONMENTS.join(', ')}. Options: --key <private key file>, --dir <trust folder>`);
  process.exit(2);
}

if (!kemSupported()) {
  console.error(`This needs Node 24.7+ with ML-KEM in node:crypto (this is Node ${process.version}).`);
  process.exit(1);
}
if (!['keys', 'sample', 'check', 'show'].includes(command)) usage();
if (!ENVIRONMENTS.includes(env)) usage('Unknown or missing environment.');

try {
  if (command === 'keys') await makeKeys();
  else if (command === 'sample') await makeSample();
  else await openValues();
} catch (err) {
  console.error(`Stopped: ${err.message}`);
  process.exit(1);
}

async function makeKeys() {
  if (isInside(keyFile, REPO)) throw new Error('the private key file must be OUTSIDE the project folder (so it is never committed). Choose another --key path.');
  if (existsSync(keyFile)) throw new Error(`${keyFile} already exists. Not overwritten: losing that key would make its data unreadable.`);
  const store = existsSync(trustFile) ? JSON.parse(readFileSync(trustFile, 'utf8')) : { suite: SUITE, env, keys: [] };
  if (store.keys.some((k) => k.compartment === 'account' && k.status === 'active')) {
    throw new Error(`${trustFile} already has an active account key. Rotating it (and rewrapping existing data) is Days 10-11, not this command.`);
  }

  const passphrase = await askPassphrase('Passphrase for the private key (at least 12 characters, not shown): ');
  checkPassphrase(passphrase);
  if (!process.env.PQ_KEM_PASSPHRASE) {
    const again = await askPassphrase('Type it again: ');
    if (again !== passphrase) throw new Error('the two passphrases are different');
  }

  const { public: pub, privateKey } = generateCompartmentKey('account', env);
  const protectedKey = protectPrivateKey(privateKey, passphrase, { env, compartment: 'account' });
  mkdirSync(dirname(keyFile), { recursive: true });
  writeFileSync(keyFile, `${JSON.stringify(protectedKey, null, 2)}\n`, { mode: 0o600, flag: 'wx' });

  store.keys.push({
    compartment: 'account',
    keyId: pub.keyId,
    publicKey: pub.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
    status: 'active',
    createdAt: new Date().toISOString().slice(0, 10),
  });
  mkdirSync(dirname(trustFile), { recursive: true });
  writeFileSync(trustFile, `${JSON.stringify(store, null, 2)}\n`);

  console.log(`New ${env} account key ${pub.keyId}`);
  console.log(`  public key  -> ${trustFile}${env === 'local' ? ' (git-ignored: your own local key)' : ' (commit this file)'}`);
  console.log(`  private key -> ${keyFile} (encrypted with your passphrase; outside the project)`);
  console.log('Keep a second copy of the private key file somewhere safe. Never put it, or the passphrase,');
  console.log('in a chat, commit, pull request, screenshot or Vercel.');
}

async function makeSample() {
  if (!file) usage('sample needs an output file.');
  const users = Number.parseInt(count ?? '20', 10);
  if (!Number.isInteger(users) || users < 1 || users > 10000) usage('users must be 1-10000.');
  // The app's own encrypt-only path, pointed at this trust folder and environment.
  process.env.PQ_TRUST_DIR = dir;
  process.env.VERCEL_ENV = env === 'local' ? '' : env;
  const { sealAccountField } = await import('../backend/pq/accountSeal.js');
  const lines = [];
  for (let id = 1; id <= users; id++) {
    const values = {
      email: `student${id}@example.test`,
      student_id: `SYN${100000 + id}`,
      birth_year: String(2000 + (id % 7)),
      faculty: ['engineering', 'business', 'dentistry', 'computer-science'][id % 4],
      study_year: String(1 + (id % 5)),
      gender: ['female', 'male', 'prefer-not-to-say'][id % 3],
    };
    for (const [field, value] of Object.entries(values)) {
      lines.push(JSON.stringify({ resource: `users/${id}/${field}`, envelope: JSON.parse(sealAccountField(id, field, value)) }));
    }
  }
  writeFileSync(file, `${lines.join('\n')}\n`);
  console.log(`Sealed ${lines.length} synthetic values (${users} users x 6 fields) with the ${env} account PUBLIC key -> ${file}`);
}

async function openValues() {
  if (!file) usage(`${command} needs the file with the sealed values.`);
  const user = option('--user');
  if (command === 'show' && !/^[1-9][0-9]{0,9}$/.test(user ?? '')) usage('show needs --user <id>.');
  if (!existsSync(keyFile)) throw new Error(`no private key file at ${keyFile} (use --key <file>)`);
  const passphrase = await askPassphrase('Passphrase for the private key (not shown): ');
  const privateKey = unlockPrivateKey(JSON.parse(readFileSync(keyFile, 'utf8')), passphrase, { env, compartment: 'account' });

  const rows = readFileSync(file, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line));
  let opened = 0;
  let refused = 0;
  const shown = [];
  for (const { resource, envelope } of rows) {
    const mine = command === 'show' && resource.startsWith(`users/${user}/`);
    if (command === 'show' && !mine) continue;
    try {
      // The expected resource comes from where the value was stored (here: the line's resource),
      // never from the envelope alone.
      const value = open(envelope, { privateKey, expect: { resource, compartment: 'account', env } });
      opened++;
      if (mine) shown.push([resource.split('/')[2], value]);
    } catch {
      refused++;
    }
  }
  if (command === 'check') {
    console.log(`${opened} of ${rows.length} values open with this key; ${refused} refused.`);
    console.log('Nothing was printed or kept: this only counts which values decrypt.');
  } else {
    console.log(`Data-subject request: user ${user} (${opened} values${refused ? `, ${refused} refused` : ''})`);
    for (const [field, value] of shown) console.log(`  ${field.padEnd(11)} ${value}`);
    console.log('Handle this output as personal data: give it only to that person, then delete it.');
  }
  if (refused > 0) process.exitCode = 1;
}
