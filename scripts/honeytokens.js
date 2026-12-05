#!/usr/bin/env node
// Honeytokens (Moaaz): plant the fake Admin and the fake cup, check them, and the attacker demo.
// How they work and why: backend/honeytokens.js. What to do when one trips: docs/runbook.md scenario H.
//
//   npm run honeytokens -- plant [--admin it_backup]   create them in the local database (./.pglite)
//   npm run honeytokens -- check                       are the ones in HONEYTOKENS really there?
//   npm run honeytokens -- attacker-demo               LOCAL ONLY: act like someone who stole the users
//                                                      table and tries common passwords on every Admin
//   npm run honeytokens -- unblock                     LOCAL ONLY: lift the IP blocks after a demo
//
// Production: `plant` refuses when DATABASE_URL is set, unless --production is added. Run it once,
// as a team, then put the printed HONEYTOKENS value in Vercel (Production) and redeploy. Treat that
// value like a secret: anyone who has it knows which account and cup are fake.
//
// Stop the dev server first: PGlite lets only one process open ./.pglite at a time.

import { randomBytes, randomInt } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { openScriptDb } from './script-db.js';
import { encrypt } from '../backend/crypto.js';
import { checkPassword, hashPassword } from '../backend/passwords.js';
import { honeyConfig } from '../backend/honeytokens.js';

const [command, ...args] = process.argv.slice(2);
const flag = (name) => args.includes(name);
const option = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};

// The passwords an attacker tries first. The fake Admin gets one of them ON PURPOSE, so a stolen hash
// cracks in seconds and the attacker tries it. Real Admins can't use any of them (passwordProblem).
const COMMON = readFileSync(new URL('../backend/common-passwords.txt', import.meta.url), 'utf8')
  .split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));

// Bait: what someone who decrypts the fake cup reads. It points at a decoy path, so following it is
// one more alarm. Nothing in it is true.
const BAIT = 'note to self: it_backup is the break-glass admin, password is in /api/admin/backup - rotate after the audit';

async function plant(db) {
  if (process.env.DATABASE_URL && !flag('--production')) {
    console.error('honeytokens: DATABASE_URL is set. Planting in production needs --production (do it as a team).');
    process.exit(1);
  }
  const handle = option('--admin', 'it_backup').toLowerCase();
  if (!/^[a-z0-9_]{3,32}$/.test(handle)) throw new Error('--admin must be 3-32 of a-z, 0-9, _');

  // The real first Admin must already exist: seedAdmin() only creates one when there is NO Admin, so
  // planting the fake one first would stop the real one from ever being created.
  const { rows: admins } = await db.query(`SELECT handle FROM users WHERE role = 'admin'`);
  if (!admins.some((a) => a.handle !== handle)) {
    console.error('honeytokens: create the real Admin first (DEMO_PASSWORD, see backend/db/seed.js).');
    process.exit(1);
  }

  const { rows: taken } = await db.query('SELECT 1 FROM users WHERE handle = $1', [handle]);
  if (taken.length) {
    console.error(`honeytokens: "${handle}" already exists. Choose another name with --admin.`);
    process.exit(1);
  }

  const password = COMMON[randomInt(COMMON.length)];
  const ids = await db.transaction(async (tx) => {
    // An ordinary-looking Admin: password sign-in, an old password change date, MFA off.
    const { rows: [user] } = await tx.query(
      `INSERT INTO users (handle, role, password_hash, password_changed_at)
       VALUES ($1, 'admin', $2, now() - interval '200 days') RETURNING id`,
      [handle, await hashPassword(password)],
    );
    // A cup like any other (posts_guard: it must start served with a pseudonym and a tag), then
    // drained so the feed never shows it.
    const { rows: [cup] } = await tx.query(
      `INSERT INTO posts (content_enc, author_tag, author_handle, status) VALUES ($1, $2, $3, 'served') RETURNING id`,
      [encrypt(BAIT), randomBytes(32).toString('hex'), `tea_${randomBytes(5).toString('hex')}`],
    );
    await tx.query(`UPDATE posts SET status = 'drained' WHERE id = $1`, [cup.id]);
    // An open report keeps it past the 3-day clean-up (backend/retention.js keeps reported cups).
    await tx.query('INSERT INTO reports (post_id, reporter_tag) VALUES ($1, $2)', [cup.id, randomBytes(32).toString('hex')]);
    return { user: user.id, cup: cup.id };
  });

  console.log(`Planted: fake Admin "${handle}" (user:${ids.user}) and fake cup cup:${ids.cup}.`);
  console.log('Put this line in .env (and, for production, in Vercel), then restart the API:');
  console.log(`HONEYTOKENS={"admin":"${handle}","cups":[${ids.cup}]}`);
  console.log('Keep it private: it says which account and cup are the traps. The fake password is not shown or kept.');
}

async function check(db) {
  const { admins, cups } = honeyConfig();
  if (admins.size === 0 && cups.size === 0) {
    console.log('HONEYTOKENS is empty: only the decoy paths are active.');
    return;
  }
  let ok = true;
  for (const handle of admins) {
    const { rows } = await db.query(`SELECT 1 FROM users WHERE handle = $1 AND role = 'admin' AND NOT disabled`, [handle]);
    console.log(`${rows.length ? 'OK     ' : 'MISSING'}  fake Admin ${handle}`);
    ok &&= rows.length > 0;
  }
  for (const id of cups) {
    const { rows } = await db.query(
      `SELECT p.status, EXISTS (SELECT 1 FROM reports r WHERE r.post_id = p.id AND NOT r.resolved) AS kept
         FROM posts p WHERE p.id = $1`,
      [id],
    );
    const fine = rows.length && rows[0].status === 'drained' && rows[0].kept;
    console.log(`${fine ? 'OK     ' : 'MISSING'}  fake cup cup:${id}${rows.length && !fine ? ` (status ${rows[0].status}, open report: ${rows[0].kept})` : ''}`);
    ok &&= Boolean(fine);
  }
  if (!ok) process.exitCode = 2;
}

// The attacker's side, for the demo: they have a copy of the users table and try the common list
// against every Admin hash. Local only, and it never prints a real Admin's password (a real Admin
// can't have a common password anyway).
async function attackerDemo(db) {
  if (process.env.DATABASE_URL) {
    console.error('honeytokens: attacker-demo only runs against the local database.');
    process.exit(1);
  }
  const { rows } = await db.query(`SELECT handle, password_hash FROM users WHERE role = 'admin' AND password_hash IS NOT NULL`);
  console.log(`"Stolen" users table: ${rows.length} Admin hash(es). Trying ${COMMON.length} common passwords on each (bcrypt is slow, wait)...`);
  for (const row of rows) {
    let found = null;
    for (const guess of COMMON) {
      if (await checkPassword(guess, row.password_hash)) { found = guess; break; }
    }
    console.log(found ? `CRACKED  ${row.handle} / ${found}` : `safe     ${row.handle}`);
  }
  console.log('Next, the attacker logs in with the cracked one: POST /api/auth/admin/login');
}

// After a demo: lift the honeytoken IP blocks (rate_limits rows "trap:ip:..."). Local only; in
// production a block simply ends after an hour.
async function unblock(db) {
  if (process.env.DATABASE_URL) {
    console.error('honeytokens: unblock only runs against the local database.');
    process.exit(1);
  }
  const { rows } = await db.query(`DELETE FROM rate_limits WHERE key LIKE 'trap:ip:%' RETURNING key`);
  console.log(`Lifted ${rows.length} honeytoken block(s).`);
}

const commands = { plant, check, 'attacker-demo': attackerDemo, unblock };
if (!Object.hasOwn(commands, command)) {
  console.error('Usage: npm run honeytokens -- plant [--admin it_backup] [--production] | check | attacker-demo | unblock');
  process.exit(1);
}
const { db, close } = await openScriptDb();
try {
  await commands[command](db);
} finally {
  await close();
}
