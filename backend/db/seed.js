// Demo data so the feed isn't empty. Only inserted into an empty database.

import { recordGrant } from '../roleGrants.js';
import { hashPassword, passwordProblem } from '../passwords.js';
import { logSafe } from '../log.js';
import { encrypt } from '../crypto.js';

const POSTS = [
  { content: 'Whoever keeps microwaving fish in the IT building kitchen at 9am: we know it is you. We just do not know who you are.', status: 'served', verdict: 'steeped', hours: 3, hot: 42, cold: 2, more: 17 },
  { content: 'Rumour says the library is getting 24/7 opening hours before finals. My sources are a very confident group chat.', status: 'served', verdict: 'weak', hours: 9, hot: 12, cold: 30, more: 8 },
  { content: 'Confession: I have been pretending to understand pointers since first year and it has been going great.', status: 'served', verdict: null, hours: 20, hot: 88, cold: 1, more: 5 },
  { content: 'The vending machine on the ground floor gives two drinks if you press B4 twice. You did not hear it here.', status: 'served', verdict: 'steeped', hours: 30, hot: 64, cold: 4, more: 22 },
  { content: 'Someone in my lab group submitted the report at 11:59:58 and then wrote "sorry for the late reply" in the group chat.', status: 'served', verdict: null, hours: 52, hot: 35, cold: 0, more: 11 },
  { content: 'This post is still brewing and should NOT appear in the public feed.', status: 'brewing', verdict: null, hours: 1, hot: 0, cold: 0, more: 0 },
];

// No demo students (WP 1.3). Students sign in with Google, so in the demo the student roles are our own
// Google accounts given roles by the Admin. The one Admin is created by seedAdmin() below from the
// DEMO_PASSWORD env var. Test users for the attack suite come from scripts/attack-sessions.js (WP 2.3), local PGlite only.
// Seed cups have no author_tag: nobody wrote them, so nobody can edit or delete them.

export async function seed(db) {
  const { rows } = await db.query('SELECT count(*)::int AS n FROM posts');
  if (rows[0].n > 0) return false;

  for (const p of POSTS) {
    // Seed cups go through the same moderation steps as real ones, because the posts_guard trigger
    // (WP 1.10) refuses a cup that skips them: insert as brewing, serve it, then give the verdict.
    const { rows: [post] } = await db.query(
      `INSERT INTO posts (content_enc, created_at) VALUES ($1, now() - make_interval(hours => $2)) RETURNING id`,
      [encrypt(p.content), p.hours],
    );
    if (p.status !== 'brewing') await db.query('UPDATE posts SET status = $1 WHERE id = $2', [p.status, post.id]);
    if (p.verdict) await db.query('UPDATE posts SET verdict = $1 WHERE id = $2', [p.verdict, post.id]);
    for (const kind of ['hot', 'cold', 'more']) {
      await db.query('INSERT INTO reactions (post_id, kind, count) VALUES ($1, $2, $3)', [post.id, kind, p[kind]]);
    }
  }
  return true;
}

// The first Admin (WP 2.1). There is no Admin sign-up: this account is created once, when no Admin
// exists yet, from env vars that live only in .env and Vercel (never the repo):
//   DEMO_PASSWORD  the Admin's password; must pass the same rules as any Admin password
//   ADMIN_HANDLE   optional username, default "admin"
// Without DEMO_PASSWORD nothing is created, so a fresh clone never has a known default password.
export async function seedAdmin(db) {
  const password = process.env.DEMO_PASSWORD;
  if (!password) return false;
  const { rows } = await db.query(`SELECT 1 FROM users WHERE role = 'admin' LIMIT 1`);
  if (rows.length > 0) return false;

  const problem = passwordProblem(password);
  if (problem) {
    logSafe('seed.admin-skipped', { reason: `DEMO_PASSWORD refused: ${problem}` }, 'warn');
    return false;
  }
  const handle = (process.env.ADMIN_HANDLE || 'admin').trim().toLowerCase();
  // role_version 1 + a signed grant (PQ-ACIL Milestone B): without a grant, PQ_ENFORCE=enforce would
  // give the first Admin no powers. recordGrant() does nothing while PQ_ENFORCE is off.
  const { rows: created } = await db.query(
    `INSERT INTO users (handle, role, password_hash, password_changed_at, role_version) VALUES ($1, 'admin', $2, now(), 1)
     ON CONFLICT (handle) DO NOTHING RETURNING id`,
    [handle, await hashPassword(password)],
  );
  if (created.length) await recordGrant(db, created[0].id, 'admin', 1);
  logSafe('seed.admin-created', { handle });
  return true;
}
