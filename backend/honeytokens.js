// Honeytokens: tripwires that tell us someone is inside who shouldn't be (Moaaz).
//
// A honeytoken is a fake thing that looks real and valuable, that no honest person ever has a reason
// to touch. So ANY use of it is an alarm, with almost no false alarms. We plant three kinds:
//
//   1. A fake Admin account (e.g. "it_backup") with a weak bcrypt password that is in common password
//      lists. Someone who has stolen a copy of the users table will crack it in seconds and try to log
//      in with it. Any login attempt with that username trips the alarm, and the reply is the normal
//      "Please log in", so the attacker doesn't learn it was a trap.
//   2. A fake cup that the site never shows to anyone (drained, kept by an open report). Its content
//      looks like leaked admin notes. Any request that names its id (/api/cups/<id>/...) means someone
//      found the id in the database, or is trying cup ids one by one (IDOR / enumeration).
//   3. Decoy API paths (/api/debug, /api/admin/export, ...). Nothing on the site links to them, so a
//      request for one is someone scanning us. These only raise a warning (see "false alarms" below).
//
// How the app knows which account and cup are fake, while the attacker doesn't: the list is NOT in the
// database. It lives in the HONEYTOKENS env var (Vercel, .env), e.g.  {"admin":"it_backup","cups":[812]}
// Someone with only a database copy sees an ordinary Admin and an ordinary cup.
// `npm run honeytokens -- plant` creates them and prints the value to set (scripts/honeytokens.js).
//
// When one trips (types 1 and 2):
//   - logSafe('security.honeytoken', ..., 'error'): shows up in the Vercel logs as an error;
//   - a row in audit_log (logTrap in backend/audit.js), which is append-only and hash-chained, so an
//     attacker who is already inside can't quietly delete the evidence;
//   - the client's IP (as ipTag, never the raw IP) is blocked from the whole API for BLOCK_MINUTES;
//   - the team follows runbook scenario H (docs/runbook.md): treat it as a confirmed breach.
//
// False alarms: decoy paths are guessable (they are also in this public repo), and a curious student
// might try /api/debug. Blocking for that would be unfair, and on campus Wi-Fi many students share ONE
// public IP, so a block could lock out everyone. So decoy paths only log a warning. The fake account
// and cup can only be found inside the database, so they are high-confidence and do block.
//
// Privacy: no raw IP, no password, no typed username other than the honeytoken's own handle, and no
// cup content is ever logged.

import { query } from './db/connection.js';
import { ipTag } from './crypto.js';
import { clientIp } from './rateLimit.js';
import { logSafe, publicMessage } from './log.js';
import { logTrap } from './audit.js';

export const BLOCK_MINUTES = 60;

// Paths nobody should ever ask for. Matched exactly (after /api), lower-cased, no trailing slash.
export const DECOY_PATHS = Object.freeze([
  '/debug',
  '/admin/export',
  '/admin/backup',
  '/admin/dump',
  '/backup',
  '/users/export',
  '/v1/users',
  '/config',
]);

// ---------- configuration ----------

const HANDLE = /^[a-z0-9_]{3,32}$/; // same rule as users.handle in backend/db/schema.js

let cachedRaw;
let cached = { admins: new Set(), cups: new Set() };

// Reads HONEYTOKENS. A broken value must never break the site, so it counts as "no honeytokens" and
// is logged once (without the value, which could hold a typo of something secret).
export function honeyConfig(env = process.env) {
  const raw = env.HONEYTOKENS ?? '';
  if (raw === cachedRaw) return cached;
  cachedRaw = raw;
  cached = { admins: new Set(), cups: new Set() };
  if (raw.trim() === '') return cached;
  try {
    const parsed = JSON.parse(raw);
    const admins = [parsed.admin ?? []].flat();
    const cups = [parsed.cups ?? []].flat();
    for (const handle of admins) {
      if (typeof handle !== 'string' || !HANDLE.test(handle.toLowerCase())) throw new Error('bad admin handle');
      cached.admins.add(handle.toLowerCase());
    }
    for (const id of cups) {
      if (!Number.isSafeInteger(id) || id < 1) throw new Error('bad cup id');
      cached.cups.add(id);
    }
  } catch {
    cached = { admins: new Set(), cups: new Set() };
    logSafe('security.honeytoken-config', { problem: 'HONEYTOKENS is not valid JSON of the right shape; honeytokens are off' }, 'error');
  }
  return cached;
}

export const isHoneyAdmin = (handle) =>
  typeof handle === 'string' && honeyConfig().admins.has(handle.trim().toLowerCase());

export const isHoneyCup = (id) => honeyConfig().cups.has(Number(id));

const anyConfigured = () => {
  const { admins, cups } = honeyConfig();
  return admins.size > 0 || cups.size > 0;
};

// ---------- tripping ----------

const blockKey = (req) => `trap:ip:${ipTag(clientIp(req))}`;

// Records one trip. `kind` is 'admin-login' or 'cup'; `target` is 'user:<id>' or 'cup:<id>'.
// Never throws: an alarm that fails must not turn into a 500 that tells the attacker something.
export async function trip(req, kind, target) {
  logSafe('security.honeytoken', { requestId: req.id, kind, target, route: req.path, signedIn: Boolean(req.user) }, 'error');
  try {
    await query(
      `INSERT INTO rate_limits (key, failures, blocked_until, updated_at)
       VALUES ($1, 1, now() + make_interval(mins => $2), now())
       ON CONFLICT (key) DO UPDATE SET failures = rate_limits.failures + 1,
         blocked_until = now() + make_interval(mins => $2), updated_at = now()`,
      [blockKey(req), BLOCK_MINUTES],
    );
    // The account that touched it, if there is one: a real account touching a fake cup means that
    // account (or its session) is in the wrong hands.
    await logTrap({ action: `honeytoken.${kind}`, target, actorId: req.user?.id ?? null, requestId: req.id ?? null });
  } catch (err) {
    logSafe('security.honeytoken-record-failed', { requestId: req.id, kind, error: err }, 'error');
  }
}

// ---------- middleware (mounted in backend/app.js) ----------

// 1. An IP that tripped a honeytoken gets nothing from the API until the block ends.
//    Skipped entirely (no database call) when no honeytokens are configured.
export async function refuseTrappedIp(req, res, next) {
  if (!anyConfigured() || req.path === '/api/health') return next();
  const { rows } = await query('SELECT 1 FROM rate_limits WHERE key = $1 AND blocked_until > now()', [blockKey(req)]);
  if (rows.length === 0) return next();
  logSafe('security.honeytoken-blocked', { requestId: req.id, route: req.path }, 'warn');
  return res.status(403).json({ error: publicMessage(403), requestId: req.id });
}

// 2. Decoy paths and the fake cup. Mounted after loadSession (so we know whether an account was used)
//    and before every route, so the fake cup trips even for someone not logged in.
const CUP_PATH = /^\/api\/cups\/([0-9]{1,9})(?:\/|$)/;

export async function watchHoneytokens(req, res, next) {
  const path = req.path.toLowerCase().replace(/\/+$/, '');
  if (path.startsWith('/api') && DECOY_PATHS.includes(path.slice(4))) {
    logSafe('security.decoy-path', { requestId: req.id, route: path, signedIn: Boolean(req.user) }, 'warn');
    return res.status(404).json({ error: publicMessage(404), requestId: req.id });
  }
  const cup = CUP_PATH.exec(path);
  if (cup && isHoneyCup(cup[1])) {
    await trip(req, 'cup', `cup:${Number(cup[1])}`);
    // The same reply as a cup that doesn't exist.
    return res.status(404).json({ error: publicMessage(404), requestId: req.id });
  }
  next();
}
