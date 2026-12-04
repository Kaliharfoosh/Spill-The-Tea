// Rate limiter (WP 1.9). ASVS-AUTH-03 (brute force), ASVS-API-03, spec 5.1.
//
// Counts FAILED attempts (wrong password, wrong TOTP code, bad recovery code) per client IP and,
// where the route knows it, per account. After 5 failures in a row the key is blocked:
//   5th failure -> blocked 1 minute, 6th -> 5 minutes, 7th and later -> 15 minutes.
// So the 6th try in a row gets 429 with a Retry-After header. A success clears the count.
//
// Stored in the database (rate_limits), not in memory, because each Vercel function instance has its
// own memory: a counter in memory would reset whenever a new instance starts.
//
// Privacy: the table never holds a raw IP address, only ipTag(ip) = HMAC(PEPPER, "ip:" + ip)
// (threat model A14). Account keys use the numeric user id, never a handle or email.
//
// Usage in a route (WP 2.1):
//   app.post('/api/auth/login', validate(...), rateLimit('login'), async (req, res) => {
//     if (!passwordOk) { await req.rateLimit.fail(); return res.status(401)... }
//     await req.rateLimit.succeed(); ...
//   });

import { query } from './db/connection.js';
import { ipTag, throttleTag } from './crypto.js';
import { logSafe, publicMessage } from './log.js';

export const FREE_FAILURES = 5;
const BACKOFF_SECONDS = [60, 300, 900];
const FORGET_AFTER_HOURS = 24; // a count older than this starts again from 1

// The database call. Tests point it at an in-memory PGlite so they never touch .pglite or Neon.
let run = query;
export function setQuery(fn) {
  run = fn;
}

// How long a key is blocked after its Nth failure in a row (0 = not blocked yet).
export function backoffSeconds(failures) {
  if (failures < FREE_FAILURES) return 0;
  return BACKOFF_SECONDS[Math.min(failures - FREE_FAILURES, BACKOFF_SECONDS.length - 1)];
}

// The client's IP. On Vercel, x-real-ip is set by Vercel's own edge and a client can't fake it. Off
// Vercel nothing sets it, so a client could send any value to dodge the limit: there we use the
// socket address instead.
export function clientIp(req) {
  if (process.env.VERCEL) {
    const real = req.get('x-real-ip');
    if (real) return real;
  }
  return req.socket?.remoteAddress || 'unknown';
}

// Seconds until every one of these keys is free again (0 = none is blocked).
export async function secondsBlocked(keys) {
  const { rows } = await run(
    `SELECT COALESCE(max(ceil(extract(epoch FROM blocked_until - now()))), 0)::int AS wait
     FROM rate_limits WHERE key = ANY($1) AND blocked_until > now()`,
    [keys],
  );
  return rows[0].wait;
}

// Count one failure for this key and block it if it has reached the limit.
export async function recordFailure(key) {
  const { rows } = await run(
    `INSERT INTO rate_limits AS r (key, failures, updated_at) VALUES ($1, 1, now())
     ON CONFLICT (key) DO UPDATE SET
       failures = CASE WHEN r.updated_at < now() - make_interval(hours => $2) THEN 1 ELSE r.failures + 1 END,
       updated_at = now()
     RETURNING failures`,
    [key, FORGET_AFTER_HOURS],
  );
  const wait = backoffSeconds(rows[0].failures);
  if (wait > 0) {
    await run(`UPDATE rate_limits SET blocked_until = now() + make_interval(secs => $2) WHERE key = $1`, [key, wait]);
  }
  return rows[0].failures;
}

// A success (right password, right code) clears the count for this key.
export async function recordSuccess(key) {
  await run('DELETE FROM rate_limits WHERE key = $1', [key]);
}

// Old rows are removed so the table doesn't keep a long trail of (hashed) visitors.
// To be called once a day (WP 2.1 wires it to a Vercel cron job).
export async function pruneRateLimits() {
  await run(
    `DELETE FROM rate_limits
     WHERE updated_at < now() - make_interval(hours => $1) AND (blocked_until IS NULL OR blocked_until < now())`,
    [FORGET_AFTER_HOURS],
  );
}

// Express middleware. `scope` keeps counters apart ('login', 'mfa', 'recovery', 'report', ...), so
// failed MFA codes don't lock someone out of an unrelated action. `accountOf(req)` may return the
// numeric user id, to also limit per account (stops one attacker spreading guesses over many IPs).
export function rateLimit(scope, { accountOf } = {}) {
  if (!/^[a-z-]{2,20}$/.test(scope)) throw new Error(`rateLimit: bad scope "${scope}"`);

  return async function limit(req, res, next) {
    const keys = [`${scope}:ip:${ipTag(clientIp(req))}`];
    const account = accountOf ? await accountOf(req) : undefined;
    if (Number.isSafeInteger(account) && account > 0) keys.push(`${scope}:user:${account}`);

    const wait = await secondsBlocked(keys);
    if (wait > 0) {
      // An audit-worthy event (WP 2.6). Logged without the IP, the account or anything typed.
      logSafe('ratelimit.blocked', { requestId: req.id, route: req.path, scope, retryAfter: wait }, 'warn');
      res.set('Retry-After', String(wait));
      return res.status(429).json({ error: publicMessage(429), requestId: req.id });
    }

    req.rateLimit = {
      fail: () => Promise.all(keys.map(recordFailure)),
      succeed: () => Promise.all(keys.map(recordSuccess)),
    };
    next();
  };
}

// ---------- write throttle (ASVS-API-03) ----------
//
// rateLimit() above only counts FAILURES, so it can't stop someone who keeps succeeding: a Spiller
// posting 500 cups, or one account sending a flood of reports. throttle() counts EVERY request a
// logged-in user makes to a write route, in a fixed window: `max` requests per `windowSeconds`, then
// 429 with Retry-After until the window ends.
//
// It reuses the rate_limits table (no schema change): `failures` holds the count for this window and
// `updated_at` the moment the window started, so the daily prune removes old rows as before.
// The key is throttleTag(scope, user) = HMAC(PEPPER, ...), never "cups-create:user:42": a row saying
// when user 42 last posted would sit right next to the cup's own time (threat I2, CLAUDE.md rule 1).
//
// Mounted AFTER requirePerm, so req.user is always set and someone without the right still gets
// 401/403 rather than a count.
export const THROTTLES = Object.freeze({
  'cups-create': { max: 10, windowSeconds: 60 * 60 }, // 10 new cups an hour
  'cups-report': { max: 20, windowSeconds: 60 * 60 }, // 20 reports an hour
  'cups-react': { max: 60, windowSeconds: 60 }, // 60 reactions / witness taps a minute
});

export function throttle(scope) {
  if (!Object.hasOwn(THROTTLES, scope)) throw new Error(`throttle: unknown scope "${scope}"`);
  const { max, windowSeconds } = THROTTLES[scope];

  return async function limitWrites(req, res, next) {
    if (!req.user) return res.status(401).json({ error: publicMessage(401), requestId: req.id });
    // One statement, so two requests at the same moment can't both read the old count.
    // The window restarts once it is older than windowSeconds.
    const { rows: [row] } = await run(
      `INSERT INTO rate_limits AS r (key, failures, updated_at) VALUES ($1, 1, now())
       ON CONFLICT (key) DO UPDATE SET
         failures = CASE WHEN r.updated_at <= now() - make_interval(secs => $2) THEN 1 ELSE r.failures + 1 END,
         updated_at = CASE WHEN r.updated_at <= now() - make_interval(secs => $2) THEN now() ELSE r.updated_at END
       RETURNING failures AS count,
         GREATEST(1, ceil(extract(epoch FROM r.updated_at + make_interval(secs => $2) - now())))::int AS wait`,
      [throttleTag(scope, req.user.id), windowSeconds],
    );
    if (row.count > max) {
      // Logged without the user: only which limit was hit (rule 6).
      logSafe('ratelimit.blocked', { requestId: req.id, route: req.path, scope, retryAfter: row.wait }, 'warn');
      res.set('Retry-After', String(row.wait));
      return res.status(429).json({ error: publicMessage(429), requestId: req.id });
    }
    next();
  };
}
