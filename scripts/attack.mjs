#!/usr/bin/env node
// Role-attack suite, HTTP half (WP 2.3). Sends real requests to a running site and prints a
// pass/fail table for the live demo.
//
//   node scripts/attack.mjs                       # http://localhost:3001 (the local API, npm run dev)
//   node scripts/attack.mjs https://spill-the-tea-jet.vercel.app
//
// Sessions come from env vars, one per role: SID_SIPPER, SID_SPILLER,
// SID_MODERATOR, SID_ADMIN. Each holds the value of that role's __Host-sid cookie:
//   - locally, from scripts/attack-sessions.js (npm run test-sessions), which also prints
//     SID_<ROLE>_NOMFA and SID_<ROLE>_PENDING for the MFA checks (WP 3.1);
//   - on the live site, copied from the browser after signing in as that role.
// A role with no SID_ variable is skipped and listed as SKIP. Cookie values are never printed.
//
// Optional login checks (they trip the rate limiter for a few minutes, so they are opt-in):
//   ATTACK_LOGIN=1 ADMIN_USERNAME=<seeded admin handle> STUDENT_EMAIL=<a Google student's email>
//
// Only forbidden actions are sent, aimed at a cup id that doesn't exist, so nothing real changes.
// Exit code 1 if anything fails, so CI or a pre-demo check can use it.

import { ROLES, PERMISSIONS, can, needsMfa } from '../backend/permissions.js';
import { ROUTES, FORBIDDEN_ROUTES, LEAKY_KEYS, fillPath } from './attack-routes.js';

const BASE = (process.argv[2] || process.env.BASE_URL || 'http://localhost:3001').replace(/\/$/, '');

// A request that got no answer at all proves nothing, so it can never count as a PASS. Without this,
// checks that pass on "anything but 403" or "anything but 200" would pass with the server down.
const results = [];
const NO_RESPONSE = 'NO RESPONSE';

function record(check, who, expected, got, outcome) {
  if (got === NO_RESPONSE) outcome = 'FAIL';
  results.push({ check, who, expected: String(expected), got: String(got), outcome });
}

function sessionFor(role) {
  return process.env[`SID_${role.toUpperCase()}`] || null;
}

async function send(method, path, { sid, body } = {}) {
  const headers = {};
  if (sid) headers.cookie = `__Host-sid=${sid}`;
  const init = { method, headers, redirect: 'manual' };
  if (method !== 'GET' && method !== 'HEAD') {
    // Send the CSRF header and JSON content type, so the request reaches the permission check and is
    // not stopped earlier by WP 2.5 or WP 1.8. Those layers are tested separately (WP 2.7).
    headers['x-requested-with'] = 'spill-the-tea';
    headers['content-type'] = 'application/json';
    init.body = JSON.stringify(body ?? {});
  }
  try {
    return await fetch(BASE + path, init);
  } catch (e) {
    return { status: NO_RESPONSE, headers: new Headers(), json: async () => null, text: async () => '' };
  }
}

// 1. Every route x every role that must NOT reach it.
async function roleChecks() {
  for (const route of ROUTES) {
    if (route.insideRoute) continue; // checked inside another route; covered by rbac.test.js
    const path = fillPath(route.path);
    const label = `${route.method} ${route.path}`;
    const notBuilt = route.planned ? `NOT BUILT (${route.planned})` : 'NOT BUILT';

    // A public route must answer without a session; every other route must ask for one.
    const anon = await send(route.method, path, { body: route.body });
    const anonExpected = route.public ? 200 : 401;
    record(label, 'no session', anonExpected, anon.status, anon.status === anonExpected ? 'PASS' : anon.status === 404 ? notBuilt : 'FAIL');

    for (const role of ROLES) {
      if (can(role, route.perm)) continue; // only forbidden actions are attacked
      const sid = sessionFor(role);
      if (!sid) { record(label, role, 403, '-', 'SKIP'); continue; }
      const res = await send(route.method, path, { sid, body: route.body });
      const outcome = res.status === 403 ? 'PASS' : res.status === 404 ? notBuilt : 'FAIL';
      record(label, role, 403, res.status, outcome);
    }
  }
}

// 1b. MFA (WP 3.1). Moderator and Admin may use their extra powers only after the TOTP step.
//   _NOMFA   = account with no MFA set up: every extra power -> 403 (requirePerm, 'mfa-required').
//   _PENDING = MFA is on but this session never typed a code: even the Sipper base -> 403 (requireMfaStep).
// Control: the same GET with the full SID_<ROLE> session must NOT be 403, which proves the refusals
// above come from MFA and not from the role. Only GETs are used as controls, so nothing changes.
async function mfaChecks() {
  for (const role of ROLES.filter(needsMfa)) {
    const NAME = role.toUpperCase();
    const noMfa = process.env[`SID_${NAME}_NOMFA`];
    const pending = process.env[`SID_${NAME}_PENDING`];
    const full = sessionFor(role);

    for (const route of ROUTES) {
      if (route.insideRoute || !can(role, route.perm) || PERMISSIONS.sipper.includes(route.perm)) continue;
      const path = fillPath(route.path);
      const label = `MFA: ${route.method} ${route.path}`;
      const notBuilt = route.planned ? `NOT BUILT (${route.planned})` : 'NOT BUILT';

      if (!noMfa) { record(label, `${role} no MFA`, 403, '-', 'SKIP'); continue; }
      const res = await send(route.method, path, { sid: noMfa, body: route.body });
      record(label, `${role} no MFA`, 403, res.status, res.status === 403 ? 'PASS' : res.status === 404 ? notBuilt : 'FAIL');

      if (route.method === 'GET' && full) {
        const ok = await send('GET', path, { sid: full });
        record(`${label} (control)`, `${role} with MFA`, 'not 403', ok.status, ok.status === 403 || ok.status === 401 ? 'FAIL' : ok.status === 404 ? notBuilt : 'PASS');
      }
    }

    // A base action (report a cup) behind the gate: refused while the TOTP step is pending.
    if (!pending) { record('MFA: step not done yet', role, 403, '-', 'SKIP'); continue; }
    const res = await send('POST', fillPath('/api/cups/:id/report'), { sid: pending, body: {} });
    record('MFA: POST /api/cups/:id/report, step not done', role, 403, res.status, res.status === 403 ? 'PASS' : 'FAIL');
  }
}

// 2. Routes that must never exist (no unmask).
async function noUnmaskChecks() {
  for (const r of FORBIDDEN_ROUTES) {
    for (const role of ['admin', 'moderator']) {
      const sid = sessionFor(role);
      if (!sid) continue;
      const res = await send(r.method, fillPath(r.path), { sid });
      record(`${r.method} ${r.path} (must not exist)`, role, 'not 200', res.status, res.status === 200 ? 'FAIL' : 'PASS');
    }
  }
}

// Walks any JSON value and returns every key that could link content to a person.
function leakyKeys(value, found = new Set()) {
  if (Array.isArray(value)) value.forEach((v) => leakyKeys(v, found));
  else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      if (LEAKY_KEYS.includes(k)) found.add(k);
      leakyKeys(v, found);
    }
  }
  return found;
}

// Walks the feed and returns any cup whose status isn't "served".
function unservedCups(value, found = []) {
  if (Array.isArray(value)) value.forEach((v) => unservedCups(v, found));
  else if (value && typeof value === 'object') {
    if (typeof value.status === 'string' && value.status !== 'served') found.push(value.status);
    Object.values(value).forEach((v) => unservedCups(v, found));
  }
  return found;
}

// 3. The feed shows only published cups and their public pseudonyms, with private fields excluded.
async function feedChecks() {
  const who = [['no session', null], ...ROLES.map((r) => [r, sessionFor(r)]).filter(([, s]) => s)];
  for (const [label, sid] of who) {
    const res = await send('GET', '/api/posts', { sid });
    if (res.status !== 200) { record('GET /api/posts content', label, '200 or 401', res.status, res.status === 401 ? 'PASS' : 'FAIL'); continue; }
    let data = null;
    try { data = await res.json(); } catch { /* not JSON */ }
    const leaks = [...leakyKeys(data)];
    record('feed has no private identity fields', label, 'none', leaks.join(',') || 'none', leaks.length ? 'FAIL' : 'PASS');
    const unserved = unservedCups(data);
    record('feed shows served cups only', label, 'served only', unserved.length ? unserved.join(',') : 'served only', unserved.length ? 'FAIL' : 'PASS');
  }
}

// 4. Login checks (WP 2.1), opt-in.
async function loginChecks() {
  if (process.env.ATTACK_LOGIN !== '1') return;
  const admin = process.env.ADMIN_USERNAME;
  const login = (username) => send('POST', '/api/auth/admin/login', { body: { username, password: 'definitely-wrong-password-123' } });

  if (admin) {
    const wrongPass = await login(admin);
    const unknownUser = await login(`no-such-admin-${Date.now()}`);
    const [a, b] = [await wrongPass.text(), await unknownUser.text()];
    const same = wrongPass.status === unknownUser.status && a.replace(/"requestId":"[^"]*"/, '') === b.replace(/"requestId":"[^"]*"/, '');
    record('admin login: wrong password = unknown user', 'no session', 'same reply', same ? 'same' : `${wrongPass.status} vs ${unknownUser.status}`, same ? 'PASS' : 'FAIL');

    let last = null;
    for (let i = 0; i < 6; i++) last = await login(admin);
    const limited = last.status === 429 && last.headers.get('retry-after');
    record('admin login: 6th failure in a row', 'no session', '429 + Retry-After', `${last.status}${last.headers.get('retry-after') ? ' + Retry-After' : ''}`, limited ? 'PASS' : 'FAIL');
  }

  if (process.env.STUDENT_EMAIL) {
    const res = await login(process.env.STUDENT_EMAIL);
    record('no student password login', 'no session', '401 or 429', res.status, [401, 429].includes(res.status) ? 'PASS' : 'FAIL');
  }

  // Google callback: no state, a made-up state and code. None may set a session cookie.
  for (const [label, query] of [['no state', '?code=fake'], ['made-up state and code', '?state=fake&code=fake']]) {
    const res = await send('GET', `/api/auth/google/callback${query}`);
    const cookie = res.headers.get('set-cookie') || '';
    const ok = res.status !== 200 && !cookie.includes('__Host-sid');
    record(`google callback: ${label}`, 'no session', 'refused, no cookie', `${res.status}${cookie.includes('__Host-sid') ? ' + cookie!' : ''}`, ok ? 'PASS' : res.status === 404 ? 'NOT BUILT' : 'FAIL');
  }
}

function printTable() {
  const cols = ['check', 'who', 'expected', 'got', 'outcome'];
  const width = Object.fromEntries(cols.map((c) => [c, Math.max(c.length, ...results.map((r) => r[c].length))]));
  const line = (r) => cols.map((c) => r[c].padEnd(width[c])).join('  ');
  console.log(`\nSpill The Tea role-attack suite against ${BASE}\n`);
  console.log(line(Object.fromEntries(cols.map((c) => [c, c.toUpperCase()]))));
  console.log(cols.map((c) => '-'.repeat(width[c])).join('  '));
  for (const r of results) console.log(line(r));

  const count = (o) => results.filter((r) => r.outcome.startsWith(o)).length;
  console.log(`\nPASS ${count('PASS')}  FAIL ${count('FAIL')}  NOT BUILT ${count('NOT BUILT')}  SKIP ${count('SKIP')}`);
  if (count('SKIP')) console.log('SKIP = no SID_<ROLE> (or SID_<ROLE>_NOMFA / _PENDING) variable. Run: npm run test-sessions');
  if (count('NOT BUILT')) console.log('NOT BUILT = the route answered 404; it lands with WP 2.1 / 2.2 / 2.4, or its path in scripts/attack-routes.js needs updating.');
  return count('FAIL') + count('NOT BUILT');
}

// Stop at once if nothing answers, instead of printing a table of failures (or, before, false passes).
const health = await send('GET', '/api/health');
if (health.status === NO_RESPONSE) {
  console.error(`No response from ${BASE}. Start the API first (npm run dev, API on :3001) or pass the right address.`);
  process.exit(2);
}

await roleChecks();
await mfaChecks();
await noUnmaskChecks();
await feedChecks();
await loginChecks();
process.exit(printTable() > 0 ? 1 : 0);
