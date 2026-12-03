// CSRF protection (WP 2.5). ASVS-API-04, ASVS-API-02.
//
// The attack: while you are logged in, another website makes your browser send a write to our API
// (a hidden form that POSTs to /api/cups/7/serve). The browser would attach your session cookie.
//
// Two defences, both needed:
// 1. The session cookie is SameSite=Strict (backend/session.js), so most browsers don't send it at all
//    on a request started by another site.
// 2. Every write must carry the header `X-Requested-With: spill-the-tea`. An HTML form can't set custom
//    headers, and a script on another site can only set one after a CORS "preflight" that we never
//    answer (we send no Access-Control-Allow-* headers at all). Our own React code adds it in
//    frontend/src/api.js. A write without it gets 403.
//
// GET requests change nothing, so they don't need the header (and the Google sign-in redirect, a GET,
// couldn't send it anyway).

import { logSafe, publicMessage } from './log.js';

export const CSRF_HEADER = 'x-requested-with';
export const CSRF_VALUE = 'spill-the-tea';

const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export function requireCsrfHeader(req, res, next) {
  if (!WRITE_METHODS.has(req.method) || req.get(CSRF_HEADER) === CSRF_VALUE) return next();

  // An audit-worthy event (WP 2.6): logged without the user or anything they sent.
  logSafe('csrf.rejected', { requestId: req.id, method: req.method, route: req.path, status: 403 }, 'warn');
  res.status(403).json({ error: publicMessage(403), requestId: req.id });
}
