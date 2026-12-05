// Student sign-in with Google (WP 2.1). How the flow works and why: backend/google.js.
//
// There is no student sign-up form and no student password. Google sign-in either finds the account
// (by an HMAC of Google's account id) or creates it as a Spiller, so nobody can probe "is this student
// registered?" (ASVS-AUTH-04). New accounts must fill in "About you" before doing anything else.
//
// Every failure looks the same to the browser: back to the home page with ?signin=failed, no session
// cookie, and one failure counted by the rate limiter (backend/rateLimit.js).

import { Router } from 'express';
import { randomBytes } from 'node:crypto';
import { query } from '../db/connection.js';
import { validate } from '../validate.js';
import { googleCallback, noQuery } from '../schemas.js';
import { rateLimit } from '../rateLimit.js';
import { blindIndex, googleSubTag } from '../crypto.js';
import { sealAccountField } from '../pq/accountSeal.js';
import { FLOW_COOKIE, checkFlow, finishGoogleSignIn, flowCookieOptions, startGoogleSignIn } from '../google.js';
import { logIn, readCookie } from '../session.js';
import { logSafe } from '../log.js';

const router = Router();

router.get('/auth/google', validate({ query: noQuery }), (req, res) => {
  const { url, cookie, cookieOptions } = startGoogleSignIn();
  res.cookie(FLOW_COOKIE, cookie, cookieOptions);
  res.redirect(302, url);
});

// Find the student's account, or create it as a Spiller with a random handle. Google's id and the
// email are never stored as they are: an HMAC of the id, and the email sealed for the offline account
// key (ML-KEM, schema v13: the app can't read it back) plus its blind index for uniqueness.
async function findOrCreateStudent({ sub, email }) {
  const subHash = googleSubTag(sub);
  const { rows } = await query('SELECT id, disabled FROM users WHERE google_sub_hash = $1', [subHash]);
  if (rows[0]) return rows[0].disabled ? null : rows[0].id;

  // The envelope is bound to "users/<id>/email", so the id is taken from the sequence first. If the
  // insert is refused (that email has another Google account), that number is simply never used.
  const { rows: [{ id }] } = await query("SELECT nextval(pg_get_serial_sequence('users', 'id'))::int AS id");
  const { rows: created } = await query(
    `INSERT INTO users (id, handle, role, google_sub_hash, email_enc, email_hash)
     VALUES ($1, $2, 'spiller', $3, $4, $5)
     ON CONFLICT DO NOTHING RETURNING id`,
    [id, `tea_${randomBytes(5).toString('hex')}`, subHash, sealAccountField(id, 'email', email), blindIndex(email)],
  );
  return created[0]?.id ?? null; // null: that email already belongs to another Google account
}

router.get('/auth/google/callback', validate({ query: googleCallback }), rateLimit('google'), async (req, res) => {
  const { code, state, error } = req.valid.query;
  // The flow cookie is used once: cleared on every answer, success or not.
  const flow = checkFlow(readCookie(req, FLOW_COOKIE), state);
  const { maxAge, ...clearOptions } = flowCookieOptions;
  res.clearCookie(FLOW_COOKIE, clearOptions);

  const fail = async (reason) => {
    await req.rateLimit.fail();
    logSafe('auth.login', { requestId: req.id, method: 'google', outcome: 'failure', reason }, 'warn');
    res.redirect(302, '/?signin=failed');
  };

  if (error) return fail('cancelled-at-google');
  if (!code || !flow) return fail('bad-state');

  let identity;
  try {
    identity = await finishGoogleSignIn(code, flow);
  } catch {
    return fail('token-refused'); // bad or reused code, bad signature, wrong audience, expired
  }
  if (!identity) return fail('claims-refused');

  const userId = await findOrCreateStudent(identity);
  if (!userId) return fail('account-unavailable');

  await req.rateLimit.succeed();
  await logIn(res, userId);
  // No user id for student logins: an exact login time next to a user id is the kind of record that
  // could be matched against when a cup appeared (threat I2). Admin logins do carry the actor.
  logSafe('auth.login', { requestId: req.id, method: 'google', outcome: 'success' });
  res.redirect(302, '/');
});

export default router;
