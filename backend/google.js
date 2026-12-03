// Google sign-in for students (WP 2.1): OpenID Connect, authorization-code flow with PKCE.
//
// The flow, in plain words:
// 1. GET /api/auth/google: we make three random values and send the browser to Google.
//    - state:  comes back with the answer, proving the answer belongs to a sign-in WE started (stops
//              login CSRF, where an attacker logs you into THEIR account).
//    - nonce:  Google copies it into the ID token, so an old or stolen token can't be replayed.
//    - PKCE verifier: we send only its SHA-256 (the "challenge"); the code Google returns can be
//              exchanged only together with the verifier, so a stolen code is useless to anyone else.
//    The three values ride in a short-lived cookie, encrypted with AES-GCM (backend/crypto.js), so the
//    browser can't read or change them, and we need no database table for half-finished sign-ins.
// 2. Google sends the browser back to /api/auth/google/callback with a one-time code.
// 3. We exchange the code (plus the verifier) for an ID token and google-auth-library checks its
//    signature, audience (our client id), issuer (Google) and expiry. We then check the nonce and that
//    Google has verified the email.
//
// Scopes are `openid email` only: we never ask for the Google name, photo or birthday.
// Config (env vars, never the repo): GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, APP_URL.

import { createHash, randomBytes } from 'node:crypto';
import { OAuth2Client } from 'google-auth-library';
import { encrypt, decrypt, safeEqual } from './crypto.js';

export const FLOW_COOKIE = '__Host-oauth';
const FLOW_MINUTES = 10;
const GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';

// The flow cookie is SameSite=Lax, not Strict: the callback is a navigation coming FROM Google, and
// a Strict cookie would not be sent on it. It holds no session, only the one-time values above.
const FLOW_COOKIE_OPTIONS = { httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: FLOW_MINUTES * 60 * 1000 };

// The return address must be registered in Google Cloud in advance, so it comes from APP_URL, never
// from the request's Host header (which a client could fake).
export function googleConfig() {
  const clientId = process.env.GOOGLE_CLIENT_ID;
  const clientSecret = process.env.GOOGLE_CLIENT_SECRET;
  const appUrl = process.env.APP_URL || (process.env.VERCEL ? undefined : 'http://localhost:5173');
  if (!clientId || !clientSecret || !appUrl) {
    throw new Error('Google sign-in needs GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and APP_URL (see .env.example)');
  }
  return { clientId, clientSecret, redirectUri: `${new URL(appUrl).origin}/api/auth/google/callback` };
}

const random = () => randomBytes(32).toString('base64url');
const sha256url = (text) => createHash('sha256').update(text).digest('base64url');

// Step 1: the address to send the browser to, and the cookie value that remembers this attempt.
export function startGoogleSignIn() {
  const { clientId, redirectUri } = googleConfig();
  const flow = { state: random(), nonce: random(), verifier: random(), exp: Date.now() + FLOW_MINUTES * 60 * 1000 };
  const url = new URL(GOOGLE_AUTH_URL);
  url.search = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'openid email',
    state: flow.state,
    nonce: flow.nonce,
    code_challenge: sha256url(flow.verifier),
    code_challenge_method: 'S256',
    prompt: 'select_account',
  }).toString();
  return { url: url.toString(), cookie: encrypt(JSON.stringify(flow)), cookieOptions: FLOW_COOKIE_OPTIONS };
}

// Step 2: read back the attempt from the cookie. Returns null if it is missing, changed (GCM refuses
// it), expired, or the state doesn't match the one Google sent back.
export function checkFlow(cookieValue, stateFromGoogle) {
  if (!cookieValue || typeof stateFromGoogle !== 'string') return null;
  let flow;
  try {
    flow = JSON.parse(decrypt(decodeURIComponent(cookieValue)));
  } catch {
    return null;
  }
  if (typeof flow.exp !== 'number' || flow.exp < Date.now()) return null;
  if (!safeEqual(flow.state, stateFromGoogle)) return null;
  return flow;
}

export const flowCookieOptions = FLOW_COOKIE_OPTIONS;

// Step 3: code + verifier -> verified ID token claims. Throws on anything wrong.
async function exchangeWithGoogle(code, verifier) {
  const { clientId, clientSecret, redirectUri } = googleConfig();
  const client = new OAuth2Client({ clientId, clientSecret, redirectUri });
  const { tokens } = await client.getToken({ code, codeVerifier: verifier, redirect_uri: redirectUri });
  // verifyIdToken checks the signature against Google's published keys, plus aud, iss and exp.
  const ticket = await client.verifyIdToken({ idToken: tokens.id_token, audience: clientId });
  return ticket.getPayload();
}

// Tests replace the exchange so they never call Google. Refused in production.
let exchange = exchangeWithGoogle;
export function setGoogleExchangeForTests(fn) {
  if (process.env.NODE_ENV === 'production') throw new Error('setGoogleExchangeForTests() is for tests only');
  exchange = fn ?? exchangeWithGoogle;
}

// The checks WE add on top of the library's: nonce, a verified email, and the fields we need.
// Returns { sub, email } or null.
export async function finishGoogleSignIn(code, flow) {
  const claims = await exchange(code, flow.verifier);
  if (!claims || !safeEqual(String(claims.nonce ?? ''), flow.nonce)) return null;
  if (claims.email_verified !== true) return null;
  if (typeof claims.sub !== 'string' || !claims.sub || typeof claims.email !== 'string' || !claims.email) return null;
  return { sub: claims.sub, email: claims.email.trim().toLowerCase() };
}
