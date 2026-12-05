// The Express API. Every permission check lives here, on the server (requirePerm() in each route
// file under backend/routes/), never only in the React UI.

import express from 'express';
import { getDb } from './db/connection.js';
import { requestId, errorHandler, publicMessage } from './log.js';
import { securityHeaders } from './securityHeaders.js';
import { requireJson } from './validate.js';
import { requireCsrfHeader } from './csrf.js';
import { loadSession } from './session.js';
import accountRoutes, { requireProfile } from './routes/account.js';
import authRoutes from './routes/auth.js';
import googleRoutes from './routes/google.js';
import feedRoutes from './routes/feed.js';
import cupRoutes from './routes/cups.js';
import witnessRoutes from './routes/witness.js';
import cronRoutes from './routes/cron.js';
import adminRoutes from './routes/admin.js';
import statsRoutes from './routes/stats.js';
import mfaRoutes, { requireMfaSetup, requireMfaStep } from './routes/mfa.js';
import { pqSupport } from './pq/dualSign.js';
import { refuseTrappedIp, watchHoneytokens } from './honeytokens.js';

const app = express();
app.disable('x-powered-by');

// Order matters: the request ID and the security headers come BEFORE body parsing, so even a
// request rejected for bad JSON gets an ID and the headers on its error reply.
app.use(requestId);

// Security headers (list in backend/securityHeaders.js; the React page gets the same ones from vercel.json).
app.use(securityHeaders);

// Honeytokens (backend/honeytokens.js): an IP that just tripped one gets nothing from the API for an
// hour. Early, so a blocked attacker is turned away before anything else runs.
app.use(refuseTrappedIp);

// CSRF (WP 2.5): every write must carry X-Requested-With: spill-the-tea, or it gets 403. Before body
// parsing, so a forged request is refused before we even read it. No CORS headers are sent anywhere.
app.use(requireCsrfHeader);

// Write requests with a body must send JSON, or get 415 (WP 1.8). Before the parser, so other body
// types are refused instead of silently ignored. Each route then checks its input with validate().
app.use(requireJson);
app.use(express.json({ limit: '20kb' }));

// Who is logged in (WP 2.1): reads the __Host-sid cookie and sets req.user, or leaves it empty.
app.use(loadSession);

// Honeytokens: decoy paths and the fake cup. After loadSession, so an alarm can say which account (if
// any) was used, and before every route, so the fake cup trips even when nobody is logged in.
app.use(watchHoneytokens);

// pq: does this runtime have both post-quantum signature algorithms (PQ-ACIL step A7)? Lets a Vercel
// preview prove it before any feature depends on them. Only true/false, never version numbers, so it
// doesn't help an attacker fingerprint the runtime.
app.get('/api/health', async (req, res) => {
  const db = await getDb();
  res.json({ ok: true, database: db.kind, pq: pqSupport() });
});

// Public feed of served cups, readable without logging in (WP 2.2, backend/routes/feed.js).
app.use('/api', feedRoutes);

app.use('/api', accountRoutes);
app.use('/api', authRoutes);
app.use('/api', googleRoutes);
app.use('/api', cronRoutes);

// Everything below needs a finished "About you" (WP 2.1).
app.use('/api', requireProfile);

// MFA (WP 3.1): set up TOTP and the second login step. Then the gate: once MFA is on for an account,
// everything below needs a session that passed the TOTP step.
app.use('/api', mfaRoutes);
app.use('/api', requireMfaStep);
// No MFA yet: set it up, or press "Skip for now" (3 sign-ins per account), before going further.
app.use('/api', requireMfaSetup);

// Cups, moderation and verdicts: every route checks requirePerm() first (WP 2.2).
app.use('/api', cupRoutes);

// "I saw this" witness marks on cups (behind the same gates as the cup routes).
app.use('/api', witnessRoutes);

// Campus stats: k-anonymous groups for Admins and Moderators (WP 4.2).
app.use('/api', statsRoutes);

// Admin console and audit log: Admin only, every route checks requirePerm() first (WP 2.4).
app.use('/api', adminRoutes);

app.use('/api', (req, res) => res.status(404).json({ error: publicMessage(404), requestId: req.id }));

// Generic replies to the client, details only in the server log (see backend/log.js).
app.use(errorHandler);

export default app;
