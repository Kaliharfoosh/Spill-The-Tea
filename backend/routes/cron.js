// Daily clean-up (WP 2.1), called by Vercel Cron (vercel.json "crons"). Deletes expired sessions,
// old rate-limit rows and cups older than 3 days (backend/retention.js), so the database doesn't keep
// a trail of (hashed) visitors, or old cups, longer than needed.
//
// Vercel calls it with "Authorization: Bearer <CRON_SECRET>". Without that exact header, or when
// CRON_SECRET isn't set, the route answers 404 as if it didn't exist. The secret lives only in Vercel
// and .env. It's a GET because that is what Vercel Cron sends.

import { Router } from 'express';
import { validate } from '../validate.js';
import { noQuery } from '../schemas.js';
import { safeEqual } from '../crypto.js';
import { pruneSessions } from '../session.js';
import { pruneRateLimits } from '../rateLimit.js';
import { pruneCups } from '../retention.js';
import { logSafe, publicMessage } from '../log.js';

const router = Router();

router.get('/cron/prune', validate({ query: noQuery }), async (req, res) => {
  const secret = process.env.CRON_SECRET;
  if (!secret || !safeEqual(req.get('authorization') ?? '', `Bearer ${secret}`)) {
    return res.status(404).json({ error: publicMessage(404), requestId: req.id });
  }
  await pruneSessions();
  await pruneRateLimits();
  const cupsDeleted = await pruneCups();
  // Only a count: never which cups, so the log can't be used to rebuild what was posted.
  logSafe('cron.prune', { requestId: req.id, cupsDeleted });
  res.status(204).end();
});

export default router;
