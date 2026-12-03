// Campus stats (WP 4.2). Shows only what scripts/load-stats.js put in campus_stats: generalised
// groups of at least k students and their role mix. No user ids, no raw ages, no single students.
// Any logged-in student can read it (cups:read, the Sipper base), like the feed.

import { Router } from 'express';
import { validate } from '../validate.js';
import { noQuery } from '../schemas.js';
import { requirePerm } from '../permissions.js';
import { readStats } from '../stats.js';

const router = Router();

router.get('/stats', requirePerm('cups:read'), validate({ query: noQuery }), async (req, res) => {
  res.json(await readStats());
});

export default router;
