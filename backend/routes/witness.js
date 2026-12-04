// "I saw this" (witness marks). Any logged-in user can say a served cup's event really happened, to
// back it up for other readers. The feed shows how many people say they saw it, never who.
//
//   POST /api/cups/:id/witness   toggle: the first call marks it, the next one takes it back
//                                -> { witnessed: true|false, witnesses: <count> }
//
// Rules:
// - Permission cups:react (everyone logged in: Sippers, Spillers and every other role), checked by
//   requirePerm() first, like every route (ASVS-AC-01).
// - Served cups only (a hidden cup can't be witnessed), one mark per user per cup.
// - You can't witness your own cup: a writer vouching for their own story proves nothing. Checked by
//   recomputing the author tag, the same way "my cups" works; nothing about the writer is revealed.
// Privacy (CLAUDE.md rules 1 and 6): marks are stored as witnessTag = HMAC(PEPPER, user + cup), with no
// user id and no time, so the table can't say who witnessed what or when. Not in the audit log either:
// its actor would be the witness. The log line has the cup only.

import { Router } from 'express';
import { query } from '../db/connection.js';
import { validate } from '../validate.js';
import { idParams, noBody, noQuery } from '../schemas.js';
import { requirePerm } from '../permissions.js';
import { throttle } from '../rateLimit.js';
import { authorTag, safeEqual, witnessTag } from '../crypto.js';
import { logSafe, publicMessage } from '../log.js';

const router = Router();

router.post(
  '/cups/:id/witness',
  requirePerm('cups:react'),
  throttle('cups-react'), // shares the reaction budget: both are one-tap marks
  validate({ params: idParams, query: noQuery, body: noBody }),
  async (req, res) => {
    const { id } = req.valid.params;
    const { rows: [cup] } = await query(`SELECT id, author_tag FROM posts WHERE id = $1 AND status = 'served'`, [id]);
    if (!cup) return res.status(404).json({ error: publicMessage(404), requestId: req.id });
    if (cup.author_tag && safeEqual(authorTag(req.user.id, cup.id), cup.author_tag)) {
      return res.status(403).json({ error: "You can't witness your own cup", requestId: req.id });
    }

    const tag = witnessTag(req.user.id, id);
    // Insert; if it was already there, this was a second tap, so take it back. RETURNING (not rowCount)
    // tells us what really happened, so a double click can't count twice.
    const { rows: added } = await query(
      'INSERT INTO witness_marks (witness_tag, post_id) VALUES ($1, $2) ON CONFLICT DO NOTHING RETURNING post_id',
      [tag, id],
    );
    let witnessed = added.length > 0;
    if (!witnessed) {
      await query('DELETE FROM witness_marks WHERE witness_tag = $1', [tag]);
    }
    const { rows: [{ n }] } = await query('SELECT count(*)::int AS n FROM witness_marks WHERE post_id = $1', [id]);
    logSafe(witnessed ? 'cup.witnessed' : 'cup.unwitnessed', { requestId: req.id, target: `cup:${id}` }); // no actor
    res.json({ witnessed, witnesses: n });
  },
);

export default router;
