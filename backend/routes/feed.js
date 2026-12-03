// The public feed (moved here from app.js in WP 2.2). Anyone can read served cups, logged in or not.
//
// Privacy (CLAUDE.md rules 1 and 7): only served cups, no author of any kind, no exact time (fuzzy
// labels only), and reaction totals plus how many Witnesses reacted, never who reacted.
// For a logged-in user we also say which reaction is THEIRS, found by recomputing their reaction tag
// for each cup; the server can check "is this yours?" but the table can't answer "whose is this?".

import { Router } from 'express';
import { query } from '../db/connection.js';
import { validate } from '../validate.js';
import { noQuery } from '../schemas.js';
import { decrypt, DecryptionError, reactionTag } from '../crypto.js';
import { logSafe } from '../log.js';

const router = Router();

// Fuzzy time: never expose exact post timestamps (timing-correlation defence).
export function fuzzyTime(date) {
  const hours = (Date.now() - new Date(date).getTime()) / 36e5;
  if (hours < 6) return 'freshly brewed';
  if (hours < 24) return 'earlier today';
  if (hours < 48) return 'yesterday';
  if (hours < 24 * 7) return 'this week';
  return 'a while ago';
}

// Called only after the route has selected cups the caller can read (WP 3.2).
export function readableCups(rows, requestId) {
  return rows.flatMap(({ content_enc, ...cup }) => {
    try {
      return [{ ...cup, content: decrypt(content_enc) }];
    } catch (err) {
      if (!(err instanceof DecryptionError)) throw err;
      logSafe('cup.decrypt-failed', { requestId, target: `cup:${cup.id}` }, 'warn');
      return [];
    }
  });
}

router.get('/posts', validate({ query: noQuery }), async (req, res) => {
  const { rows } = await query(`
    SELECT p.id, p.content_enc, p.verdict, p.created_at,
           COALESCE(json_object_agg(r.kind, r.count) FILTER (WHERE r.kind IS NOT NULL), '{}') AS reactions,
           (SELECT count(*) FROM reaction_marks m WHERE m.post_id = p.id AND m.witnessed)::int AS witnessed
    FROM posts p
    LEFT JOIN reactions r ON r.post_id = p.id
    WHERE p.status = 'served'
    GROUP BY p.id
    ORDER BY p.created_at DESC, p.id DESC -- times are rounded to the hour, so id breaks ties
    LIMIT 50`);

  // Which of these cups did the logged-in user react to, and how?
  const mine = new Map();
  if (req.user && !req.user.needsProfile && rows.length > 0) {
    const tags = rows.map((p) => reactionTag(req.user.id, p.id));
    const { rows: marks } = await query('SELECT post_id, kind FROM reaction_marks WHERE reaction_tag = ANY($1)', [tags]);
    for (const m of marks) mine.set(m.post_id, m.kind);
  }

  res.json(
    readableCups(rows, req.id).map(({ created_at, ...post }) => ({ ...post, when: fuzzyTime(created_at), myReaction: mine.get(post.id) ?? null })),
  );
});

export default router;
