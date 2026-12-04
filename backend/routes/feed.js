// The public feed (moved here from app.js in WP 2.2). Anyone can read served cups, logged in or not.
//
// Only served cups, the public pseudonym, fuzzy times, and aggregate reaction counts.
// For a logged-in user we also say which reaction is THEIRS, found by recomputing their reaction tag
// for each cup; the server can check "is this yours?" but the table can't answer "whose is this?".
// The same check says whether THIS viewer already reported a cup (reportedByMe). The feed never
// shows report counts or who reported: only "you did / you didn't" to the viewer themself (rule 8).

import { Router } from 'express';
import { query } from '../db/connection.js';
import { validate } from '../validate.js';
import { noQuery } from '../schemas.js';
import { decrypt, DecryptionError, reactionTag, reporterTag, witnessTag } from '../crypto.js';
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
    SELECT p.id, p.content_enc, p.author_handle AS "authorHandle", p.verdict, p.created_at,
           COALESCE(json_object_agg(r.kind, r.count) FILTER (WHERE r.kind IS NOT NULL), '{}') AS reactions,
           (SELECT count(*) FROM reaction_marks m WHERE m.post_id = p.id AND m.witnessed)::int AS witnessed,
           (SELECT count(*) FROM witness_marks w WHERE w.post_id = p.id)::int AS witnesses
    FROM posts p
    LEFT JOIN reactions r ON r.post_id = p.id
    WHERE p.status = 'served'
    GROUP BY p.id
    ORDER BY p.created_at DESC, p.id DESC -- times are rounded to the hour, so id breaks ties
    LIMIT 50`);

  // Which of these cups did the logged-in user react to, and how?
  const mine = new Map();
  const iSaw = new Set(); // cups this user marked "I saw this" (witness marks, the same tag check)
  const iReported = new Set(); // cups this user reported (reporter tags, the same tag check)
  if (req.user && !req.user.needsProfile && rows.length > 0) {
    const tags = rows.map((p) => reactionTag(req.user.id, p.id));
    const { rows: marks } = await query('SELECT post_id, kind FROM reaction_marks WHERE reaction_tag = ANY($1)', [tags]);
    for (const m of marks) mine.set(m.post_id, m.kind);
    const seen = rows.map((p) => witnessTag(req.user.id, p.id));
    const { rows: wit } = await query('SELECT post_id FROM witness_marks WHERE witness_tag = ANY($1)', [seen]);
    for (const w of wit) iSaw.add(w.post_id);
    // Reports the viewer already made, resolved or not: the UNIQUE (post_id, reporter_tag) rule
    // means they can't report that cup again anyway (ASVS-AC-02: the tag proves "mine" only).
    const reported = rows.map((p) => reporterTag(req.user.id, p.id));
    const { rows: rep } = await query('SELECT DISTINCT post_id FROM reports WHERE reporter_tag = ANY($1)', [reported]);
    for (const r of rep) iReported.add(r.post_id);
  }

  res.json(
    readableCups(rows, req.id).map(({ created_at, ...post }) => ({
      ...post,
      when: fuzzyTime(created_at),
      myReaction: mine.get(post.id) ?? null,
      iWitnessed: iSaw.has(post.id),
      reportedByMe: iReported.has(post.id),
    })),
  );
});

export default router;
