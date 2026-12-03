// Role-gated cup flows (WP 2.2). Every route starts with requirePerm() (backend/permissions.js), so
// the permission matrix decides, never the React buttons (ASVS-AC-01). requirePerm runs BEFORE input
// validation, so someone without the right gets 401/403 whatever they send.
//
//   Spiller    create a cup (brewing), see / edit (while brewing) / delete their own cups
//   everyone   react ☕ 🧊 🫖 (a Witness's reaction is marked witnessed) and report a served cup
//   Verifier   verdict steeped / weak on a served cup
//   Moderator  queue of brewing and reported cups; serve, drain, resolve reports; promote Sipper -> Witness
//
// Privacy:
// - "Own" is proven by recomputing authorTag(user, cup) and comparing it with the cup's stored tag
//   (ASVS-AC-02). No user id is ever stored on a cup or sent back in a response (CLAUDE.md rule 1).
// - Reports and reactions store HMAC tags, never who (rules 1 and 8).
// - Cup events in the log never carry an actor: who created, edited or deleted a cup would unmask
//   the poster (WP 2.6). Moderator and Verifier actions do carry the actor; they are not authorship.
//   Moderator and Verifier actions are also written to audit_log with audit() (WP 2.4); cup events
//   without an actor (created, edited, deleted, reported) never are.
// - Verifier and Moderator must pass TOTP before these routes once WP 3.1 lands.

import { Router } from 'express';
import { query } from '../db/connection.js';
import { validate } from '../validate.js';
import { createCup, editCup, idParams, noBody, noQuery, roleTarget, reaction, verdict } from '../schemas.js';
import { can, requirePerm } from '../permissions.js';
import { authorTag, encrypt, reactionTag, reporterTag, safeEqual } from '../crypto.js';
import { endAllSessions } from '../session.js';
import { logSafe, publicMessage } from '../log.js';
import { audit } from '../audit.js';
import { fuzzyTime, readableCups } from './feed.js';

const router = Router();

const notFound = (req, res) => res.status(404).json({ error: publicMessage(404), requestId: req.id });

// The cup id from the URL, or null if it isn't a valid id. Used inside requirePerm checks, which
// run before validate().
function cupId(req) {
  const parsed = idParams.safeParse(req.params);
  return parsed.success ? parsed.data.id : null;
}

// The cup's CURRENT status, read from the database (never from the request), for requirePerm().
async function statusOf(req) {
  const id = cupId(req);
  if (id === null) return undefined;
  const { rows } = await query('SELECT status FROM posts WHERE id = $1', [id]);
  return rows[0]?.status;
}

// Is this cup the logged-in user's? Recompute the tag and compare in constant time.
// Seed cups have no tag, so nobody owns them.
function owns(user, cup) {
  return Boolean(cup.author_tag) && safeEqual(authorTag(user.id, cup.id), cup.author_tag);
}

function notYours(req, res) {
  // Who the user is never goes in the log: only that an ownership check failed, and where (rule 6).
  logSafe('authz.denied', { requestId: req.id, method: req.method, route: req.path, status: 403, reason: 'not-owner' }, 'warn');
  return res.status(403).json({ error: publicMessage(403), requestId: req.id });
}

// ---------- Spiller: own cups ----------

router.post('/cups', requirePerm('cups:create'), validate({ query: noQuery, body: createCup }), async (req, res) => {
  // The author tag needs the cup's id, and the database trigger never lets a tag change after
  // insert, so we take the next id first and insert the cup with its tag in one go.
  const { rows: [{ id }] } = await query(`SELECT nextval(pg_get_serial_sequence('posts', 'id'))::int AS id`);
  await query('INSERT INTO posts (id, content_enc, author_tag) VALUES ($1, $2, $3)', [
    id,
    encrypt(req.valid.body.content),
    authorTag(req.user.id, id),
  ]);
  logSafe('cup.created', { requestId: req.id, target: `cup:${id}` }); // no actor, ever
  res.status(201).json({ id, status: 'brewing' });
});

// "My cups": every cup with a tag is checked against the user's own tag. The server never stores
// a list of whose cups are whose.
router.get('/cups/mine', requirePerm('cups:edit-own'), validate({ query: noQuery }), async (req, res) => {
  const { rows } = await query(
    'SELECT id, content_enc, status, verdict, author_tag, created_at FROM posts WHERE author_tag IS NOT NULL ORDER BY id DESC',
  );
  res.json(
    readableCups(rows.filter((cup) => owns(req.user, cup)), req.id)
      .map(({ author_tag, created_at, ...cup }) => ({ ...cup, when: fuzzyTime(created_at) })),
  );
});

// Edit only while brewing: requirePerm's status check refuses a served cup (moderation bypass, T-2).
router.put(
  '/cups/:id',
  requirePerm('cups:edit-own', { to: 'brewing', statusOf }),
  validate({ params: idParams, query: noQuery, body: editCup }),
  async (req, res) => {
    const { id } = req.valid.params;
    const { rows: [cup] } = await query('SELECT id, author_tag FROM posts WHERE id = $1', [id]);
    if (!cup) return notFound(req, res);
    if (!owns(req.user, cup)) return notYours(req, res);
    await query(`UPDATE posts SET content_enc = $2 WHERE id = $1 AND status = 'brewing'`, [id, encrypt(req.valid.body.content)]);
    logSafe('cup.edited', { requestId: req.id, target: `cup:${id}` });
    res.status(204).end();
  },
);

router.delete(
  '/cups/:id',
  requirePerm('cups:delete-own'),
  validate({ params: idParams, query: noQuery, body: noBody }),
  async (req, res) => {
    const { id } = req.valid.params;
    const { rows: [cup] } = await query('SELECT id, author_tag FROM posts WHERE id = $1', [id]);
    if (!cup) return notFound(req, res);
    if (!owns(req.user, cup)) return notYours(req, res);
    await query('DELETE FROM posts WHERE id = $1', [id]); // its reactions and reports go with it
    logSafe('cup.deleted', { requestId: req.id, target: `cup:${id}` });
    res.status(204).end();
  },
);

// ---------- Everyone: react and report (served cups only) ----------

async function isServed(id) {
  const { rows } = await query(`SELECT 1 FROM posts WHERE id = $1 AND status = 'served'`, [id]);
  return rows.length > 0;
}

// One reaction per user per cup. Same kind again = take it back; another kind = switch.
router.post(
  '/cups/:id/reactions',
  requirePerm('cups:react'),
  validate({ params: idParams, query: noQuery, body: reaction }),
  async (req, res) => {
    const { id } = req.valid.params;
    const { kind } = req.valid.body;
    if (!(await isServed(id))) return notFound(req, res);

    const tag = reactionTag(req.user.id, id);
    const add = (k) =>
      query(
        `INSERT INTO reactions (post_id, kind, count) VALUES ($1, $2, 1)
         ON CONFLICT (post_id, kind) DO UPDATE SET count = reactions.count + 1`,
        [id, k],
      );
    const remove = (k) => query('UPDATE reactions SET count = count - 1 WHERE post_id = $1 AND kind = $2 AND count > 0', [id, k]);

    const { rows: [old] } = await query('SELECT kind FROM reaction_marks WHERE reaction_tag = $1', [tag]);
    let myReaction = kind;
    if (!old) {
      const witnessed = can(req.user.role, 'reactions:witness');
      const { rows: added } = await query(
        `INSERT INTO reaction_marks (reaction_tag, post_id, kind, witnessed) VALUES ($1, $2, $3, $4)
         ON CONFLICT DO NOTHING RETURNING kind`,
        [tag, id, kind, witnessed],
      );
      if (added.length) await add(kind);
    } else if (old.kind === kind) {
      // Each count changes only if the mark really changed (RETURNING gave a row back), so a double
      // click can't count twice. (RETURNING, not rowCount: PGlite and pg report row counts differently.)
      const { rows: gone } = await query(
        'DELETE FROM reaction_marks WHERE reaction_tag = $1 AND kind = $2 RETURNING kind',
        [tag, kind],
      );
      if (gone.length) await remove(kind);
      myReaction = null;
    } else {
      const { rows: switched } = await query(
        'UPDATE reaction_marks SET kind = $3 WHERE reaction_tag = $1 AND kind = $2 RETURNING kind',
        [tag, old.kind, kind],
      );
      if (switched.length) await Promise.all([remove(old.kind), add(kind)]);
    }
    res.json({ myReaction });
  },
);

// Reporting twice does nothing new, and the reply is the same either way.
router.post(
  '/cups/:id/report',
  requirePerm('cups:report'),
  validate({ params: idParams, query: noQuery, body: noBody }),
  async (req, res) => {
    const { id } = req.valid.params;
    if (!(await isServed(id))) return notFound(req, res);
    await query('INSERT INTO reports (post_id, reporter_tag) VALUES ($1, $2) ON CONFLICT DO NOTHING', [
      id,
      reporterTag(req.user.id, id),
    ]);
    logSafe('cup.reported', { requestId: req.id, target: `cup:${id}` }); // no reporter (rule 8)
    res.status(204).end();
  },
);

// ---------- Verifier ----------

router.post(
  '/cups/:id/verdict',
  requirePerm('cups:verdict', { to: 'served', statusOf }),
  validate({ params: idParams, query: noQuery, body: verdict }),
  async (req, res) => {
    const { id } = req.valid.params;
    await query(`UPDATE posts SET verdict = $2 WHERE id = $1 AND status = 'served'`, [id, req.valid.body.verdict]);
    logSafe('cup.verdict', { requestId: req.id, actorId: req.user.id, target: `cup:${id}`, verdict: req.valid.body.verdict });
    await audit(req, `cup.verdict.${req.valid.body.verdict}`, `cup:${id}`);
    res.status(204).end();
  },
);

// ---------- Moderator ----------

// Brewing cups waiting for a decision, and served cups with open reports. No author, ever.
router.get('/queue', requirePerm('queue:read'), validate({ query: noQuery }), async (req, res) => {
  const { rows } = await query(`
    SELECT p.id, p.content_enc, p.status, p.verdict, p.created_at,
           count(r.id) FILTER (WHERE NOT r.resolved)::int AS open_reports
    FROM posts p
    LEFT JOIN reports r ON r.post_id = p.id
    WHERE p.status = 'brewing' OR (p.status = 'served' AND r.id IS NOT NULL AND NOT r.resolved)
    GROUP BY p.id
    ORDER BY p.status, p.id`);
  res.json(readableCups(rows, req.id).map(({ created_at, open_reports, ...cup }) => ({
    ...cup, openReports: open_reports, when: fuzzyTime(created_at),
  })));
});

// Serve (approve) or drain (hide). requirePerm checks the move against the cup's current status,
// and the database trigger posts_guard checks it again.
for (const [action, to] of [['serve', 'served'], ['drain', 'drained']]) {
  router.post(
    `/cups/:id/${action}`,
    requirePerm('cups:moderate', { to, statusOf }),
    validate({ params: idParams, query: noQuery, body: noBody }),
    async (req, res) => {
      const { id } = req.valid.params;
      await query('UPDATE posts SET status = $2 WHERE id = $1', [id, to]);
      // A drained cup is off the feed, so its open reports are dealt with.
      if (to === 'drained') await query('UPDATE reports SET resolved = true WHERE post_id = $1', [id]);
      logSafe(`cup.${action}`, { requestId: req.id, actorId: req.user.id, target: `cup:${id}` });
      await audit(req, `cup.${action}`, `cup:${id}`);
      res.status(204).end();
    },
  );
}

// "I looked at the reports and the cup stays."
router.post(
  '/cups/:id/reports/resolve',
  requirePerm('reports:resolve'),
  validate({ params: idParams, query: noQuery, body: noBody }),
  async (req, res) => {
    const { id } = req.valid.params;
    if ((await statusOf(req)) === undefined) return notFound(req, res);
    await query('UPDATE reports SET resolved = true WHERE post_id = $1 AND NOT resolved', [id]);
    logSafe('reports.resolved', { requestId: req.id, actorId: req.user.id, target: `cup:${id}` });
    await audit(req, 'reports.resolved', `cup:${id}`);
    res.status(204).end();
  },
);

// Promote a Sipper to Witness. requirePerm checks [current role, new role] against ROLE_CHANGES, so a
// Moderator can't use this to demote a Verifier or touch an Admin (threat E2).
function targetHandle(req) {
  const parsed = roleTarget.safeParse(req.body ?? {});
  return parsed.success ? parsed.data.handle : null;
}
async function roleOf(req) {
  const handle = req.valid?.body?.handle ?? targetHandle(req);
  if (!handle) return undefined;
  const { rows } = await query('SELECT role FROM users WHERE handle = $1 AND NOT disabled', [handle]);
  return rows[0]?.role;
}

router.post(
  '/users/promote-witness',
  requirePerm('users:promote-witness', { roleOf, newRoleOf: () => 'witness' }),
  validate({ query: noQuery, body: roleTarget }),
  async (req, res) => {
    const { rows: [user] } = await query(
      `UPDATE users SET role = 'witness' WHERE handle = $1 AND role = 'sipper' RETURNING id`,
      [req.valid.body.handle],
    );
    if (!user) return notFound(req, res);
    // A role change ends the user's sessions, so their next request starts a fresh one with the new
    // role (ASVS-SESS-01).
    await endAllSessions(user.id);
    logSafe('role.changed', { requestId: req.id, actorId: req.user.id, target: `user:${user.id}`, from: 'sipper', to: 'witness' });
    await audit(req, 'role.changed.witness', `user:${user.id}`);
    res.status(204).end();
  },
);

// Account actions take a known handle separately from the anonymous cup and report queue.
for (const [action, from, to] of [
  ['grant-posting', 'sipper', 'spiller'],
  ['revoke-posting', 'spiller', 'sipper'],
]) {
  router.post(
    `/users/${action}`,
    validate({ query: noQuery, body: roleTarget }),
    requirePerm(`users:${action}`, { roleOf, newRoleOf: () => to }),
    async (req, res) => {
      const { rows: [user] } = await query(
        `UPDATE users SET role = $3, session_version = session_version + 1
         WHERE handle = $1 AND role = $2 AND NOT disabled RETURNING id`,
        [req.valid.body.handle, from, to],
      );
      if (!user) return notFound(req, res);
      logSafe('role.changed', { requestId: req.id, actorId: req.user.id, target: `user:${user.id}`, from, to });
      await audit(req, `role.changed.${to}`, `user:${user.id}`);
      res.status(204).end();
    },
  );
}

export default router;
