// Audit log (WP 2.4). The proposal says Admin can view audit logs. STRIDE "R" (repudiation): an Admin,
// Moderator or Verifier can't later deny what they did, because it is recorded here, and since WP 1.10
// the audit_log table is append-only (a database trigger refuses UPDATE and DELETE). Since v12 each row
// is also hash-chained to the one before it and covered by dual-signed checkpoints, so tampering by
// someone who can bypass the trigger is detected too (backend/auditChain.js, PQ-ACIL Milestone C).
//
//   audit(req, action, target)                          record what the logged-in user just did
//   logAudit({ actorId, action, target, requestId })    the same, with every field given
//   listAudit({ action, beforeId, limit })              rows for the Admin audit page, newest first
//   isAuditFilter(text)                                 is this a valid filter for listAudit?
//
// Action names are the same as the logSafe() events in Habiba's routes (cup.serve, cup.drain,
// cup.verdict, reports.resolved, role.changed), so the server log and the audit log line up. Where the
// log event has a detail (the verdict, the new role), it is the last part of the action name, because
// audit_log has no detail column: "cup.verdict.steeped", "role.changed.witness".
// Habiba's WP 2.6 adds more events (logins, 403s, validation anomalies, exports) to the list below.
//
// Privacy (CLAUDE.md rules 1, 6, 8). The log records only WHO ACTED (an Admin, Moderator or Verifier),
// WHAT they did, and to WHICH user or cup. Never who wrote a cup, who reported it, codes, passwords or
// decrypted data. To make that impossible rather than just discouraged:
//   - actions come from a fixed list, and each has one kind of target (a user or a cup);
//   - there is no free-text field, so nothing private can be slipped in;
//   - creating, editing, deleting and reporting a cup are NOT on the list: their actor would be the
//     cup's writer or reporter. For the cup events that are listed, the actor is the Moderator or
//     Verifier who acted (the app doesn't even know the writer: cups only carry an HMAC tag).
import { query, transaction } from './db/connection.js';
import { insertChained } from './auditChain.js';
import { ROLES } from './permissions.js';

const STUDENT_ROLES = ROLES.filter((role) => role !== 'admin'); // nobody is ever made Admin in the app

// Every action that may be recorded, and what its target must be.
export const AUDIT_ACTIONS = Object.freeze({
  // Moderator
  'cup.serve': 'cup', // brewing -> served
  'cup.drain': 'cup', // -> drained
  'reports.resolved': 'cup', // reports looked at, the cup stays
  // Verifier
  'cup.verdict.steeped': 'cup',
  'cup.verdict.weak': 'cup',
  // Moderator (promote to Witness) and Admin (any student role)
  ...Object.fromEntries(STUDENT_ROLES.map((role) => [`role.changed.${role}`, 'user'])),
  // Admin
  'user.disabled': 'user',
  // Runbook tools (WP 5.2)
  'mfa.reset': 'user', // secret cleared, must enrol again; also signs the user out
  'sessions.revoked': 'user', // one user signed out everywhere
  'sessions.revoked.role': 'role', // everyone with a role signed out
});

// Honeytoken alarms (backend/honeytokens.js, Moaaz). Kept apart from AUDIT_ACTIONS on purpose:
// logAudit() insists on a logged-in actor, but whoever trips a honeytoken is usually an attacker with
// no account at all. Only logTrap() below can write these, and only these.
export const TRAP_ACTIONS = Object.freeze({
  'honeytoken.admin-login': 'user', // someone tried to log in as the fake Admin
  'honeytoken.cup': 'cup', // someone asked for the fake cup by its id
});

// Filters for the audit page: one exact action, or a family such as "role.changed" or "cup.verdict"
// (every shorter prefix of an action, so "cup" also works).
const FILTERS = new Set(
  [...Object.keys(AUDIT_ACTIONS), ...Object.keys(TRAP_ACTIONS)].flatMap((action) => {
    const parts = action.split('.');
    return parts.map((_, i) => parts.slice(0, i + 1).join('.'));
  }),
);

export function isAuditFilter(text) {
  return typeof text === 'string' && FILTERS.has(text);
}

const isId = (value) => Number.isSafeInteger(value) && value > 0;
// A target is a user or a cup by id, or (for role-wide actions) a role by name.
const TARGET = new RegExp(`^(?:(user|cup):([1-9][0-9]*)|(role):(${ROLES.join('|')}))$`);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/; // randomUUID() from log.js

// Throws on anything that isn't on the list. A wrong call is a bug in our code, and failing loudly in
// tests is better than quietly writing a row that could hold private data.
// `db` is only passed by tests; the app uses the normal connection. It needs query() and transaction().
export async function logAudit({ actorId, action, target, requestId = null } = {}, db = { query, transaction }) {
  if (!isId(actorId)) throw new TypeError('logAudit: actorId must be the id of the user who acted');
  const kind = Object.hasOwn(AUDIT_ACTIONS, action) ? AUDIT_ACTIONS[action] : null;
  if (!kind) throw new TypeError(`logAudit: "${String(action).slice(0, 40)}" is not an audit action`);
  const match = typeof target === 'string' ? TARGET.exec(target) : null;
  if (!match || (match[2] && !Number.isSafeInteger(Number(match[2])))) {
    throw new TypeError('logAudit: target must look like "user:12", "cup:7" or "role:moderator"');
  }
  if ((match[1] ?? match[3]) !== kind) throw new TypeError(`logAudit: ${action} needs a ${kind} target`);
  if (requestId !== null && (typeof requestId !== 'string' || !UUID.test(requestId))) {
    throw new TypeError('logAudit: requestId must be the request ID from log.js');
  }

  // One transaction: lock, read the previous hash, insert with $1 placeholders (never string building).
  return insertChained(db, { actorId, action, target, requestId });
}

// A honeytoken alarm. The actor is the account that was signed in when it tripped, or null when nobody
// was (the usual case). Same fixed list and target check as logAudit, so nothing private fits in.
export async function logTrap({ action, target, actorId = null, requestId = null } = {}, db = { query, transaction }) {
  if (actorId !== null && !isId(actorId)) throw new TypeError('logTrap: actorId must be a user id or null');
  const kind = Object.hasOwn(TRAP_ACTIONS, action) ? TRAP_ACTIONS[action] : null;
  if (!kind) throw new TypeError(`logTrap: "${String(action).slice(0, 40)}" is not a honeytoken action`);
  const match = typeof target === 'string' ? TARGET.exec(target) : null;
  if (!match || match[1] !== kind) throw new TypeError(`logTrap: ${action} needs a ${kind} target`);
  if (requestId !== null && (typeof requestId !== 'string' || !UUID.test(requestId))) {
    throw new TypeError('logTrap: requestId must be the request ID from log.js');
  }
  return insertChained(db, { actorId, action, target, requestId });
}

// What routes call, right after the action succeeded: the actor is the logged-in user and the request
// ID links the row to the server log line. Called AFTER the change, so a refused or failed action
// never leaves a row saying it happened.
export function audit(req, action, target) {
  return logAudit({ actorId: req.user?.id, action, target, requestId: req.id ?? null });
}

// For the Admin audit page. Newest first, a page at a time: pass the smallest id you got as beforeId
// for the next page. The handles of the actor and of a target user are added so the page is readable;
// for cup targets there is nothing to add, because no cup is linked to a person.
export async function listAudit({ action = null, beforeId = null, limit = 50 } = {}, db = { query }) {
  if (action !== null && !isAuditFilter(action)) throw new TypeError('listAudit: unknown action filter');
  if (beforeId !== null && !isId(beforeId)) throw new TypeError('listAudit: beforeId must be a positive id');
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 200) throw new TypeError('listAudit: limit must be 1 to 200');

  // The filter matches an exact action ("cup.drain") or a family ("role.changed" matches
  // "role.changed.witness"). It was checked against the list above, so it can't hold LIKE wildcards.
  const { rows } = await db.query(
    `SELECT a.id, a.at, a.actor_id, actor.handle AS actor_handle, a.action, a.target,
            target_user.handle AS target_handle, a.request_id
       FROM audit_log a
       LEFT JOIN users actor ON actor.id = a.actor_id
       LEFT JOIN users target_user ON a.target = 'user:' || target_user.id
      WHERE ($1::text IS NULL OR a.action = $1 OR a.action LIKE $1 || '.%')
        AND ($2::bigint IS NULL OR a.id < $2)
      ORDER BY a.id DESC
      LIMIT $3`,
    [action, beforeId, limit],
  );
  return rows;
}
