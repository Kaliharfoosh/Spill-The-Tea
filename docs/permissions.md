# Permission matrix (WP 1.2)

Owner: Habiba. Code: `backend/permissions.js`. Test: `backend/permissions.test.js`.
Status: **draft, waiting for Mayan and Moaaz to sign off** (WP 1.2 "done when").

Controls: ASVS-AC-01 (checks run on the server), ASVS-AC-03 (deny by default, status changes and
verdicts checked against the database, never the request body), ASVS-LOG-01 (every refusal is logged).

## The matrix

✓ = allowed, – = refused, ✗ = no such permission exists for anyone.

| Capability | Permission name | Sipper | Spiller | Witness | Verifier | Moderator | Admin |
|---|---|:-:|:-:|:-:|:-:|:-:|:-:|
| View Campus Stats | `stats:read` | - | - | - | - | ✓ | ✓ |
| Read served cups | `cups:read` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| React to a cup, and mark it "I saw this" (not your own cup) | `cups:react` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Report a cup | `cups:report` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Publish a cup immediately | `cups:create` | – | ✓ | – | – | – | – |
| Edit own cup | `cups:edit-own` | – | ✓ | – | – | – | – |
| Delete own cup | `cups:delete-own` | – | ✓ | – | – | – | – |
| Witnessed (trusted) reaction | `reactions:witness` | – | – | ✓ | – | – | – |
| Verdict `steeped` / `weak` | `cups:verdict` | – | – | – | ✓ | – | – |
| See reported cups | `queue:read` | – | – | – | – | ✓ | – |
| Drain a published cup | `cups:moderate` | – | – | – | – | ✓ | – |
| Resolve reports | `reports:resolve` | – | – | – | – | ✓ | – |
| Promote Sipper → Witness | `users:promote-witness` | – | – | – | – | ✓ | ✓ |
| Grant posting access (Sipper → Spiller) | `users:grant-posting` | – | – | – | – | ✓ | – |
| Suspend posting access (Spiller → Sipper) | `users:revoke-posting` | – | – | – | – | ✓ | – |
| Manage users and roles | `users:manage` | – | – | – | – | – | ✓ |
| Read the audit log | `audit:read` | – | – | – | – | – | ✓ |
| Change settings | `settings:manage` | – | – | – | – | – | ✓ |
| Inspect raw (encrypted) data | `data:inspect` | – | – | – | – | – | ✓ |
| MFA required | `MFA_ROLES` | – | – | – | ✓ | ✓ | ✓ |
| **Unmask a poster** | none | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |

Someone who is not logged in gets **401** on every route that uses `requirePerm()`.

## Why each role differs from Sipper

Every role starts from the Sipper base (read, react, report) and adds **one** capability group.
No role is a superset of another, so taking over one account gives only that one extra power
(least privilege).

- **Sipper** reads served cups, reacts and reports. A Spiller becomes a Sipper when posting is suspended.
- **Spiller** is the default for new students and adds *writing*: create, edit and delete their own cups. "Own" is proven by the HMAC
  ownership tag, not a `user_id`, so the server can check "is this yours?" without being able to
  answer "whose is this?".
- **Witness** adds *trusted reactions*: a witnessed reaction counts as "I saw this happen". It is a
  separate permission so a Witness can't also post or moderate.
- **Verifier** adds *verdicts*: `steeped` or `weak` on published cups. MFA required.
- **Moderator** sees reported cups, can drain a published cup, resolves reports, and can suspend posting
  from the feed or reports using the displayed pseudonym. Reports appear as anonymous counts on each
  cup. Moderators can also restore posting access or promote a Sipper to Witness. MFA required.
- **Admin** adds *running the site*: manages users and roles, reads the audit log, changes settings
  and inspects raw rows to prove they are encrypted. Admin does **not** get the reports queue or
  verdicts: running the site and judging content are kept apart. MFA required.

## Status changes

`requirePerm(perm, { to, statusOf })` also checks the change against the cup's **current status,
read from the database**. A status or verdict sent in a request body is never trusted.

| Permission | Allowed `from → to` |
|---|---|
| `cups:moderate` | `served → drained` |
| `cups:verdict` | `served → served` (a verdict never changes the status; only served cups get one) |
| `cups:edit-own` | `brewing → brewing` for legacy private drafts. Published text stays fixed for report review. |

Everything else is refused with 403, so a drained cup can never be served again, and new text can't go
live without a Moderator seeing it (threat T-2). WP 1.10 adds the same rule as a database trigger, so
it holds even for SQL run by hand.

## Role changes

`requirePerm(perm, { roleOf, newRoleOf })` checks a role change against the target's **current role,
read from the database**, and the requested role from the validated body.

| Permission | Allowed `current → new` |
|---|---|
| `users:promote-witness` (Moderator, Admin) | `sipper → witness` only |
| `users:revoke-posting` (Moderator) | `spiller → sipper` only |
| `users:manage` (Admin) | any student role → any other student role |

- Without the "current role" check, "promote to Witness" aimed at a Verifier or Moderator would demote
  them (threat E2). `users:promote-witness` refuses to start without `roleOf` and `newRoleOf`.
- **Nobody becomes or stops being Admin through the app.** The one Admin is seeded with a password;
  students sign in with Google, and the database's `one_way_to_sign_in` constraint refuses to turn one
  into the other. `ROLE_CHANGES` never mentions `admin`.
- `users:manage` also covers disabling an account, which isn't a role change, so routes opt in to the
  role check by passing `roleOf` and `newRoleOf`.
- Step-up TOTP before a role change comes with WP 3.5.

## Admin routes (WP 2.4)

All in `backend/routes/admin.js`, with the paths listed in `scripts/attack-routes.js`.

| Route | Permission | Notes |
|---|---|---|
| `GET /api/admin/users` | `users:manage` | Handle, role, MFA on/off, disabled, sign-in type. No email, Google id, birth year or stats answers. |
| `POST /api/users/:id/role` `{ role }` | `users:manage` + role check | Student roles only (table above). Ends the user's sessions. |
| `POST /api/admin/users/:id/disable` | `users:manage` | Never an Admin. Ends the user's sessions; a disabled account can't start a new one. |
| `GET /api/admin/audit?action=&before=&limit=` | `audit:read` | Newest first. `action` is an exact action or a family (`role.changed`, `cup.verdict`). |
| `POST /api/admin/users/:id/mfa-reset` | `users:manage` | Runbook (WP 5.2). Clears a student's MFA secret and signs them out; never an Admin. |
| `POST /api/admin/users/:id/revoke-sessions` | `users:manage` | Runbook (WP 5.2). Signs one account out everywhere, an Admin included. |
| `POST /api/admin/roles/:role/revoke-sessions` | `users:manage` | Runbook (WP 5.2). Signs out everyone with a role; replies with a count only. |

Every role change, disable, serve, drain, verdict and resolved report is also written to `audit_log`
by `audit()` in `backend/audit.js`, with the Admin, Moderator or Verifier as the actor. Creating,
editing, deleting and reporting a cup are never written there: their actor would unmask the writer or
the reporter.

## Deny by default

- An unknown role or an unknown permission name always means "no" (403), never an error that skips
  the check.
- Role names like `__proto__` or `constructor` can't sneak in through inherited JavaScript properties.
- The matrix is frozen at start-up, so no code can add permissions while the app runs.
- A refusal is logged as `authz.denied` with the route, permission, role and reason, never with who the
  user is. The client sees only `{ error, requestId }`.

## Still open

- **`flagged` state**: not modelled until the team decides (separate flag or fourth status).
- **How someone becomes a Spiller**: the plan recommends an Admin grants it (`users:manage`).
- **MFA** (WP 3.1, done): `requirePerm()` refuses the extra powers of `MFA_ROLES` unless the session
  passed the TOTP step (`req.user.mfaPassed === true`); their Sipper base stays open so they can set MFA
  up. Details in `docs/mfa.md`.
- **Wiring**: no route uses `requirePerm()` yet because there is no login yet (WP 2.1). The public
  feed stays open until then; WP 2.2 puts `requirePerm()` on every route.
