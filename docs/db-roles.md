# Database roles on Neon (WP 1.10)

Owner: Habiba. Schema side: the grants block at the end of `SCHEMA` in `backend/db/schema.js`.
Tests: the "restricted app role" test in `backend/db/schema.test.js` (PGlite).

> **Current state (5 Dec 2026): not in place.** The `spill_app` role was never created on Neon, and the
> team decided not to set it up. The live app connects as the **owner** through the Neon integration's
> `DATABASE_URL`, so the grant limits below are not in force there; only the triggers are, and an owner
> can switch those off. What still holds: the append-only triggers stop accidental changes, and since
> schema v12 any change to `audit_log` is **detected** by the hash chain and the signed checkpoints in git
> (`npm run verify-artifacts`, `docs/pq-signatures-plan.md` section 6, runbook scenario G). Signed role
> grants (v11) likewise stop a hand-edited role from giving powers once `PQ_ENFORCE=enforce`. The steps
> below stay as the way to close the gap later; the tests still prove the grants work on PGlite.

## Why two roles

The live app should not be able to do more to the database than it needs. If someone finds a bug that
lets them run their own SQL through the app, a restricted role still stops them from dropping tables,
switching off the moderation and audit triggers, or rewriting the audit log.

| Role | Used by | Can |
|---|---|---|
| Owner (Neon's default, e.g. `neondb_owner`) | `npm run db:reset` only, run by a team member | Everything: create, drop, alter, grant |
| `spill_app` | The live app on Vercel (`DATABASE_URL`) | Read and write app tables. **No** UPDATE, DELETE or TRUNCATE on `audit_log` or `role_grants` (v11), no writes to `schema_version`, no CREATE, DROP or ALTER (it doesn't own anything) |

The app builds tables only in an empty database (`checkSchemaVersion()` returns `true`). Once a schema
is in place it never runs `CREATE`, so `spill_app` is enough to run the site.

Controls: 04 stack profile (API and database layers), spec 1.3 AC-03, spec 5.1, ASVS-LOG-02.

## One-time setup

Do this right after the schema v3 PR is merged. Never paste a password or connection string into
chat, a commit, a PR or a screenshot.

1. **Create the role.** Neon console → your project → **Roles** → **New role** → name `spill_app`.
   Neon generates the password and shows it once.
2. **Rebuild with the owner role.** In your local `.env`, set `DATABASE_URL` to the **owner**
   connection string and run:
   ```
   npm run db:reset -- --yes
   ```
   The rebuild finds `spill_app` and gives it its grants (the `DO $$ … $$` block in `SCHEMA`). Then
   remove the owner string from `.env` again.
3. **Point the live app at `spill_app`.** Neon console → **Connect** → choose role `spill_app` →
   copy the connection string. Vercel → Settings → Environment Variables → `DATABASE_URL` for
   **Production** → paste it, mark it **Sensitive**, save, then redeploy.
   If the Vercel–Neon integration manages `DATABASE_URL`, it uses the owner role: override it, and
   check after any change to the integration that the value still names `spill_app`.
4. **Check it.** Neon SQL editor, connected as `spill_app`:
   ```sql
   DELETE FROM audit_log;                         -- expect: permission denied
   UPDATE posts SET status = 'served'
     WHERE status = 'drained';                    -- expect: a cup cannot go from drained to served
   ```
   Then open the live site: the feed should load.

## Every later schema change

Run `npm run db:reset -- --yes` with the **owner** string (only while Neon holds demo data). The rebuild
re-applies `spill_app`'s grants, because new tables don't inherit grants from old ones.

Once real students have signed up, resets stop and schema changes become written migrations, run as the
owner. Each migration must end with the same grants block.

## What this does not cover

- The owner connection string lives only on the machine of whoever runs resets, never in Vercel.
- Anyone with the owner role or Neon console access can still do anything. That is the team, and it
  is recorded in the threat model's residual risks (T5, insider with env access).
