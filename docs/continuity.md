# Backup, restore & rollback drill (WP 5.3)

**Owner: Mayan.** Proves that the two recovery tools the runbook relies on (docs/runbook.md, RTO and RPO)
really work for our project, and how long they take:

- **Neon:** get the database back as it was at an earlier moment, into a separate branch, and check the
  data is there and our keys can read it.
- **Vercel:** roll the live site back to the previous deployment, then undo the rollback.

**Done when:** both have actually been run and timed, with screenshots, and the results table at the bottom
is filled in. About 30–40 minutes for both.

---

## Safety rules for the drill

1. **The live database is never changed by the drill.** We restore into a **new branch**, never onto the
   production branch. Do **not** press **Restore** on the production branch's Backup & Restore page: that
   rewrites the live data (that button is for a real incident, runbook section 3).
2. **No merges to `main` during the Vercel part.** Tell the team before you start.
3. **Never screenshot or paste** a connection string, a key or a password. Crop them out.
4. Delete the drill branch at the end. Free-plan projects have few branches.

## What you need

- Access to the team's **Neon** project and **Vercel** project (ask Habiba to invite you if you can't see them).
- On your laptop, a file **`.env.drill`** in the project's top folder (git ignores every `.env.*` file):
  ```
  DATA_KEY=<the LIVE data key, from the team's password manager entry>
  PEPPER=<the LIVE pepper, from the same entry>
  CHECK_DATABASE_URL=<filled in during the drill>
  ```
  The keys are the live ones so the check can prove the restored data is readable. Without them the
  counts still work, but every encrypted value shows as unreadable. Delete `.env.drill` after the drill.
- A stopwatch (your phone) and the results table below.

The read-only checker used below: `scripts/check-restore.js`. It only reads (Postgres itself refuses any
write in its transaction), never prints decrypted data, and answers "is this cup there?" with yes/no.

---

## Part A: Neon restore into a branch (target: under 15 minutes)

**A1. Snapshot of the live data, before.** Neon Console → our project → **Connect** → branch
`production` (the main branch) → copy the connection string into `.env.drill` as `CHECK_DATABASE_URL`. Then:
```
node --env-file=.env.drill scripts/check-restore.js
```
Save the output as "before" (it has no secrets: counts, the schema version, the newest audit entry).

**A2. Pick the restore point.** Write down the exact time now, e.g. `20:15:00`, as **T_restore**. Wait one minute.

**A3. Make a change after it.** On the live site, as any account that can post, publish a cup with the text
`Drill marker <today's date>` (e.g. `Drill marker 4 Dec`). The restored copy must **not** have it, because
it was posted after T_restore. **Start the stopwatch now.**

**A4. Restore into a branch.** Neon Console → **Branches** → **New branch**:
- Parent: `production`
- Choose to include data **up to a point in time** (the "Past data" / time option) and enter **T_restore**
- Name: `drill-restore-<date>`, e.g. `drill-restore-4dec`
- Create. **Stopwatch: split time "branch ready".**

(If the Console looks different: the same thing is on the branch's **Backup & Restore** page as "create a
branch from a point in time". Never the plain **Restore** button on `production`.)

**A5. Check the restored copy.** **Connect** → choose the new branch → copy its connection string over
`CHECK_DATABASE_URL` in `.env.drill`. Then:
```
node --env-file=.env.drill scripts/check-restore.js --find "Drill marker 4 Dec"
```
Expected:
- the same schema version and roughly the same counts as "before";
- `Cup with that exact text: no, not present` (the copy is from before the marker);
- `OK: every encrypted value is readable.`

**Stopwatch: stop. This is the restore time.** Screenshot the output.

**A6. Prove the marker is in production.** Put the production connection string back and run the same
command: it must say `YES, present`. That shows the restore really went back in time.

**A7. Tidy up.** Neon → **Branches** → `drill-restore-…` → **Delete**. On the live site, delete the marker
cup (as its writer) or hide it (as a Moderator). Clear `CHECK_DATABASE_URL` from `.env.drill`.

---

## Part B: Vercel rollback and undo (target: under 5 minutes)

**B1. Is it safe to roll back?** Vercel → our project → **Deployments**. Note the commit of the current
production deployment and of the one before it. On your laptop:
```
git show <current-commit>:backend/db/schema.js | findstr SCHEMA_VERSION
git show <previous-commit>:backend/db/schema.js | findstr SCHEMA_VERSION
```
(`grep` instead of `findstr` on Mac/Linux.) **Only continue if both show the same number.** Older code
refuses a database built by newer code, so rolling back across a schema change would take the site down.
On the Hobby plan Vercel can only roll back to the deployment immediately before the current one.

**B2. Roll back.** Project **Overview** → **Production Deployment** tile → **Instant Rollback** → select the
previous deployment → confirm. **Start the stopwatch when you confirm.**

**B3. Check the site.** Open `https://spill-the-tea-jet.vercel.app` (Ctrl+F5) and
`https://spill-the-tea-jet.vercel.app/api/health`: the feed loads and health says `"ok":true`.
In Deployments, the previous deployment is now marked as the current one. **Stopwatch: split "rolled back".**
Screenshot the Deployments page.

**B4. Undo the rollback.** On the rollback banner click **Undo Rollback** (or promote the newest deployment
back to production). This matters: while rolled back, Vercel stops putting new merges live.
**Stopwatch: stop "restored".** Check the site again and screenshot.

---

## Evidence (save in `evidence/`)

- `5.3-check-before.png`, `5.3-check-restored.png`, `5.3-check-marker-in-production.png`: the checker output
- `5.3-neon-branch.png`: the new branch in Neon (connection string cropped out)
- `5.3-vercel-rolled-back.png`, `5.3-vercel-undone.png`: the Deployments page
- The filled results table below

## Results

| Step | Date / start time | Time taken | Result | Notes |
|---|---|---|---|---|
| A: restore into branch, branch ready | | | | |
| A: check passed (counts, no marker, all readable) | | | | |
| B: rollback live | | | | |
| B: undo rollback | | | | |

**RPO seen:** the restored copy had everything up to T_restore and nothing after it (marker absent). Our
Neon history window: ______ hours (Neon → Settings → History).
**RTO check:** restore + rollback took ____ minutes in total, inside the runbook's 1-hour RTO? yes / no.
**What went wrong or surprised us:**

**For report section 4 (Mayan, ~150 words):** what was run, the times above, and what they mean for the RTO
and RPO in docs/runbook.md.
