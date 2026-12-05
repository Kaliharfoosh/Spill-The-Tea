# Spill The Tea: Incident Runbook

**WP 5.1 · Owner: Moaaz.** Every step names a real button, page or command in our app. The Admin tools come
from WP 5.2 (Mayan): `backend/routes/admin.js`, the **Admin** tab, `scripts/rotate-data-key.js` and
`docs/key-rotation.md`. Sections C, D and E are Habiba's (WP 5.5).

This is what we do in the **first hour** after something goes wrong. Follow the steps in order and write
down the time of each one.

---

## 1. Roles during an incident

| Role | Does | Doesn't |
|------|------|---------|
| **Incident lead** | Confirms the incident, assigns roles, keeps the clock and the incident log, decides when it's over | Fix things themselves |
| **Fixer** | Runs the containment and fix steps, says out loud what they ran | Talk to anyone outside the team |
| **Comms** | Tells the people who need to know, drafts the breach notification if one is needed | Change the system |

Drill assignments (WP 5.4): **Scenario A:** Moaaz leads, Mayan fixes, Habiba does comms.
**Scenario B:** Mayan leads, Habiba fixes, Moaaz does comms.

The incident log is a new file `docs/incidents/YYYY-MM-DD-<name>.md`, started by the lead at T+0. One line
per action: time, who, what, result. It must never contain a password, a code, a key, decrypted data, or
anyone's identity as a poster or reporter.

---

## 2. First-hour timeline

| Time | Stage | What happens |
|------|-------|--------------|
| T+0–10 | **Confirm and assign** | Lead confirms it's real (not a test or a misread), opens the incident log, assigns fixer and comms, picks the scenario below |
| T+10–25 | **Contain** | Stop the damage spreading: roll back, sign people out, reset MFA. Containment comes before root cause |
| T+25–45 | **Fix and verify** | Fix the cause, prove it's fixed with the attack suite and the audit log |
| T+45–60 | **Communicate and record** | Decide whether it's a personal-data breach (section 6), notify if so, write the post-incident review |

**Recovery time objective (RTO): 1 hour.** The app is back to safe, normal service within an hour.

**Recovery point objective (RPO):** Neon can restore the database to any moment inside its history
window (6 hours on the Free plan): Neon Console → our project → **Backup & Restore**. Data older than the
window can't be restored, so for anything older we lose changes. A restore also brings back rows we
deleted on purpose (for example an erased "About you"), so after a restore re-run any erasures made since
that moment.

---

## 3. Scenario A: a role is misconfigured

*A role can do something the permission matrix (`docs/permissions.md`) says it can't. Example: a deploy
gives Sipper `cups:moderate`.*

### Detect
- The attack suite fails: in CI on a PR (`backend/rbac.test.js`), or against the site
  (`npm run attack -- https://spill-the-tea-jet.vercel.app`), **or**
- **Admin** tab → **Audit log** shows an action by someone whose role shouldn't allow it (for example
  **Show: Cups drained** has an actor who isn't a Moderator), **or**
- a teammate or user reports it.

> **Account actions ask for an authenticator code** (step-up): Sign out, Sign out a whole role, Disable,
> Reset MFA and role changes. After one code, keep "Don't ask again for 5 minutes" ticked and the next
> actions in the following 5 minutes go straight through (the **Verified** chip in the top bar shows the
> time left). Press **Lock** on the chip when you finish. A refused code changes nothing; each code works
> once, so wait for the next one on the phone.

### Contain (T+10–25)
1. **Roll back the deploy.** Vercel → project → **Deployments** → the last good deployment → **⋯ → Instant
   Rollback**. Takes seconds, needs no new build. Write the bad deployment's commit hash in the log.
2. **Sign out the whole role.** **Admin** tab → **Sign out a whole role** → choose the role → **Sign
   everyone out** → confirm → enter a fresh authenticator code. Everyone with that role must log in again and gets the rolled-back
   permissions (`POST /api/admin/roles/:role/revoke-sessions` bumps `session_version`). The page shows how
   many accounts were signed out; write the number in the log.
3. If the bad permission let someone change roles (`users:manage` or a Moderator's posting controls),
   **Audit log → Show: Role changes** from the bad deploy's time, and **Sign out** each target account
   (Accounts table → **Incident tools → Sign out**).

### Fix and verify (T+25–45)
1. On a branch, revert the bad change: `git revert <commit>` for the commit that changed
   `backend/permissions.js`, then open a PR.
2. Add a test to `backend/permissions.test.js` that would have caught it, so this exact mistake can't come
   back.
3. CI must be green (tests + gitleaks). Merge, then check the production deploy shows **Ready**.
4. Run the attack suite against the live site with a session for each role (section 8). All PASS = fixed.

### Review what happened while the role was over-privileged
1. **Audit log**, from the bad deploy's time until the rollback, one filter at a time: **Cups drained**,
   **Reports resolved**, **Role changes**, **Accounts disabled**.
2. Undo anything that shouldn't have happened: reverse role changes from the Accounts table, and record
   cups drained or reports resolved without real authority.
3. Cup create, edit and delete events carry no actor by design (rule A1), so the log shows **what** was
   done to a cup but never **who posted** it. That is expected, not a gap.
4. If the role reached `data:inspect`, the exposure was ciphertext, shortened tags and hashes only
   (`backend/inspect.js`), with the keys never in the page. Record it for the breach decision in
   section 6.

---

## 4. Scenario B: an MFA secret has leaked

*Someone's TOTP secret may be known to an attacker (a screenshot of the QR code was shared, a phone was
lost). Matters most for Moderator and Admin, the two roles that need MFA.*

### Detect
- The user reports it, **or**
- **Audit log** shows privileged actions the user didn't make (filter by action and read the **Who**
  column), **or**
- the server log on Vercel shows a run of `auth.mfa` failures and `ratelimit.blocked` with
  `"scope":"mfa"` (5 wrong codes in a row, then 429).

### Contain (T+10–25): a Moderator
1. **Sign them out everywhere.** **Admin** tab → Accounts → their row → **Incident tools → Sign out** →
   confirm → enter a fresh authenticator code. Any attacker session ends now.
2. **Reset their MFA.** Same row → **Reset MFA** → confirm and enter a fresh authenticator code. This deletes the secret (and any recovery
   codes), ends their sessions, and writes **mfa.reset** to the audit log. Until they scan a new QR code
   they keep only the Sipper base: no moderation, no reports queue, no stats. A reset also uses up their MFA skips, so
   at the next sign-in there is no "Skip for now": they must set up the new authenticator to get in.
3. If their Google account may be compromised too, **Disable** the account (Accounts table, fresh code
   again) until they
   have secured it with Google. Students have no password with us.

### Contain (T+10–25): an Admin
**Reset MFA** is refused for Admins on purpose: one Admin must never switch off another's MFA. Instead:
1. Another Admin (or the same one from a safe device) uses **Sign out** on the Admin's row. This works for
   Admins, including yourself.
2. The Admin changes their password: **Account** tab → change password (`POST /api/auth/password`). That
   also signs out every other session.
3. The **database owner** resets the Admin's MFA in Neon Console → **SQL Editor**, with the owner role
   (not `spill_app`):
   ```sql
   UPDATE users SET mfa_enabled = false, totp_secret_enc = NULL, last_totp_step = NULL,
                    session_version = session_version + 1
   WHERE role = 'admin' AND handle = '<admin handle>';
   ```
   This step can't write to the audit log (no logged-in actor), so record it in the incident log with the
   time and who ran it.
4. At the next login the Admin is asked to set up MFA again with a new QR code.

### Fix and verify (T+25–45)
1. The user scans the **new** QR code. A code from the old secret must now fail: try one and confirm it's
   refused.
2. **Audit log → Show: MFA resets** and **Sessions revoked** confirm the containment steps are recorded.
3. **Audit log**, from the suspected leak time until now: check every privileged action by that account
   (drains, report resolutions, posting grants and suspensions, role changes) and undo any the user didn't make.

### When to go further
If there's any sign that `DATA_KEY` itself leaked (not just one user's secret), switch to **Scenario C**:
a stolen `DATA_KEY` would expose every TOTP secret, email and cup at once. The rotation steps are in
`docs/key-rotation.md` (`scripts/rotate-data-key.js`).

---

## 5. Scenarios C to H (C–G Habiba, WP 5.5; H Moaaz)

- **C: suspected key exposure** (`DATA_KEY` or `PEPPER`): rotate `DATA_KEY` with
  `docs/key-rotation.md`, then **Sign out a whole role** once per role, review the audit log, breach
  check. Explains why `PEPPER` isn't rotated.
- **D: k turned out too low**: stop exports, raise k, re-run `analytics/k_anonymity.py`, reload with
  `npm run load-stats`, delete the old export.
- **E: site under a flood attack**: Vercel and Neon usage graphs, Attack Challenge Mode, Firewall rule.

*(Habiba fills these in; they use the same timeline, roles and section 6.)*

### Scenario F: signed role grants (PQ-ACIL, Habiba)

Applies once `PQ_ENFORCE` is `monitor` or `enforce` (see `docs/pq-signatures-plan.md` section 5).
Three ways it starts, same timeline as section 2:

| Signal | Likely cause |
|---|---|
| Vercel log `pq.grant.invalid` for an account that should be a Moderator/Admin, or `npm run pq-bootstrap -- --env <env> --dry-run` prints `SKIPPED` | Someone changed `users.role` in the database without an Admin (tampering), or a key was rotated |
| A signing private key (`PQ_MLDSA_PRIVATE_KEY` / `PQ_SLHDSA_PRIVATE_KEY`) seen in a log, chat, commit or screenshot | Key leak |
| Every Moderator and the Admin suddenly act as Sippers | Wrong keys or trust file deployed (lockout) |

**Tampering (T+10–25).** With `enforce`, the account already has only Sipper powers, so the risk is
contained. Do **not** run `pq-bootstrap --resign`: it would sign the attacker's role. An Admin sets the
account back to its correct role on the Admin page (this signs a fresh grant), then **Sign out a whole
role** for `moderator`. Treat the database as exposed: reset the password of the role in `DATABASE_URL`
in Neon (the owner role: `spill_app` was not set up, `docs/db-roles.md`) and update `DATABASE_URL` in
Vercel, then run scenario G's check (`verify-artifacts`) and scenario A's review of what was done meanwhile.

**One signing key leaked (T+10–25).** One key alone can't forge a grant (both families must verify,
`npm run pq-poc` rows PQ-09/PQ-10), so there is time to do it properly:
1. `npm run pq-keys -- <env>` for a new pair; put the two printed lines into Vercel for that environment only.
2. `npm run pq-keys -- <env> --revoke <old keyId>` for **both** old keys (a pair is replaced together).
3. Commit `keys/pq-public.<env>.json`, deploy, then `npm run pq-bootstrap -- --env <env> --dry-run`:
   every account shows as `SKIPPED` (old key revoked). Check the list is exactly the real staff, then
   run it with `--resign --yes`.
If **both** keys leaked, do the same and also treat it as tampering: review every role change since the leak.

**Lockout (T+0–10).** Set `PQ_ENFORCE=monitor` in Vercel and redeploy: powers come back at once and
failures are only logged. Then find the cause (`pq.grant.invalid` reason in the log: wrong key,
missing `keys/` file, env mismatch), fix it, re-run the bootstrap dry run, and switch back to `enforce`.

### Scenario G: the audit log was changed (PQ-ACIL Milestone C, Habiba)

Why it can happen: the app connects as the database owner, so anyone holding `DATABASE_URL` can switch
off the append-only trigger and rewrite `audit_log`. Signed checkpoints in git make that visible.

**Routine (not an incident).** Daily, and before every demo or report screenshot:
`npm run audit-checkpoint -- --env production`, then commit `audit-checkpoints/production-<n>.json`
on your branch and open a PR. Rows newer than the last checkpoint are protected only by the chain.

**Detect (T+0–10).** `npm run verify-artifacts -- --env production` prints `TAMPERING DETECTED` and exits
with code 4. Each line names a row id or checkpoint and why (row edited, row removed/added/moved, count
or Merkle root differs, signature not trusted). Run it at the start of scenarios A, B and F too.

**Contain (T+10–25).**
1. Do **not** run `audit-checkpoint` (it refuses a broken chain anyway) and do not "fix" rows.
2. Reset the database password in Neon and update `DATABASE_URL` in Vercel: whoever changed the log had it.
3. Save the output and a Neon branch/snapshot of the current state as evidence.

**Recover (T+25–45).** The last checkpoint that still verifies says exactly what the log held up to its
row id. Restore `audit_log` from a Neon point-in-time branch from before the change (`scripts/check-restore.js`),
then run `verify-artifacts` against it: it must print `audit log intact`. Rows after the last good checkpoint
can't be proven; mark them as unverified in the incident record. Then follow scenario A's review, because
whoever edited the log may also have changed roles (scenario F).

**If verify reports a bad signature on a committed checkpoint:** check `git log -p audit-checkpoints/`.
A changed file means the git copy was tampered with; the signatures make that obvious.

### Scenario H: a honeytoken tripped (Moaaz)

What they are: a fake Admin account, a fake cup and some decoy API paths (`backend/honeytokens.js`). No
honest person has a reason to touch the first two, so an alarm on them means someone has data they
shouldn't. Which account and cup are fake is only in the `HONEYTOKENS` env var, never in the database.

**Detect (T+0–10).** Any of:
- Vercel logs: an `error` line with `"event":"security.honeytoken"`. `kind` says which trap:
  `admin-login` (someone tried the fake Admin's username: **our users table has leaked**) or `cup`
  (someone asked for the fake cup's id: **the posts table has leaked**, or someone is trying ids one by one).
- Admin → Audit log → filter **Honeytoken alarms**. "Who" is the account that was signed in, if any.
- A `warn` line `security.decoy-path` alone is only someone scanning: note it, no incident.

The IP is already blocked from the whole API for an hour (as `ipTag`, never the raw IP).

**Contain (T+10–25).**
1. If "Who" shows an account: that account or its session is in the wrong hands. Admin → their row →
   Incident tools → **Sign out**, then **Reset MFA** (scenario B steps).
2. A leaked users or posts table means the database itself was reached: reset the database password in
   Neon and update `DATABASE_URL` in Vercel (as in scenario G), then run scenario G's
   `npm run verify-artifacts -- --env production` to see whether the audit log was changed too.
3. If cup content may have been read, the attacker may also have `DATA_KEY`: follow scenario C.

**Recover (T+25–45).** Plant fresh honeytokens (`npm run honeytokens -- plant --production`, with a new
`--admin` name), update `HONEYTOKENS` in Vercel and redeploy: the old ones are now known to the attacker.
Then `npm run honeytokens -- check` must print `OK` for each.

**Decide.** A tripped `admin-login` or `cup` honeytoken is evidence that personal data left our control,
so it counts as a breach: go to section 6 and start the **72-hour** clock for the PDPC from the time of
the alarm.

**Limits (say these in the review).** An attacker who reads our public repo knows the decoy paths. One who
understands the signed role grants may notice the fake Admin has none. An attacker who never uses what
they stole (just sells it) trips nothing. Honeytokens make a leak visible; they don't stop one.

---

## 6. Communications and the breach decision

### Is it a personal-data breach?
Yes if personal data (email, student ID, birth year or "About you" answers, TOTP secrets, or anything that
could link a cup or report to a person) was or may have been **read, changed, lost or disclosed** by
someone who shouldn't have. Ciphertext alone, with the keys safe, is a lower risk but is still recorded.

### If yes: Egypt's Law 151/2020
- **Notify the Personal Data Protection Centre (PDPC) within 72 hours of becoming aware** of the breach
  (not of when it happened). Start the clock at T+0.
- **Notify affected students within three working days** after notifying the PDPC.
- For this coursework, "notify" means the comms person drafts both messages and records them in the
  incident log; a real deployment would send them through the PDPC's channel.

### Who is told

| Who | When | How |
|-----|------|-----|
| The team | T+0 | Group chat: "Incident: <scenario>. Lead: <name>. Log: <file>" |
| Affected users | After containment, and within the deadline above if it's a breach | Message template below |
| PDPC | Within 72 hours of awareness, if it's a breach | Notification draft in the incident log |
| Module leader | If it happens during the demo or affects marking | Email |

### Message template for affected users

> **Subject:** Security notice from Spill The Tea
>
> On <date> we found <what happened, in one sentence>. It may have affected <what data>. We have
> <what we did: signed out all sessions / reset your MFA / rolled back the change>. Your posts stay
> anonymous: <say whether authorship was affected>.
>
> What you should do: <log in again / set up MFA again with the new QR code / secure your Google account>.
>
> Questions: <team contact>.

Never include a password, code, key or anyone's identity in a notification.

---

## 7. Post-incident review (within 2 days)

Blameless: about what failed, not who.

```
Incident:            <name>, <date>
Scenario:            A / B / C / D / E
Detected at / by:    <time> / <attack suite, audit log, user report>
Contained at:        <time>   (T+<minutes>)
Fixed and verified:  <time>   (T+<minutes>)   RTO met? yes / no
Data affected:       <none / what>   Breach? yes / no   PDPC notified at: <time or n/a>
Root cause:          <one or two sentences>
What worked:         <...>
What didn't:         <...>
Changes we'll make:  <owner, WP or issue, due date>
```

---

## 8. Running the attack suite during an incident

- **Locally** (stop the dev server first): `npm run test-sessions`, paste the `$env:SID_...` lines it
  prints into the same PowerShell window, start `npm run dev:api` in another window, then
  `npm run attack`.
- **Against the live site:** sign in as each role, copy that role's `__Host-sid` cookie from the browser
  (DevTools → Application → Cookies) into `$env:SID_<ROLE>`, then
  `npm run attack -- https://spill-the-tea-jet.vercel.app`. Never paste a cookie value in chat or the
  incident log.

Exit code 0 and every row PASS means the permissions match the matrix again.

---

## 9. Drill plan and record (WP 5.4)

### 9a. Target times (a plan, not a measurement)

These are the times each step **should** take, from the timeline in section 2. They are targets for the
drill, not results: nothing here was timed. The measured times go in 9b only after a drill has really been
run.

**Scenario A: Sipper can drain cups after a bad deploy**

| Step | Who | Action (real button or command) | Target |
|------|-----|---------------------------------|--------|
| Confirm | Lead | Attack suite row `POST /api/cups/:id/drain`, sipper, shows FAIL; open the incident log | T+5 |
| Roll back | Fixer | Vercel → Deployments → last good one → Instant Rollback | T+10 |
| Sign out role | Fixer | Admin → Sign out a whole role → `sipper` → authenticator code | T+15 |
| Review | Lead | Audit log → Cups drained, from the bad deploy's time | T+25 |
| Fix | Fixer | `git revert`, new test in `backend/permissions.test.js`, PR, CI green, merge | T+40 |
| Verify | Fixer | `npm run attack` against the live site: all PASS; Undo Rollback in Vercel | T+45 |
| Decide | Comms | Breach? Only if personal data was read (section 6). Write the review (section 7) | T+60 |

**Scenario B: a Moderator's authenticator secret leaked**

| Step | Who | Action (real button or command) | Target |
|------|-----|---------------------------------|--------|
| Confirm | Lead | Moderator reports the lost phone; open the incident log | T+5 |
| Sign out | Fixer | Admin → their row → Incident tools → Sign out → code | T+10 |
| Reset MFA | Fixer | Same row → Reset MFA → code (audit: `mfa.reset`) | T+12 |
| Review | Lead | Audit log → Cups drained, Reports resolved, Role changes, from the suspected leak time | T+25 |
| Re-enrol | Moderator | Signs in, scans the new QR code; a code from the old secret must fail | T+35 |
| Decide | Comms | Breach? Only if personal data was reached (section 6). Write the review | T+60 |

### 9b. Drill record

Filled in during the timed tabletop drill on a preview deployment or the local app.

| Scenario | Date | Lead / Fixer / Comms | Contained at | Verified at | Total | Went wrong |
|----------|------|----------------------|--------------|-------------|-------|------------|
| A | | Moaaz / Mayan / Habiba | | | | |
| B | | Mayan / Habiba / Moaaz | | | | |
| C | | | | | | |
| D | | | | | | |
| E | | | | | | |
| F | | | | | | |
| G | | | | | | |
| H | | | | | | |
