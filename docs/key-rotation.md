# Rotating the data key (WP 5.2)

Runbook scenario C: `DATA_KEY` may have been exposed (it was pasted somewhere, a laptop with `.env` was
lost, a Vercel account was compromised). The goal is that every encrypted value in the database is
re-encrypted with a new key, and the old key stops working, without the site going down.

Tools: version labels in `backend/crypto.js` and `scripts/rotate-data-key.js`. Tests:
`backend/rotate-data-key.test.js`, and the key-version tests in `backend/crypto.test.js`.

## How it works

Every encrypted value starts with the version of the key that made it: `v1:…`, `v2:…`. During a
rotation the app has two keys:

| Setting | Holds |
|---|---|
| `DATA_KEY` | the **new** key; every new value is written with it |
| `DATA_KEY_VERSION` | the new version number, e.g. `2` |
| `DATA_KEY_PREVIOUS` | the **old** key; only used to read values still marked with the old version |

So the app keeps working while old and new values are mixed. The script then re-encrypts everything
still on the old version. Once nothing old is left, `DATA_KEY_PREVIOUS` is deleted and the old key can
read nothing at all.

`PEPPER` is **not** rotated. The author, report and reaction tags and the email blind index are
HMACs with `PEPPER`; a new one would orphan every tag, so nobody could prove they wrote a cup. If
`PEPPER` itself leaks, that is a separate decision in scenario C (docs/runbook.md).

## Steps on the live site (about 15 minutes)

Do this with one person on Vercel and one on a terminal. Never paste a key in chat, a commit or a screenshot.

1. **Make the new key.** `node scripts/gen-keys.js` and keep only the `DATA_KEY=` line it prints.
2. **Check the current version.** In Vercel → Settings → Environment Variables: if `DATA_KEY_VERSION` is
   not set, the current version is 1, so the new one is 2.
3. **Switch the app to the new key.** In Vercel (Production):
   - `DATA_KEY_PREVIOUS` = the current `DATA_KEY` value (the old key);
   - `DATA_KEY` = the new key;
   - `DATA_KEY_VERSION` = the new number (e.g. `2`).
   Redeploy (Deployments → ⋯ → Redeploy) and check the feed still loads.
4. **Dry run.** On your laptop, put the same three values plus the Neon owner `DATABASE_URL` in `.env`:
   ```
   node --env-file=.env scripts/rotate-data-key.js --dry-run
   ```
   It prints how many values each column has to re-encrypt, and changes nothing.
5. **Rotate.**
   ```
   node --env-file=.env scripts/rotate-data-key.js
   ```
   It must end with `"remaining":0`. If it stops with "Stopped before changing anything", the old key or
   the version number is wrong: fix it and run again. It is safe to run again after any failure.
6. **Retire the old key.** Delete `DATA_KEY_PREVIOUS` in Vercel, redeploy, and check the feed and an
   Admin page still load. Remove the old key and `DATABASE_URL` from your `.env` too.
7. **Record it.** Time taken and counts in the runbook; who did it in the audit notes.

Signing everyone out (Admin page → "Sign out a whole role", once per role) is part of scenario C as well,
because a stolen key often comes with stolen sessions.

## Practising it safely

The tests run the whole rotation on a disposable in-memory database: `npm test`. To rehearse the real
commands without touching Neon, leave `DATABASE_URL` empty (local `./.pglite`) and follow steps 1–6 with
your `.env` instead of Vercel.

**Since schema v13** the six account columns (email, student ID, birth year, faculty, study year, gender) are ML-KEM account envelopes, not `DATA_KEY` ciphertext, so `scripts/rotate-data-key.js` skips them. They are rotated with the account key instead (`rewrap()`, docs/pq-kem-audit.md). Rotating `DATA_KEY` now covers the TOTP secrets and cup text.
