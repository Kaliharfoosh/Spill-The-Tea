## What this changes

<!-- One or two sentences: what and why. Name the work package, e.g. "WP 2.1". -->

## Security reason

<!-- Why this is safe, or what it protects. -->

**Controls:** <!-- OWASP ASVS control IDs, e.g. ASVS-AC-02, ASVS-SESS-02 -->

## Checklist

- [ ] Tests pass locally (`npm test`) and the build works (`npm run build`)
- [ ] New or changed behaviour has tests
- [ ] No secrets, keys or `.env` values in the diff, screenshots or evidence files
- [ ] Privacy rules in `docs/project-rules.md` still hold (no `user_id` on posts, no authors or reporters in logs, fuzzy times only)
- [ ] Access checks are in the API (`requirePerm()`), not only in the React UI
- [ ] Schema changes are in `backend/db/schema.js` and the reset step is noted below
- [ ] One line added to `BUILD_LOG.md`

## How to check it

<!-- Steps, URLs (the Vercel preview link) or screenshots a reviewer can use. -->
