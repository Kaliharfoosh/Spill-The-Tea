# Contributing to Spill The Tea

Spill The Tea is a three-person university project (BUE Data Privacy, 26CSCN26H). Each of us can be
examined on the whole system, so every change should be small, tested and easy to explain.

## Set up

Requires **Node.js 24** (ML-KEM and ML-DSA come from `node:crypto`) and, for the analytics script,
Python 3.

```bash
npm install
npm run dev        # API + React on http://localhost:5173, with a local PGlite database
```

No `.env` is needed for the demo. To sign in locally, follow the steps in the
[README](README.md#run-it-locally).

## Workflow

1. Update your local `main`: `git switch main && git pull`.
2. Switch to your own branch (`habiba`, `mayan` or `moaaz`) or a short-lived branch off it, and bring
   it up to date: `git switch <your-branch> && git merge main`.
3. Make one change, with tests wherever it changes behaviour.
4. Run the checks below locally.
5. Push the branch and open a pull request to `main`, filling in the template.
   Without the `gh` CLI, open `https://github.com/Kaliharfoosh/Spill-The-Tea/pull/new/<your-branch>`.
6. CI must be green (`test` and `secrets`) before merging. `main` blocks direct and force pushes.
7. You may merge your own pull request once CI is green. GitHub requires no approval, but first
   explain the change to a teammate in two minutes (our **explain-back rule**).

## Checks before a pull request

```bash
npm test                                      # unit and integration tests
npm run verify                                # V-PQC / V-ASVS verification checks
python -m unittest discover analytics/tests   # only if you touched analytics/
npm run build                                 # production build
```

## Rules

### Secrets and keys

- **Never commit secrets.** `.env` files are git-ignored; only [`.env.example`](.env.example) (names,
  no values) is tracked. gitleaks scans the full history on every pull request. Real keys live only in
  Vercel's environment variables.
- **Post-quantum private keys never enter the repository.** [`keys/`](keys/) holds public keys only.
  `npm run pq-kem -- keys <env>` writes the passphrase-encrypted ML-KEM private key to
  `~/.spill-the-tea/` and refuses to write it inside the project folder; keep a second offline copy.
- Rotating a key? Follow [docs/key-rotation.md](docs/key-rotation.md) and publish the new public key
  in the same pull request.

### Privacy

The rules in [docs/project-rules.md](docs/project-rules.md) are non-negotiable:

- no `user_id` (or anything that maps back to a person) on posts;
- access checks happen in the API (`requirePerm()`), never only in the React UI;
- never log authors, reporters, passwords, MFA codes or decrypted data.

### Security standard

We follow **OWASP ASVS Level 2**. Name the control IDs you apply in the pull request
(for example `ASVS-AC-02`, `ASVS-SESS-02`).

### Database and API

- **Database changes** go in [`backend/db/schema.js`](backend/db/schema.js). Neon holds only demo
  data, so we reset tables with `npm run db:reset` instead of writing migrations; say in the pull
  request if a reset is needed.
- **API changes** must be reflected in the README and in [docs/permissions.md](docs/permissions.md)
  (who may call what).

### Commits and records

- Short, imperative commit messages ("Add login rate limit"), one change per commit.
- Add one line to [`BUILD_LOG.md`](BUILD_LOG.md) per merged work package.
- New evidence (screenshots, benchmark output, captures) goes in [`evidence/`](evidence/README.md),
  with no secrets, session cookies or real personal data in it.

## Reporting a vulnerability

Don't open a public issue. Use private reporting as described in [SECURITY.md](SECURITY.md).
