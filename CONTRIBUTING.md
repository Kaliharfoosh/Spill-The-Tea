# Contributing

## Workflow

1. Update your local `main`: `git switch main && git pull`.
2. Switch to your own branch (`habiba`, `mayan` or `moaaz`) and bring it up to date:
   `git switch <your-branch> && git merge main`.
3. Make your change, with tests where it changes behaviour.
4. Run the tests and the build locally: `npm test` and `npm run build`.
5. Push the branch and open a pull request to `main`. Fill in the template.
   Without the `gh` CLI, open `https://github.com/Kaliharfoosh/Spill-The-Tea/pull/new/<your-branch>`.
6. CI must be green (`test` and `secrets`) before merging. `main` blocks direct and force pushes.
7. You may merge your own pull request once CI is green. GitHub requires no approval, but before
   merging, explain the change to a teammate in two minutes (our explain-back rule), because every
   one of us is examined on the whole system.

## Rules

- **Never commit secrets.** `.env` files are git-ignored; only `.env.example` (names, no values) is
  tracked. gitleaks scans the full history on every pull request. Real keys live only in Vercel's
  environment variables.
- **Privacy rules are non-negotiable** (see `docs/project-rules.md`): no `user_id` on posts, access checks in the
  API, never log authors, reporters, passwords, codes or decrypted data.
- **Security standards:** we follow OWASP ASVS Level 2; name the controls you apply in the pull request.
- **Database changes** go in `backend/db/schema.js`. Neon holds only demo data, so we reset tables with
  the documented command instead of writing migrations; say in the pull request if a reset is needed.
- **API changes** must be reflected in the README and in `docs/permissions.md` (who may call what).
- Keep commit messages short and in the imperative ("Add login rate limit"), one change per commit.
- Add one line to `BUILD_LOG.md` per merged work package.
