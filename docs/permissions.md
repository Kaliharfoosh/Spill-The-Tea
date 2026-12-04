# Spill the Tea permissions

The API enforces these four roles through `backend/permissions.js`. Every signed-in role can read served cups, react, mark “I saw this” and report a cup.

| Role | Additional access | MFA |
|---|---|---|
| Sipper | Shared actions only | Optional |
| Spiller | Publish, edit own legacy drafts, delete own cups | Optional |
| Moderator | Review reports, drain cups, resolve reports, grant or revoke posting, read Campus Stats | Required for staff actions |
| Admin | Manage student accounts and sessions, reset student MFA, inspect encrypted rows, read audit and Campus Stats | Required for staff actions |

An Admin cannot assign or remove the Admin role. Moderators may only switch posting access between Sipper and Spiller. Sensitive role changes and student MFA resets require a fresh authenticator code. Enrolled accounts must complete MFA on subsequent logins.

Schema v9 maps retired Witness and Verifier accounts to Sipper, invalidates their sessions and combines their existing anonymised statistics with Sipper counts in the same group. An account retains any enrolled authenticator. The ordinary “I saw this” action has no special role or trusted weight.
