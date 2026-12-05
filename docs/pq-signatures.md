# Dual-family post-quantum signatures: how Milestone A works

A one-page explainer so every team member can explain it in the individual discussion.
Plan and later milestones: `docs/pq-signatures-plan.md`.

## The idea in three sentences

1. A digital signature proves a record was written by whoever holds a private key and hasn't changed since.
2. We sign each important record **twice**, with two algorithms built on unrelated mathematics:
   **ML-DSA-65** (lattices, NIST FIPS 204) and **SLH-DSA-SHA2-192s** (hash functions only, NIST FIPS 205).
3. A record is accepted only if **both** signatures are valid, so an attacker must break both kinds of
   mathematics, or steal both private keys.

Why not one algorithm? ML-DSA is new. If someone finds a weakness in lattices, SLH-DSA still holds,
because its security depends only on SHA-2, which has been studied for decades. SLH-DSA alone is
very slow to sign. Requiring both gives the safety of the older assumption without depending only on the newer one.

Why post-quantum at all? A large quantum computer running Shor's algorithm would break today's
RSA and elliptic-curve signatures (Ed25519, ECDSA). Both of our families are believed to resist it.

## What gets signed

```
body = { context: "SpillTheTea/PQ-ACIL/v1", suite: "ml-dsa-65+slh-dsa-sha2-192s",
         env: "production", type: "role-grant", subject: "user:42", version: 3,
         keyIds: { mldsa: "…", slhdsa: "…" }, payload: { role: "moderator" } }
```

`canonicalize(body)` (`backend/pq/canonical.js`) turns it into one exact byte string: keys sorted,
no spaces, integers only (a subset of RFC 8785). Both algorithms sign **those same bytes**. Each
field is there to stop one attack:

| Field | Stops |
|---|---|
| `context` | Reusing a signature made for some other purpose |
| `suite` | Downgrade: pretending one family is enough |
| `env` | A preview record being used in production |
| `type`, `subject` | Moving a grant to another user or using it as another kind of record |
| `version` | Replaying an older record that was valid once |
| `keyIds` | Signing with a key we don't trust |

## How verifying works (`verifyArtifact` in `backend/pq/dualSign.js`)

1. The public keys come from `keys/pq-public.<env>.json`, which lives in git and is deployed with the
   code, **not** from the database. Someone who can write to Neon can't add their own key. The
   algorithm also comes from that file, never from the record.
2. The context, suite, environment and expected type, subject and version are checked.
3. Both signatures are checked, even if the first one fails.
4. `ok` is true only if there were no problems **and** both signatures are valid. There is no
   "one out of two" path.

## Try it

```
npm run pq-poc                 # 15 attacks against a sample role grant: only the real one is accepted
npm run pq-sig-bench           # cost of Ed25519 vs ML-DSA vs SLH-DSA vs both
npm test                       # backend/pq/*.test.js
npm run pq-keys -- local       # make your own local key pair (prints private keys: put them in .env)
npm run audit-poc              # 8 attacks on the audit log: who catches what
npm run audit-checkpoint -- --env local    # sign a checkpoint of your local audit log
npm run verify-artifacts -- --env local    # check the chain and every checkpoint
```

## Measured cost (this laptop, Node 24.16, 20 rounds, median)

| | Sign | Verify | Signature |
|---|---|---|---|
| Ed25519 (classical baseline) | 0.03 ms | 0.08 ms | 64 B |
| ML-DSA-65 | 0.40 ms | 0.10 ms | 3,309 B |
| SLH-DSA-SHA2-192s | 486 ms | 0.45 ms | 16,224 B |
| Both (what we use) | 489 ms | 0.55 ms | 19,533 B |

Verifying is cheap enough to do on every privileged request. Signing takes about half a second,
which is fine for rare events like a role change. Data: `evidence/pq-signatures/local-benchmark.*`.

## What it does not do

- If a thief copies **both** private keys, they can sign anything. Two families protect against a
  broken algorithm, not a stolen server. The answer is revocation: `npm run pq-keys -- <env> --revoke <keyId>`.
- The two-signature format is our own design built from standard parts. The individual algorithms are
  NIST standards; the way we combine them is checked only by our own tests.
- Milestone A on its own protects nothing in the live app. Milestone B uses it for role grants: every
  Admin role change stores a dual-signed grant, and a Moderator/Admin whose role isn't backed by one
  acts as a Sipper (`backend/roleGrants.js`, switched on with `PQ_ENFORCE`). Milestone C uses it for
  audit checkpoints (below).

## Milestone B in one paragraph

`users.role` is just a column: anyone who can write to the database could make themselves a Moderator.
Now each Admin role change also writes a row to `role_grants` saying "user 42 is a moderator, version 3",
signed with both algorithms. On every request from a Moderator or Admin, the server checks their newest
grant against the public keys from git. If someone edits `users.role` by hand, there is no grant for it;
if they bring back an old version, a newer grant (the demotion) exists; if they try to delete that newer
grant, the database refuses. With `PQ_ENFORCE=enforce` the account then gets Sipper powers only.

## Milestone C in one paragraph

The audit log refuses UPDATE and DELETE, but only because of a trigger, and the live app connects as the
database owner, who can switch triggers off. So each new audit row now also stores a SHA-384 hash of
itself plus the previous row's hash: change or remove a row and the links break. A careful attacker could
recompute all the hashes, because there is no secret in them. That is why we also take **checkpoints**:
one Merkle root (a single hash of every row so far) signed with both algorithms and committed to git.
To rewrite history now, the attacker needs both private keys and has to rewrite git as well.
`npm run verify-artifacts` checks it all without any private key. Limit: rows newer than the last
checkpoint are protected only by the chain, so checkpoint often.
