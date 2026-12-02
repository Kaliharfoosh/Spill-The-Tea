# Crypto module (WP 1.4)

`backend/crypto.js` is the only code that touches encryption keys. Routes call it whenever they store
or read sensitive data. It uses only Node's built-in `node:crypto`. Tests: `backend/crypto.test.js`.

| Function | Used for |
|---|---|
| `encrypt(text)` / `decrypt(payload)` | Email, student ID, TOTP secret, cup content (AES-256-GCM) |
| `authorTag(userId, postId)` | Stored on a cup instead of a `user_id`; proves ownership |
| `reporterTag(userId, postId)` | One report per user per cup, reporter unknown |
| `reactionTag(userId, postId)` | One reaction per user per cup, reactor unknown |
| `blindIndex(email)` | Unique column beside the encrypted email, so sign-up can spot duplicates |
| `safeEqual(a, b)` | Constant-time comparison of two tags |

**Stored format:** `v1:<iv>:<tag>:<ciphertext>`, all base64, in one `TEXT` column. `v1` names the key,
so a later key rotation (`v1` → `v2`, WP 5.2) can tell old values from new ones.

**Keys:** `DATA_KEY` (encryption) and `PEPPER` (HMAC tags), 32 random bytes each, from env vars only:
`.env` locally, Vercel environment variables live. `node scripts/gen-keys.js` prints a fresh pair. The
module refuses to run if a key is missing, the wrong length, or if both keys are the same.

## Why AES-256-GCM

GCM gives **confidentiality and integrity** in one step. Besides the ciphertext it produces a 16-byte
authentication tag; `decrypt()` checks it and throws if even one bit of the IV, tag or ciphertext was
changed, or if the wrong key is used. A database thief sees only ciphertext, and someone who can write
to the database can't edit an encrypted value without it being detected. (WP 1.11 will also bind the
field name as GCM additional data, so a ciphertext copied into another field fails too.)

## Why the IV is random and never reused

Every `encrypt()` call uses a fresh random 12-byte IV. Two consequences:

- The same email encrypted twice gives different ciphertext, so equal values can't be spotted in the
  database. (That's also why the email needs a separate blind index for uniqueness checks.)
- GCM is broken if an IV is ever reused with the same key: the two ciphertexts XOR to the XOR of the
  two plaintexts, and the attacker can recover the authentication key and forge tags. With random
  96-bit IVs a repeat is negligible for this app's volume (NIST SP 800-38D allows 2³² messages per key).

## Why HMAC with a secret pepper, not a plain SHA-256 of the user id

A cup stores `authorTag = HMAC-SHA256(PEPPER, "author:" + userId + ":" + postId)` instead of who
wrote it. A plain `SHA-256(userId + postId)` would not hide anything: there are only a few thousand
user ids and post ids, and a laptop computes billions of SHA-256 hashes per second, so anyone with the
database could hash every combination in well under a second and match each cup to its author.

With HMAC, the hash depends on `PEPPER`, a 256-bit secret that is **not in the database**. Without it a
tag can't be computed, checked or reversed, so a database leak, or an Admin looking at raw rows, learns
nothing about authorship. The app itself can still prove ownership: it recomputes the tag for the
logged-in user and compares it with `safeEqual()`.

Each tag type has its own prefix (`author:`, `report:`, `reaction:`, `email:`), so a user's author tag
for a cup never equals their report or reaction tag for the same cup. Ids must be plain positive
integers, so the hashed text is never ambiguous.

**Residual risk:** someone holding both the database and `PEPPER` could brute-force the tags. App admins
have no access to the env vars, so the promise that no one in the app can unmask a poster still holds.
`PEPPER` is not rotated, because that would orphan every existing ownership tag.
