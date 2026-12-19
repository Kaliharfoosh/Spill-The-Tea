# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Report it privately through GitHub instead: go to the **Security** tab of this repository and choose
**Report a vulnerability**. Include what you found, the steps to reproduce it and the impact you
expect. We aim to reply within a few working days.

Anything that could reveal who wrote a post (unmasking a poster) is treated as the most serious kind
of report, because poster anonymity is the core promise of this app. Close behind it: any way to read
sealed personal data without the offline ML-KEM key, forge an ML-DSA / SLH-DSA signed record, or
downgrade the hybrid post-quantum TLS connection to the database.

## Scope

- The live app at https://spill-the-tea-jet.vercel.app
- The code in this repository

Please don't run load tests, denial-of-service tests or automated scanners against the live site.

## Supported versions

Only the latest version on `main` is maintained.
