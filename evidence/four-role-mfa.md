# Four-role MFA rehearsal, 4 December 2026

Ran the real Express routes against disposable in-memory PGlite. Automated the authenticator and cookie handling. Windows sandbox TCP loopback returned EACCES, so the HTTP suite used a local named pipe. No deployed account or phone was used.

| Demo step | Observed result |
|---|---|
| Sign in with the disposable Admin password, then request the audit page before enrolment | Login 204, audit 403 |
| Start enrolment and confirm a valid authenticator code | Eight recovery codes issued, old cookie 401, new cookie could read audit |
| Log out and sign in again | Audit blocked until TOTP, then 200 |
| Open a second login and choose a recovery code | Verification 204, recovered session had audit access |
| Return to the first device | Old device and pre-recovery cookies returned 401 |
| Try the same recovery code on a fresh login | Verification 401, audit stayed blocked |

Repeat on a normal local machine with `node --test --test-name-pattern="live HTTP rehearsal" backend/mfa-flow.test.js`. For a browser presentation, perform these steps with a disposable Admin on a preview using its own database. Keep a second browser profile for the old device. Keep QR codes, passwords, cookies and recovery codes outside the recording. Moderator lost-phone reset and session revocation are separately exercised by `backend/runbook-tools.test.js`.
