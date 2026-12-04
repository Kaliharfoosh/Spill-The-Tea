# TLS and security headers: evidence (WP 3.3)

**Owner: Moaaz.** Brief requirement 4 (encryption in transit). Each section holds the command we ran and what it showed, so the report and the viva can point here.

Live site: `https://spill-the-tea-jet.vercel.app`. On Windows, use `curl.exe` (plain `curl` in PowerShell is a different command).

---

## 1. HTTPS certificate

Browser → padlock → certificate. Screenshot saved as `evidence/tls-certificate.png`.

| Field | Value |
|-------|-------|
| Issued to | *(fill in)* |
| Issued by | *(fill in)* |
| Valid until | *(fill in)* |
| Protocol | *(fill in, e.g. TLS 1.3, from the browser's Security panel)* |

## 2. HTTP is redirected to HTTPS

```
curl.exe -sI http://spill-the-tea-jet.vercel.app/
```
Expected: `308 Permanent Redirect` with `Location: https://…`.

```
(paste the output)
```

## 3. Security headers on the page and on the API

```
curl.exe -sI https://spill-the-tea-jet.vercel.app/
curl.exe -sI https://spill-the-tea-jet.vercel.app/api/health
```
Both must show `Strict-Transport-Security`, `X-Content-Type-Options`, `Referrer-Policy`, `Content-Security-Policy` and `Permissions-Policy`. The API answer also shows `Cache-Control: no-store`.

```
(paste the output of both)
```

What each header does:

| Header | Stops |
|--------|-------|
| `Strict-Transport-Security` (2 years) | A downgrade to plain HTTP after the first visit |
| `Content-Security-Policy` | Injected scripts running (XSS, threat T-4), framing (clickjacking, T-6), plugins and `<base>` tricks |
| `Permissions-Policy` | Injected code asking for the camera, microphone or location |
| `X-Content-Type-Options: nosniff` | A file being run as a script because of its content |
| `Referrer-Policy: no-referrer` | Other sites learning which page a student came from |
| `Cache-Control: no-store` (API only) | Browsers and proxies keeping copies of personal data |

The same list lives in `backend/securityHeaders.js` and `vercel.json`; `backend/headers.test.js` fails if they differ, and `backend/csp.test.js` checks what the CSP allows.

## 4. The app still works with the CSP on

Open the live site with the browser's developer tools → **Console**. There must be no "Refused to load / execute … Content Security Policy" errors, and the feed, fonts and favicon must show. Screenshot: `evidence/csp-console.png`.

*(Result: fill in)*

## 5. App → database traffic is encrypted (Neon)

`backend/db/connection.js` uses `backend/tlsPolicy.js` for every cloud database connection. The app verifies the certificate and hostname, requires TLS 1.3, and offers only `X25519MLKEM768`. If the runtime or endpoint cannot use that group, the connection fails. The database connection removes URL flags that would replace this policy in node-postgres. Vercel and CI use Node.js 24 for this policy.

Habiba's OpenSSL probe verified the Neon pooler's certificate and hostname and negotiated TLS 1.3 with `X25519MLKEM768`. The handshake used an RSA server signature. See `evidence/3.3-neon-pqc-openssl.txt` for the recorded output.

### Application verification

Run `node --test backend/db/tls.test.js` to confirm that the runtime supports the group and that node-postgres keeps the policy after parsing the connection URL.

The local handshake check used the effective node-postgres settings. It verified a TLS 1.3 handshake with a hybrid-only test server and rejected a classical-only server. Results are in `evidence/3.3-tls-pqc.txt`.

After deployment, open `/api/health` and record the `200` response with `{"ok":true,"database":"neon"}` and the `db.tls.hybrid-verified` entry from the same deployment's runtime logs. The app applies the same database TLS policy in Preview and Production. Use an isolated database for Preview if running the app there.

Preview result (4 Dec 2026, deployment `dpl_2D2QGNL1919GJV1WiV3VnFSaDBQn`, branch `habiba`, Node 24 in `fra1`): `/api/health` returned `200` with `{"ok":true,"database":"neon"}`, and the runtime log for that request shows `db.tls.hybrid-verified` with `TLSv1.3` and `X25519MLKEM768`. Preview currently shares the Neon database with Production; the health check only connects and checks the schema. See `evidence/3.3-preview-hybrid-tls.txt`. The Production check is still to be recorded after the merge.

Node.js version on Vercel (project `spill-the-tea`, 4 Dec 2026): the dashboard setting was **26.x** and was changed to **24.x** to match `engines.node` (`24.x`) in `package.json` and CI. The production deployment that was live at the time was built on 26.x; the next deployment builds on 24.x. Node 24 and 26 both ship OpenSSL 3.5+, so both support `X25519MLKEM768`.

## 6. Session cookie flags (after WP 2.1)

Browser → developer tools → **Application → Cookies**: `__Host-sid` must be `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`. Screenshot: `evidence/cookie-flags.png`.

*(Result: fill in once login exists)*

---

## Known limitation

The page still loads its two fonts from Google (`fonts.googleapis.com`, `fonts.gstatic.com`), so every visit sends the student's IP address to Google, and the CSP has to allow those two domains. Self-hosting the fonts removes both; then delete the two Google domains from the CSP in `backend/securityHeaders.js` and `vercel.json`.
