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

Neon only accepts TLS connections. Show the line in `backend/db/connection.js` (or the `DATABASE_URL` format, **without** the password) that turns certificate checking on, e.g. `sslmode=require` / `ssl: { rejectUnauthorized: true }`.

```
(paste the line, never the password)
```

## 6. Session cookie flags (after WP 2.1)

Browser → developer tools → **Application → Cookies**: `__Host-sid` must be `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`. Screenshot: `evidence/cookie-flags.png`.

*(Result: fill in once login exists)*

---

## Known limitation

The page still loads its two fonts from Google (`fonts.googleapis.com`, `fonts.gstatic.com`), so every visit sends the student's IP address to Google, and the CSP has to allow those two domains. Self-hosting the fonts removes both; then delete the two Google domains from the CSP in `backend/securityHeaders.js` and `vercel.json`.
