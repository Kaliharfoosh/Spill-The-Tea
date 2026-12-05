# TLS and security headers: evidence (WP 3.3)

**Owner: Moaaz.** Brief requirement 4 (encryption in transit). Each section holds the command we ran and what it showed, so the report and the viva can point here.

Live site: `https://spill-the-tea-jet.vercel.app`. On Windows, use `curl.exe` (plain `curl` in PowerShell is a different command).

---

## 1. HTTPS certificate

Browser → padlock → certificate. Screenshot saved as `evidence/tls-certificate.png`.

| Field | Value |
|-------|-------|
| Issued to | `*.vercel.app` (wildcard, covers `spill-the-tea-jet.vercel.app`) |
| Issued by | WR1, Google Trust Services |
| Valid until | 29 Jan 2027 (issued 31 Oct 2026; Vercel renews it automatically) |
| Protocol | TLS 1.3 |
| Key exchange | `X25519MLKEM768` (hybrid post-quantum), shown in Chrome DevTools → Security → Connection (`evidence/3.3-browser-pqc.png`) and by `npm run tls-check` (section 7) |

## 2. HTTP is redirected to HTTPS

```
curl.exe -sI http://spill-the-tea-jet.vercel.app/
```
Expected: `308 Permanent Redirect` with `Location: https://…`.

Result (5 Dec 2026):
```
HTTP/1.0 308 Permanent Redirect
Content-Type: text/plain
Location: https://spill-the-tea-jet.vercel.app/
Refresh: 0;url=https://spill-the-tea-jet.vercel.app/
server: Vercel
```
**Pass.** Plain HTTP is never served; the browser is sent to HTTPS permanently, and HSTS (section 3) makes it
skip HTTP on later visits.

Note: on a TE Data home connection the same request once came back as `307` from a box inside the ISP's
network, not from Vercel. That is exactly the downgrade risk HSTS exists for: after the first HTTPS visit the
browser never sends plain HTTP again, so a middlebox gets no chance.

## 3. Security headers on the page and on the API

```
curl.exe -sI https://spill-the-tea-jet.vercel.app/
curl.exe -sI https://spill-the-tea-jet.vercel.app/api/health
```
Both must show `Strict-Transport-Security`, `X-Content-Type-Options`, `Referrer-Policy`, `Content-Security-Policy` and `Permissions-Policy`. The API answer also shows `Cache-Control: no-store`.

Result (5 Dec 2026), security headers only (date, ETag and Vercel ids left out):

`https://spill-the-tea-jet.vercel.app/` (the React page, headers from `vercel.json`):
```
HTTP/1.1 200 OK
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()
Referrer-Policy: no-referrer
Strict-Transport-Security: max-age=63072000; includeSubDomains
X-Content-Type-Options: nosniff
Access-Control-Allow-Origin: *
```

`https://spill-the-tea-jet.vercel.app/api/health` (the API, headers from `backend/securityHeaders.js`):
```
HTTP/1.1 200 OK
Cache-Control: no-store
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()
Referrer-Policy: no-referrer
Strict-Transport-Security: max-age=63072000; includeSubDomains
X-Content-Type-Options: nosniff
X-Request-Id: <random per request>
```
**Pass.** All five headers on both, with the same values, and `no-store` on the API.

Two things we checked:
- `Access-Control-Allow-Origin: *` appears on the page only. Vercel adds it to static files; they are public
  anyway and it never carries cookies. The API sends no CORS headers at all (`backend/csrf.test.js`).
- There is no `X-Frame-Options` header. CSP `frame-ancestors 'none'` replaces it and browsers that support
  both follow the CSP rule, so framing (clickjacking, T-6) is still blocked.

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

Result (5 Dec 2026, Brave, logged in, page reloaded with the Console open): **no CSP errors**. The feed,
fonts and favicon load. Screenshot: `evidence/csp-console.png`.

The only message is a warning, `Unrecognized feature: 'browsing-topics'` in the Permissions-Policy header.
Brave removed Google's Topics API, so it doesn't know that name; Chrome does. The directive turns the
feature off, which Brave already does, so nothing is lost.

## 5. App → database traffic is encrypted (Neon)

`backend/db/connection.js` uses `backend/tlsPolicy.js` for every cloud database connection. The app verifies the certificate and hostname, requires TLS 1.3, and offers only `X25519MLKEM768`. If the runtime or endpoint cannot use that group, the connection fails. The database connection removes URL flags that would replace this policy in node-postgres. Vercel and CI use Node.js 24 for this policy.

Habiba's OpenSSL probe verified the Neon pooler's certificate and hostname and negotiated TLS 1.3 with `X25519MLKEM768`. The handshake used an RSA server signature. See `evidence/3.3-neon-pqc-openssl.txt` for the recorded output.

### Application verification

Run `node --test backend/db/tls.test.js` to confirm that the runtime supports the group and that node-postgres keeps the policy after parsing the connection URL.

The local handshake check used the effective node-postgres settings. It verified a TLS 1.3 handshake with a hybrid-only test server and rejected a classical-only server. Results are in `evidence/3.3-tls-pqc.txt`.

After deployment, open `/api/health` and record the `200` response with `{"ok":true,"database":"neon"}` and the `db.tls.hybrid-verified` entry from the same deployment's runtime logs. The app applies the same database TLS policy in Preview and Production. Use an isolated database for Preview if running the app there.

Preview result (4 Dec 2026, deployment `dpl_2D2QGNL1919GJV1WiV3VnFSaDBQn`, branch `habiba`, Node 24 in `fra1`): `/api/health` returned `200` with `{"ok":true,"database":"neon"}`, and the runtime log for that request shows `db.tls.hybrid-verified` with `TLSv1.3` and `X25519MLKEM768`. Preview currently shares the Neon database with Production; the health check only connects and checks the schema. See `evidence/3.3-preview-hybrid-tls.txt`.

Production result (4 Dec 2026, deployment `dpl_2FsxfAxW8v8xnAfFvFgvCLFWR78F`, `main` at `dea7bef` after PR #36, Node 24): `/api/health` on `spill-the-tea-jet.vercel.app` returned `200` with `{"ok":true,"database":"neon"}`, and its runtime log shows `db.tls.hybrid-verified` with `TLSv1.3` and `X25519MLKEM768`. Feed requests (`/api/posts`) on the same deployment logged the same event. See `evidence/3.3-production-hybrid-tls.txt`.

Node.js version on Vercel (project `spill-the-tea`, 4 Dec 2026): the dashboard setting was **26.x** and was changed to **24.x** to match `engines.node` (`24.x`) in `package.json` and CI. The production deployment that was live at the time was built on 26.x; the next deployment builds on 24.x. Node 24 and 26 both ship OpenSSL 3.5+, so both support `X25519MLKEM768`.

## 6. Session cookie flags (after WP 2.1)

Browser → developer tools → **Application → Cookies**: `__Host-sid` must be `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`. Screenshot: `evidence/cookie-flags.png`.

Result (5 Dec 2026, live site, logged in): `__Host-sid` is **HttpOnly ✓**, **Secure ✓**, **SameSite Strict**,
**Path `/`**, no Domain attribute (the `__Host-` prefix forbids one), and expires after 12 hours.
Screenshot with the value covered: `evidence/cookie-flags.png`. We logged out afterwards, which deletes the
session on the server, because an uncovered draft of the screenshot showed part of the value.

What each flag stops: HttpOnly, a script stealing the cookie after an XSS; Secure, the cookie going over
plain HTTP; SameSite Strict, other sites sending it with forged requests (CSRF); `__Host-`, a subdomain
setting or overwriting it.

---

## 7. Post-quantum hybrid key exchange (X25519MLKEM768)

**Threat:** harvest now, decrypt later (threat model I10). Someone records encrypted traffic today and decrypts it once a quantum computer can break X25519.

**Control:** in the TLS 1.3 handshake both sides run X25519 and ML-KEM-768 (FIPS 203) and combine the two secrets, so an attacker has to break both. The TLS group is `X25519MLKEM768`.

| Hop | Who sets TLS | Result |
|-----|--------------|--------|
| Browser → Vercel | Vercel (on by default) | TLS 1.3, `X25519MLKEM768` |
| App → Neon | Us, `backend/tlsPolicy.js` | TLS 1.3 only, `X25519MLKEM768` is the only group offered, certificate checked; logs `db.tls.hybrid-verified` (section 5) |
| App → Google sign-in | Google | TLS 1.3, `X25519MLKEM768` |

Re-run the probe any time (also live in the demo):

```
npm run tls-check
```

It offers only the hybrid group, so a successful handshake proves the server used it (Node can't report the group directly). The Neon line runs only when `DATABASE_URL` is set, uses the app's own `poolOptions()`, and prints only the end of the host name. Output from 4 Dec 2026 is in `evidence/3.3-tls-check.txt`.

**Speed:** measured from this PC, the hybrid handshake took the same time as classical X25519 (within noise). Opening a database connection costs about 6 round trips; reusing one costs none, so the pool keeps idle connections for 60 s instead of 10 s (`IDLE_TIMEOUT_MS` in `backend/db/connection.js`).

**Limitations:**
- Vercel still accepts TLS 1.2 and classical X25519 for old browsers, and we can't turn that off. Those visitors get classical key exchange (threat model RR9).
- Certificates are still classical (RSA). That is acceptable: forging a signature later can't decrypt a recording. Post-quantum certificates are not yet usable in browsers.

## Known limitation

The page still loads its two fonts from Google (`fonts.googleapis.com`, `fonts.gstatic.com`), so every visit sends the student's IP address to Google, and the CSP has to allow those two domains. Self-hosting the fonts removes both; then delete the two Google domains from the CSP in `backend/securityHeaders.js` and `vercel.json`.
