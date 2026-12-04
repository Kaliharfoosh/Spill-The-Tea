// npm run tls-check - show which TLS version and key exchange each hop negotiates (WP 3.3).
//
// Why "offer only one group": Node can't tell us which key-exchange group a TLS 1.3 connection
// used (getEphemeralKeyInfo() is empty for hybrid groups). So we offer ONLY X25519MLKEM768: if
// the handshake succeeds, the server must have used it. If it didn't support it, the handshake
// would fail with a handshake_failure alert.
//
// Read-only and standalone: nothing imports it, npm test doesn't run it, it changes no data.
// It never prints DATABASE_URL, only the last part of the database host name.
import tls from 'node:tls';
import pg from 'pg';
import { poolOptions } from '../backend/db/connection.js';
import { PQ_GROUP } from '../backend/tlsPolicy.js';

const SITE = process.env.TLS_CHECK_SITE || 'spill-the-tea-jet.vercel.app';
const TIMEOUT_MS = 8000;

// One TLS handshake. The certificate is always verified (rejectUnauthorized defaults to true).
function probe(host, opts) {
  return new Promise((resolve) => {
    const socket = tls.connect({ host, port: 443, servername: host, ...opts }, () => {
      resolve({ ok: socket.authorized, detail: `${socket.getProtocol()} ${socket.getCipher().name}` });
      socket.end();
    });
    socket.setTimeout(TIMEOUT_MS, () => {
      socket.destroy();
      resolve({ ok: false, detail: 'timeout' });
    });
    socket.on('error', (err) => resolve({ ok: false, detail: err.code || err.message }));
  });
}

// expect: 'pass' = must succeed for WP 3.3; 'info' = printed to explain, never fails the run.
const checks = [
  { label: 'site, hybrid PQ only, TLS 1.3', host: SITE, expect: 'pass', opts: { ecdhCurve: PQ_GROUP, minVersion: 'TLSv1.3' } },
  { label: 'site, classical X25519 only', host: SITE, expect: 'info', opts: { ecdhCurve: 'X25519' } },
  { label: 'site, TLS 1.2 client', host: SITE, expect: 'info', opts: { maxVersion: 'TLSv1.2' } },
  { label: 'Google sign-in, hybrid PQ only', host: 'oauth2.googleapis.com', expect: 'pass', opts: { ecdhCurve: PQ_GROUP, minVersion: 'TLSv1.3' } },
];

console.log(`TLS check (WP 3.3)  Node ${process.version}, OpenSSL ${process.versions.openssl}`);
let failed = 0;

for (const check of checks) {
  const result = await probe(check.host, check.opts);
  const status = check.expect === 'info' ? 'INFO' : result.ok ? 'PASS' : 'FAIL';
  if (status === 'FAIL') failed += 1;
  console.log(`${status}  ${check.label.padEnd(34)} ${result.detail}`);
}

// Neon: Postgres starts TLS only after an SSLRequest, so a plain tls.connect can't reach it.
// Use pg with the app's own poolOptions(): this tests the exact settings the app uses
// (TLS 1.3, certificate check, X25519MLKEM768 as the only group).
if (process.env.DATABASE_URL) {
  const host = new URL(process.env.DATABASE_URL).hostname.split('.').slice(-3).join('.');
  const client = new pg.Client({ ...poolOptions(process.env.DATABASE_URL), connectionTimeoutMillis: TIMEOUT_MS });
  try {
    await client.connect();
    await client.query('SELECT 1');
    console.log(`PASS  ${`Neon *.${host}, app policy`.padEnd(34)} TLSv1.3 ${PQ_GROUP}`);
  } catch (err) {
    failed += 1;
    console.log(`FAIL  ${`Neon *.${host}, app policy`.padEnd(34)} ${err.code || err.message}`);
  } finally {
    await client.end().catch(() => {});
  }
} else {
  console.log('SKIP  Neon: DATABASE_URL is not set (local PGlite)');
}

console.log(failed ? `${failed} required check(s) failed` : 'All required checks passed');
process.exitCode = failed ? 1 : 0;
