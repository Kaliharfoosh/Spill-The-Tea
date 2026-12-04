// npm run pq-bench - experiment: what does post-quantum TLS cost a serverless app? (WP 3.3)
//
// For each TLS 1.3 key-exchange group it measures, many times and in round-robin order:
//   - handshake time (TLS only, after the TCP connection is open)
//   - handshake bytes sent and received (what the larger ML-KEM keys add)
// against two servers: the live site (Vercel edge) and Neon (Postgres, when DATABASE_URL is set).
// Then, for Neon only, a full app-style connection (TCP + TLS + login) and a query on an open
// connection, to compare the cost of the handshake with the cost of reconnecting (T8).
//
// Each attempt offers ONE group only, so a successful handshake proves that group was used.
// Read-only: it runs SELECT 1 and nothing else. Never prints DATABASE_URL, only the host's end.
//
// Usage: npm run pq-bench                  (15 rounds)
//        npm run pq-bench -- 30 out.csv    (30 rounds, raw samples written to out.csv)
import fs from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';
import { performance } from 'node:perf_hooks';
import pg from 'pg';
import { poolOptions } from '../backend/db/connection.js';

const ROUNDS = Number(process.argv[2]) || 15;
const CSV_PATH = process.argv[3];
const SITE = process.env.TLS_CHECK_SITE || 'spill-the-tea-jet.vercel.app';
const TIMEOUT_MS = 8000;

// Classical groups first, then hybrids (classical + ML-KEM), then pure ML-KEM.
const GROUPS = ['X25519', 'P-256', 'X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'MLKEM768'];

const samples = []; // { target, test, group, ms, bytesOut, bytesIn, ok }

function withTimeout(promise, socket) {
  const timer = setTimeout(() => socket.destroy(new Error('timeout')), TIMEOUT_MS);
  return promise.finally(() => clearTimeout(timer));
}

function tcpConnect(host, port) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host, port }, () => resolve(socket));
    socket.once('error', reject);
  });
}

// Postgres starts TLS only after an SSLRequest message: length 8 + code 80877103.
// The server answers one byte: 'S' = go ahead with TLS.
function postgresSslRequest(socket) {
  return new Promise((resolve, reject) => {
    socket.once('data', (reply) => (reply[0] === 0x53 ? resolve() : reject(new Error('no TLS'))));
    socket.write(Buffer.from([0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]));
  });
}

// One TLS 1.3 handshake on an open TCP socket, offering a single group. The certificate is verified.
function tlsHandshake(rawSocket, host, group) {
  const before = { out: rawSocket.bytesWritten, in: rawSocket.bytesRead };
  const start = performance.now();
  return new Promise((resolve, reject) => {
    const secure = tls.connect({ socket: rawSocket, servername: host, ecdhCurve: group, minVersion: 'TLSv1.3' }, () => {
      const ms = performance.now() - start;
      resolve({
        ok: secure.authorized,
        ms,
        bytesOut: rawSocket.bytesWritten - before.out,
        bytesIn: rawSocket.bytesRead - before.in,
      });
      secure.destroy();
    });
    secure.once('error', reject);
  });
}

async function measureHandshake(target, host, port, group, isPostgres) {
  let socket;
  try {
    socket = await tcpConnect(host, port);
    const result = await withTimeout(
      (async () => {
        if (isPostgres) await postgresSslRequest(socket);
        return tlsHandshake(socket, host, group);
      })(),
      socket,
    );
    samples.push({ target, test: 'tls-handshake', group, ...result });
  } catch {
    samples.push({ target, test: 'tls-handshake', group, ok: false, ms: NaN, bytesOut: NaN, bytesIn: NaN });
    socket?.destroy();
  }
}

// Full app-style connection to Neon (TCP + SSLRequest + TLS + SCRAM login), then SELECT 1 on the
// open connection. Uses the app's poolOptions(), only swapping the group being compared.
async function measureNeonConnection(url, group) {
  const options = poolOptions(url);
  const client = new pg.Client({ ...options, ssl: { ...options.ssl, ecdhCurve: group }, connectionTimeoutMillis: TIMEOUT_MS });
  try {
    let start = performance.now();
    await client.connect();
    samples.push({ target: 'neon', test: 'full-connect', group, ok: true, ms: performance.now() - start });
    start = performance.now();
    await client.query('SELECT 1');
    samples.push({ target: 'neon', test: 'query-open-conn', group, ok: true, ms: performance.now() - start });
  } catch {
    samples.push({ target: 'neon', test: 'full-connect', group, ok: false, ms: NaN });
  } finally {
    await client.end().catch(() => {});
  }
}

function median(values) {
  const v = [...values].sort((a, b) => a - b);
  return v.length ? (v.length % 2 ? v[(v.length - 1) / 2] : (v[v.length / 2 - 1] + v[v.length / 2]) / 2) : NaN;
}
function p90(values) {
  const v = [...values].sort((a, b) => a - b);
  return v.length ? v[Math.min(v.length - 1, Math.ceil(0.9 * v.length) - 1)] : NaN;
}
const fmt = (n, digits = 1) => (Number.isFinite(n) ? n.toFixed(digits) : '-');

function printTable(target, test, label) {
  const rows = GROUPS.map((group) => {
    const all = samples.filter((s) => s.target === target && s.test === test && s.group === group);
    const good = all.filter((s) => s.ok);
    return { group, all, good };
  }).filter((r) => r.all.length);
  if (!rows.length) return;
  console.log(`\n${label}`);
  console.log('group                 ok      median ms   p90 ms   bytes sent   bytes received');
  for (const { group, all, good } of rows) {
    const ms = good.map((s) => s.ms);
    const out = good.map((s) => s.bytesOut).filter(Number.isFinite);
    const inn = good.map((s) => s.bytesIn).filter(Number.isFinite);
    console.log(
      `${group.padEnd(20)}  ${`${good.length}/${all.length}`.padEnd(6)}  ${fmt(median(ms)).padStart(9)}  ${fmt(p90(ms)).padStart(7)}` +
        `  ${(out.length ? fmt(median(out), 0) : '-').padStart(11)}  ${(inn.length ? fmt(median(inn), 0) : '-').padStart(15)}`,
    );
  }
}

// ---- run ----
const url = process.env.DATABASE_URL;
const neonHost = url ? new URL(url).hostname : null;
console.log(`PQ TLS benchmark (WP 3.3)  ${new Date().toISOString()}`);
console.log(`Node ${process.version}, OpenSSL ${process.versions.openssl}, ${ROUNDS} rounds, groups in round-robin order`);
console.log(`Targets: ${SITE}:443${neonHost ? `, Neon *.${neonHost.split('.').slice(-3).join('.')}:5432` : ' (Neon skipped: DATABASE_URL not set)'}`);

for (let round = 1; round <= ROUNDS; round += 1) {
  for (const group of GROUPS) {
    await measureHandshake('site', SITE, 443, group, false);
    if (neonHost) await measureHandshake('neon', neonHost, 5432, group, true);
  }
  if (url) for (const group of ['X25519', 'X25519MLKEM768']) await measureNeonConnection(url, group);
  process.stdout.write(`\rround ${round}/${ROUNDS}`);
}
process.stdout.write('\n');

printTable('site', 'tls-handshake', `Vercel edge (${SITE}): TLS 1.3 handshake only`);
printTable('neon', 'tls-handshake', 'Neon: TLS 1.3 handshake only (after SSLRequest)');
printTable('neon', 'full-connect', 'Neon: full connection with the app settings (TCP + TLS + login)');
printTable('neon', 'query-open-conn', 'Neon: SELECT 1 on an already open connection (what connection reuse costs)');
console.log('\nok = handshakes that succeeded while offering only that group. A failure means the server does not support it.');

if (CSV_PATH) {
  const lines = ['target,test,group,ok,ms,bytes_out,bytes_in'];
  for (const s of samples) lines.push([s.target, s.test, s.group, s.ok, fmt(s.ms, 2), s.bytesOut ?? '', s.bytesIn ?? ''].join(','));
  fs.writeFileSync(CSV_PATH, `${lines.join('\n')}\n`);
  console.log(`Raw samples written to ${CSV_PATH}`);
}
