// Wire-level proof of the hybrid post-quantum key exchange, without Wireshark.
// The TLS socket runs over a recording Duplex, so we see the exact bytes Node sends and receives.
// We parse the plaintext ClientHello and ServerHello (TLS 1.3 encrypts everything after them) and print:
// the groups offered, the key_share sizes, and the group the SERVER selected (codepoint 0x11EC = X25519MLKEM768).
// Usage: node --env-file-if-exists=.env wire-handshake.mjs   (Neon line only if DATABASE_URL is set; host suffix only)
import net from 'node:net';
import tls from 'node:tls';
import { Duplex } from 'node:stream';

const GROUPS = { 0x001d: 'X25519', 0x0017: 'secp256r1', 0x0018: 'secp384r1', 0x0019: 'secp521r1', 0x001e: 'X448',
  0x0100: 'ffdhe2048', 0x0101: 'ffdhe3072', 0x11ec: 'X25519MLKEM768', 0x11eb: 'SecP256r1MLKEM768', 0x11ed: 'SecP384r1MLKEM1024', 0x0201: 'MLKEM768' };
const SUITES = { 0x1301: 'TLS_AES_128_GCM_SHA256', 0x1302: 'TLS_AES_256_GCM_SHA384', 0x1303: 'TLS_CHACHA20_POLY1305_SHA256' };
const g = (c) => `${GROUPS[c] ?? 'unknown'} (0x${c.toString(16).padStart(4, '0')})`;

function recordingDuplex(raw) {
  const sent = [], recv = [];
  const d = new Duplex({
    write(chunk, _enc, cb) { sent.push(Buffer.from(chunk)); raw.write(chunk, cb); },
    read() {},
    final(cb) { raw.end(); cb(); },
  });
  raw.on('data', (b) => { recv.push(Buffer.from(b)); d.push(b); });
  raw.on('end', () => d.push(null));
  raw.on('error', (e) => d.destroy(e));
  return { d, sent, recv };
}

// Join TLS records of type 22 (handshake) from the start of a byte stream and return the first handshake message.
function firstHandshake(buf) {
  let off = 0; const hs = [];
  while (off + 5 <= buf.length && buf[off] === 0x16) {
    const len = buf.readUInt16BE(off + 3); hs.push(buf.subarray(off + 5, off + 5 + len)); off += 5 + len;
  }
  const h = Buffer.concat(hs);
  return h.length >= 4 ? { type: h[0], body: h.subarray(4, 4 + h.readUIntBE(1, 3)), recordBytes: off } : null;
}
function extensions(body, start) {
  const out = {}; let o = start; const end = o + 2 + body.readUInt16BE(o); o += 2;
  while (o + 4 <= end) { const t = body.readUInt16BE(o), l = body.readUInt16BE(o + 2); out[t] = body.subarray(o + 4, o + 4 + l); o += 4 + l; }
  return out;
}
function parseClientHello(b) {
  let o = 2 + 32; o += 1 + b[o]; o += 2 + b.readUInt16BE(o); o += 1 + b[o];
  const ext = extensions(b, o);
  const groups = []; if (ext[0x0a]) for (let i = 2; i < ext[0x0a].length; i += 2) groups.push(ext[0x0a].readUInt16BE(i));
  const shares = []; if (ext[0x33]) { const k = ext[0x33]; for (let i = 2; i < k.length;) { const c = k.readUInt16BE(i), l = k.readUInt16BE(i + 2); shares.push([c, l]); i += 4 + l; } }
  const versions = []; if (ext[0x2b]) for (let i = 1; i < ext[0x2b].length; i += 2) versions.push(ext[0x2b].readUInt16BE(i));
  return { groups, shares, versions };
}
function parseServerHello(b) {
  const random = b.subarray(2, 34);
  const hrr = random.toString('hex') === 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';
  let o = 34; o += 1 + b[o]; const suite = b.readUInt16BE(o); o += 3;
  const ext = extensions(b, o);
  const ks = ext[0x33]; const ver = ext[0x2b]?.readUInt16BE(0);
  return { hrr, suite, version: ver, group: ks ? ks.readUInt16BE(0) : null, shareLen: ks && ks.length > 2 ? ks.readUInt16BE(2) : 0 };
}

async function probe(label, host, port, opts, { postgres = false } = {}) {
  const raw = net.connect({ host, port });
  await new Promise((res, rej) => { raw.once('connect', res); raw.once('error', rej); });
  if (postgres) { // SSLRequest: length 8, code 80877103; server answers 'S'
    raw.write(Buffer.from([0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]));
    const r = await new Promise((res) => raw.once('data', res));
    if (r[0] !== 0x53) throw new Error('server refused SSL');
  }
  const { d, sent, recv } = recordingDuplex(raw);
  const result = await new Promise((res) => {
    const s = tls.connect({ socket: d, servername: host, ...opts }, () => { res({ ok: s.authorized, protocol: s.getProtocol(), cipher: s.getCipher().name, cert: s.getPeerCertificate().subject?.CN }); s.end(); });
    s.on('error', (e) => res({ ok: false, error: e.code || e.message }));
    setTimeout(() => res({ ok: false, error: 'timeout' }), 8000);
  });
  raw.destroy();
  const ch = firstHandshake(Buffer.concat(sent)); const sh = firstHandshake(Buffer.concat(recv));
  const c = parseClientHello(ch.body);
  console.log(`\n=== ${label}`);
  console.log(`client offered (${opts.ecdhCurve ?? 'Node default groups'}):`);
  console.log(`  supported_groups : ${c.groups.map(g).join(', ')}`);
  console.log(`  key_share        : ${c.shares.map(([k, l]) => `${GROUPS[k] ?? k} ${l} B`).join(', ')}`);
  console.log(`  ClientHello      : ${ch.recordBytes} B on the wire; first 16 B ${Buffer.concat(sent).subarray(0, 16).toString('hex')}`);
  if (sh && sh.type === 2) {
    const s = parseServerHello(sh.body);
    console.log(`server answered (ServerHello${s.hrr ? ' = HelloRetryRequest' : ''}):`);
    console.log(`  version          : ${s.version === 0x0304 ? 'TLS 1.3 (0x0304)' : '0x' + (s.version ?? 0).toString(16)}`);
    console.log(`  cipher suite     : ${SUITES[s.suite] ?? '0x' + s.suite.toString(16)}`);
    console.log(`  SELECTED GROUP   : ${s.group != null ? g(s.group) : 'none'}${s.shareLen ? `, server key_share ${s.shareLen} B` : ''}`);
  } else console.log(`server answered: no ServerHello (alert ${Buffer.concat(recv).subarray(0, 7).toString('hex')})`);
  console.log(`handshake result : ${result.ok ? 'OK, certificate verified' : 'FAILED ' + result.error}${result.protocol ? `, ${result.protocol} ${result.cipher}, cert CN=${result.cert}` : ''}`);
}

console.log(`Wire-level TLS handshake capture  ${new Date().toISOString()}  Node ${process.version}, OpenSSL ${process.versions.openssl}`);
const SITE = 'spill-the-tea-jet.vercel.app';
await probe('Vercel edge, Node default groups (what a normal client offers)', SITE, 443, {});
await probe('Vercel edge, hybrid only', SITE, 443, { ecdhCurve: 'X25519MLKEM768', minVersion: 'TLSv1.3' });
await probe('Vercel edge, pure ML-KEM-768 only (negative)', SITE, 443, { ecdhCurve: 'MLKEM768', minVersion: 'TLSv1.3' });
await probe('Google sign-in, Node default groups', 'oauth2.googleapis.com', 443, {});
if (process.env.DATABASE_URL) {
  const host = new URL(process.env.DATABASE_URL).hostname;
  const suffix = host.split('.').slice(-4).join('.');
  const { databaseTlsOptions } = await import(new URL('../../../backend/tlsPolicy.js', import.meta.url));
  const realLog = console.log; console.log = (...a) => realLog(...a.map((x) => typeof x === 'string' ? x.split(host).join('*.' + suffix) : x));
  await probe(`Neon *.${suffix}:5432, the app's own databaseTlsOptions()`, host, 5432, databaseTlsOptions(), { postgres: true });
  await probe(`Neon *.${suffix}:5432, classical X25519 only (what we no longer allow)`, host, 5432, { ecdhCurve: 'X25519', minVersion: 'TLSv1.3' }, { postgres: true });
  console.log = realLog;
}
