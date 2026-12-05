#!/usr/bin/env node
// npm run pq-coldwarm -- [runs] [outDir]   (checklist V-PERF-01/02, docs/verification-checklist.md)
//
// Cold vs warm cost of every crypto operation the API uses, the way a Vercel Serverless Function sees it:
//   cold = a brand-new Node process (like a fresh function instance): module import + the FIRST call
//   warm = the same operation again in that process (median of WARM_OPS calls)
// Each cold run is a separate child process, so nothing is cached between runs. Also records memory
// (RSS / heap) and the size of the files the function ships (bundle footprint).
// Keys are generated in memory per run; nothing is written except the result files. No network.
import { spawnSync } from 'node:child_process';
import { mkdirSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const WARM_OPS = 30;
const ROOT = fileURLToPath(new URL('..', import.meta.url));

// ---------------------------------------------------------------- child: boot only (start-up cost)
if (process.argv[2] === '--boot') {
  process.env.DATA_KEY = 'x';
  await import('../backend/crypto.js');
  await import('../backend/pq/dualSign.js');
  process.exit(0);
}

// ---------------------------------------------------------------- child: one cold process
if (process.argv[2] === '--child') {
  const t0 = performance.now();
  const crypto = await import('node:crypto');
  const { randomBytes } = crypto;
  process.env.DATA_KEY = randomBytes(32).toString('base64');
  process.env.PEPPER = randomBytes(32).toString('base64');
  const { encrypt, decrypt } = await import('../backend/crypto.js');
  const { generateKeySet, signArtifact } = await import('../backend/pq/dualSign.js');
  const importMs = performance.now() - t0;
  const rss0 = process.memoryUsage().rss;

  const kem = crypto.generateKeyPairSync('ml-kem-768');
  const peer = crypto.generateKeyPairSync('x25519');
  const keys = generateKeySet();
  const msg = Buffer.from('role-grant user:42 moderator v3');
  const ct = crypto.encapsulate(kem.publicKey).ciphertext;
  const mldsaSig = crypto.sign(null, msg, keys.mldsa.privateKey);
  const slhSig = crypto.sign(null, msg, keys.slhdsa.privateKey);
  const stored = encrypt('student@example.edu');

  const ops = {
    'ML-KEM-768 keygen': () => crypto.generateKeyPairSync('ml-kem-768'),
    'ML-KEM-768 encapsulate': () => crypto.encapsulate(kem.publicKey),
    'ML-KEM-768 decapsulate': () => crypto.decapsulate(kem.privateKey, ct),
    'X25519 keygen + ECDH': () => {
      const a = crypto.generateKeyPairSync('x25519'); // the classical half of X25519MLKEM768
      return crypto.diffieHellman({ privateKey: a.privateKey, publicKey: peer.publicKey });
    },
    'ML-DSA-65 sign': () => crypto.sign(null, msg, keys.mldsa.privateKey),
    'ML-DSA-65 verify': () => crypto.verify(null, msg, keys.mldsa.publicKey, mldsaSig),
    'SLH-DSA-SHA2-192s sign': () => crypto.sign(null, msg, keys.slhdsa.privateKey),
    'SLH-DSA-SHA2-192s verify': () => crypto.verify(null, msg, keys.slhdsa.publicKey, slhSig),
    'Dual-sign role grant (both)': () => signArtifact(
      { env: 'local', type: 'role-grant', subject: 'user:42', version: 3, payload: { role: 'moderator' } },
      { mldsa: keys.mldsa.privateKey, slhdsa: keys.slhdsa.privateKey },
    ),
    'AES-256-GCM encrypt': () => encrypt('student@example.edu'),
    'AES-256-GCM decrypt': () => decrypt(stored),
  };

  const result = { importMs, ops: {} };
  for (const [name, fn] of Object.entries(ops)) {
    let s = performance.now();
    fn();
    const first = performance.now() - s;
    const slow = name.startsWith('SLH-DSA-SHA2-192s sign') || name.startsWith('Dual-sign');
    const n = slow ? 3 : WARM_OPS; // SLH-DSA signing is ~0.5 s each
    const times = [];
    for (let i = 0; i < n; i += 1) {
      s = performance.now();
      fn();
      times.push(performance.now() - s);
    }
    times.sort((a, b) => a - b);
    result.ops[name] = { first, warm: times[Math.floor(times.length / 2)] };
  }
  const mem = process.memoryUsage();
  result.rssMb = mem.rss / 2 ** 20;
  result.rssGrowthMb = (mem.rss - rss0) / 2 ** 20;
  result.heapMb = mem.heapUsed / 2 ** 20;
  process.stdout.write(JSON.stringify(result));
  process.exit(0);
}

// ---------------------------------------------------------------- parent: run N cold processes
const runs = Number(process.argv[2] || 5);
const outDir = process.argv[3] || join('evidence', 'performance', `${new Date().toISOString().slice(0, 10)}-pq-coldwarm`);
mkdirSync(outDir, { recursive: true });

const median = (xs) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
const results = [];
for (let i = 0; i < runs; i += 1) {
  // Start-up alone: a new Node process that only loads the crypto modules, then exits.
  const s = performance.now();
  const boot = spawnSync(process.execPath, [fileURLToPath(import.meta.url), '--boot'], { cwd: ROOT });
  const bootMs = performance.now() - s;
  if (boot.status !== 0) throw new Error(`boot run ${i + 1} failed: ${boot.stderr}`);
  const r = spawnSync(process.execPath, [fileURLToPath(import.meta.url), '--child'], { encoding: 'utf8', cwd: ROOT });
  if (r.status !== 0) throw new Error(`cold run ${i + 1} failed: ${r.stderr}`);
  results.push({ ...JSON.parse(r.stdout), bootMs });
  process.stderr.write(`cold run ${i + 1}/${runs} done\n`);
}

// Bundle footprint: what api/index.js pulls in at runtime (backend, keys, runtime dependencies).
function dirSize(path) {
  try {
    const st = statSync(path);
    if (!st.isDirectory()) return st.size;
    return readdirSync(path).reduce((sum, name) => sum + dirSize(join(path, name)), 0);
  } catch {
    return 0;
  }
}
const pkg = JSON.parse((await import('node:fs')).readFileSync(join(ROOT, 'package.json'), 'utf8'));
const footprint = {
  'backend/ (all files incl. tests: upper bound)': dirSize(join(ROOT, 'backend')),
  'keys/ (PQ public trust stores)': dirSize(join(ROOT, 'keys')),
  ...Object.fromEntries(Object.keys(pkg.dependencies).map((d) => [`node_modules/${d}`, dirSize(join(ROOT, 'node_modules', d))])),
  'PQ library (none: node:crypto / OpenSSL 3.5)': 0,
};

const opNames = Object.keys(results[0].ops);
const rows = opNames.map((name) => ({
  name,
  cold: median(results.map((r) => r.ops[name].first)),
  warm: median(results.map((r) => r.ops[name].warm)),
}));
const f = (n) => n.toFixed(3);
const kb = (b) => (b / 1024).toFixed(1);

const md = [
  `# PQ cold vs warm benchmark (${new Date().toISOString()})`,
  '',
  `Node ${process.version}, OpenSSL ${process.versions.openssl}, ${process.platform}/${process.arch}. ${runs} cold processes; warm = median of ${WARM_OPS} calls (3 for SLH-DSA signing).`,
  '',
  `| Process start-up | Median (ms) |`,
  `|---|---:|`,
  `| New Node process: spawn → crypto modules loaded → exit | ${f(median(results.map((r) => r.bootMs)))} |`,
  `| Import crypto modules (backend/crypto.js, pq/dualSign.js) | ${f(median(results.map((r) => r.importMs)))} |`,
  '',
  '| Operation | Cold first call (ms) | Warm median (ms) | Cold / warm |',
  '|---|---:|---:|---:|',
  ...rows.map((r) => `| ${r.name} | ${f(r.cold)} | ${f(r.warm)} | ${(r.cold / r.warm).toFixed(1)}× |`),
  '',
  '| Memory (median of cold runs) | MB |',
  '|---|---:|',
  `| RSS at end | ${median(results.map((r) => r.rssMb)).toFixed(1)} |`,
  `| RSS growth during PQ work | ${median(results.map((r) => r.rssGrowthMb)).toFixed(1)} |`,
  `| JS heap used | ${median(results.map((r) => r.heapMb)).toFixed(1)} |`,
  '',
  '| Bundle footprint (direct runtime dependencies, unpacked; Vercel traces only imported files) | KB |',
  '|---|---:|',
  ...Object.entries(footprint).map(([k, v]) => `| ${k} | ${kb(v)} |`),
  '',
].join('\n');

const csv = ['operation,cold_ms,warm_ms', ...rows.map((r) => `"${r.name}",${f(r.cold)},${f(r.warm)}`)].join('\n');
writeFileSync(join(outDir, 'pq-coldwarm.md'), md);
writeFileSync(join(outDir, 'pq-coldwarm.csv'), `${csv}\n`);
writeFileSync(join(outDir, 'pq-coldwarm.json'), JSON.stringify({ runs: results, footprint }, null, 2));
console.log(md);
console.log(`Saved to ${outDir}`);
