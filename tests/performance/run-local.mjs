import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { once } from 'node:events';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { PGlite } from '@electric-sql/pglite';

// Use fresh fixture keys and the in-memory test adapter. No .env is loaded.
delete process.env.DATABASE_URL;
delete process.env.DEMO_PASSWORD;
delete process.env.DATA_KEY_VERSION;
process.env.NODE_ENV = 'test';
process.env.DATA_KEY = randomBytes(32).toString('base64');
process.env.PEPPER = randomBytes(32).toString('base64');

const { default: app } = await import('../../backend/app.js');
const { useTestDb } = await import('../../backend/db/connection.js');
const { SCHEMA } = await import('../../backend/db/schema.js');
const { seed } = await import('../../backend/db/seed.js');

const output = resolve(process.argv[2] || 'evidence/performance/local');
await mkdir(output, { recursive: true });
const dist = fileURLToPath(new URL('../../frontend/dist/', import.meta.url));
const script = fileURLToPath(new URL('./read-only.js', import.meta.url));
const db = new PGlite();
let server;
let feedQueries = [];

const measuredDb = {
  async query(sql, params) {
    const started = performance.now();
    const result = await db.query(sql, params);
    feedQueries.push(performance.now() - started);
    return result;
  },
};

async function snapshot() {
  const { rows: [row] } = await db.query(`
    SELECT numbackends, xact_commit, xact_rollback, blks_read, blks_hit,
           (SELECT count(*)::int FROM posts WHERE status = 'served') AS served_posts,
           (SELECT count(*)::int FROM posts) AS total_posts
    FROM pg_stat_database WHERE datname = current_database()
  `);
  return row;
}

try {
  await db.exec(SCHEMA);
  await seed(db);
  useTestDb(measuredDb);
  const web = express();
  web.use(express.static(dist));
  web.use((req, res, next) => {
    if (req.method !== 'GET' || !['/api/health', '/api/posts'].includes(req.path)) {
      return res.sendStatus(404);
    }
    next();
  });
  web.use(app);
  server = web.listen(0, '127.0.0.1');
  await once(server, 'listening');

  for (const vus of [5, 10, 25, 50]) {
    const before = await snapshot();
    feedQueries = [];
    const started = new Date().toISOString();
    const child = spawn('k6', [
      'run', '--address', '127.0.0.1:0', '--no-usage-report', '--quiet', '--no-color',
      '--summary-export', resolve(output, `${vus}-vus.json`), script,
    ], {
      env: {
        SystemRoot: process.env.SystemRoot,
        Path: process.env.Path,
        TEMP: process.env.TEMP,
        BASE_URL: `http://127.0.0.1:${server.address().port}`,
        PERF_VUS: String(vus),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let log = '';
    for (const stream of [child.stdout, child.stderr]) {
      stream.setEncoding('utf8');
      stream.on('data', (chunk) => { log += chunk; });
    }
    const [exitCode] = await once(child, 'close');
    const ended = new Date().toISOString();
    const after = await snapshot();
    const sorted = feedQueries.sort((a, b) => a - b);
    const database = {
      completedQueries: sorted.length,
      clientP95Ms: sorted[Math.ceil(sorted.length * 0.95) - 1] ?? null,
    };
    await writeFile(resolve(output, `${vus}-vus.txt`), log);
    await writeFile(resolve(output, `${vus}-vus-db.json`),
      JSON.stringify({ started, ended, exitCode, database, before, after }, null, 2));
    console.log(`${vus} VUs: k6 exit ${exitCode} (${output})`);
    if (exitCode !== 0) {
      console.error(log);
      process.exitCode = 1;
      break;
    }
  }
} finally {
  if (server) await new Promise((done) => server.close(done));
  await db.close();
}
