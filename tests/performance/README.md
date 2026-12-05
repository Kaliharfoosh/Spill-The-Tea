# Read-only k6 performance suite

From the repository root with Node 24, project dependencies, and k6 on PATH:

```powershell
k6 version
npm run build
node tests/performance/run-local.mjs evidence/performance/local-run
```

Use a fresh output directory for each run. The runner serves the built homepage and the real Express routes on a random loopback port. It seeds a fresh in-memory PGlite database with the built-in demo posts and uses ephemeral encryption keys. The test sends only anonymous GET requests. Local fixture initialization creates schema and demo rows before traffic starts.

Each stage preflights `/api/health`, `/` and `/api/posts`. Load iterations fetch the homepage HTML and feed serially, then wait one second. The staircase starts with 5 VUs for 10 seconds, then runs 10, 25 and 50 VUs for 20 seconds each if the preceding stage passes. The approximate maximum at 50 VUs is 100 requests/s across both endpoints. This is a closed model and throughput drops if responses slow down.

The per-route p95 thresholds are 500 ms for the homepage and 800 ms for the feed. HTTP failures must stay below 1% and every response check must pass. Unexpected responses and 429, 503 or 504 abort the run. The homepage result measures HTML delivery only. The feed exercises the database query, content decryption and JSON response. Its response must declare `Cache-Control: no-store`. Per-route threshold tags exclude the preflight requests. Aggregate totals include them.

The runner saves each stage's console output, k6 JSON summary and database snapshots. Database evidence includes the number of completed application queries, p95 time at the local database client (including queueing), and fixture size. The runner also snapshots the PGlite connection, transaction and block counters, which may remain zero with the embedded adapter. Completed queries include the one feed preflight query in each stage.

## Hosted preview

The recorded Vercel preview shares the production Neon database. Before running on Vercel, provision a synthetic-data-only database for Preview, verify that the preview-specific database and runtime credentials point to it, and redeploy. Confirm the exact deployment origin and the project's effective function timeout, compute and concurrency settings, firewall rules, and Neon compute and connection limits. The repository sets a 10-second function maximum and a database pool maximum of three connections per function instance. Vercel documents Enterprise eligibility and advance approval for load tests. Confirm those with Vercel before preflight or load. [Vercel load-testing policy](https://vercel.com/kb/guide/what-s-vercel-s-policy-regarding-load-testing-deployments)

After those checks, use the immutable project preview URL and run the 5-VU smoke. The environment variable is an operator confirmation and does not independently verify deployment isolation. Stage limits can be reduced by running only the approved stages.

```powershell
$env:BASE_URL = 'https://spill-the-DEPLOYMENT-kaliharfooshs-projects.vercel.app'
$env:APPROVED_PREVIEW_ORIGIN = $env:BASE_URL
$env:PERF_VUS = '5'
New-Item -ItemType Directory -Force evidence/performance/preview | Out-Null
k6 run --no-usage-report --summary-export evidence/performance/preview/5-vus.json tests/performance/read-only.js 2>&1 |
  Tee-Object evidence/performance/preview/5-vus.txt
$LASTEXITCODE
```

For a passing smoke run and within the approved traffic window, repeat with 10, 25 and 50 VUs in that order and use distinct output filenames. Observe Vercel function invocations and status codes along with Neon compute CPU, active connections and query latency where available. Capture the preflight cache headers, and interpret a cached homepage separately from the uncached feed. Stop on throttling, database saturation or a failing stage. Authenticated and write workloads require separate approval and synthetic accounts.
