# Spill the Tea k6 performance report

**5 December 2026, Cairo time.** The anonymous homepage and feed passed a local baseline from 5 to 50 virtual users. The run used k6 2.4.0, Node 24.16.0 and the checked-out `habiba` working tree at `aa6b948`, including the existing local changes. The test served the built frontend and real Express API on the same Windows machine as k6, with an isolated in-memory PGlite database containing six synthetic posts, five served.

## Initial baseline

| VUs | Stage | Homepage p95 | Feed p95 | Total requests | Requests/s | HTTP errors | Checks passed |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 5 | 10 s smoke | 3.17 ms | 4.64 ms | 103 | 10.20 | 0% | 412/412 |
| 10 | 20 s | 2.57 ms | 3.78 ms | 403 | 20.06 | 0% | 1,612/1,612 |
| 25 | 20 s | 3.66 ms | 5.11 ms | 1,003 | 49.90 | 0% | 4,012/4,012 |
| 50 | 20 s | 6.38 ms | 9.83 ms | 2,003 | 99.47 | 0% | 8,012/8,012 |

The homepage request measured delivery of the built HTML shell. It did not load browser assets or run React. The local cache header was `public, max-age=0` and no CDN was involved. The feed used `Cache-Control: no-store` and processed a real SQL query, content decryption and JSON serialization. Each stage started with three preflight GETs, included in total requests and checks but excluded from the two p95 columns. This short, paced workload establishes local behavior for five served posts. It leaves hosted capacity, cold starts, browser experience and authenticated workloads unmeasured.

Raw logs, k6 JSON summaries and database snapshots are in [the initial run](2026-12-05-local).

## Repeat run with database timing

All four stages passed again. At 50 VUs the repeat run reached 99.57 requests/s with zero HTTP failures and 8,012 of 8,012 checks passing. Homepage p95 was 4.48 ms and feed p95 was 5.88 ms.

| VUs | Completed feed queries | Database client p95 |
| ---: | ---: | ---: |
| 5 | 51 | 1.51 ms |
| 10 | 201 | 1.14 ms |
| 25 | 501 | 1.04 ms |
| 50 | 1,001 | 0.83 ms |

Database timing includes the embedded client's queueing and one feed preflight query per stage. PGlite's connection, transaction and block statistics returned zeros throughout, so those counters could not establish utilization. The fixture contained five served posts before and after every stage. The timing results come from one short local repetition and do not establish a trend as concurrency rises. [Repeat run evidence](2026-12-05-measured)

## Hosted status

No hosted traffic was generated. The recorded `habiba` preview used the production Neon database. The current deployment's account approval, database isolation and live capacity limits were not verified. Vercel requires Enterprise eligibility and prior approval for load tests. The repository configures a 10-second function maximum and a three-connection application pool per function instance. Provider ceilings are separate from the capacity of this deployment. [Vercel policy](https://vercel.com/kb/guide/what-s-vercel-s-policy-regarding-load-testing-deployments) · [Vercel function limits](https://vercel.com/docs/functions/limitations)

To run the hosted baseline, point the Preview environment at a database seeded only with synthetic data and redeploy. Verify the immutable deployment URL, provider approval, and actual Vercel and Neon limits. Run the documented 5-VU command during the approved test window, then repeat for 10, 25 and 50 VUs while checks pass and the approved traffic budget allows it. Export Vercel and Neon metrics for the same window. [Reproduction commands](../../tests/performance/README.md) · [Preview database evidence](../3.3-preview-hybrid-tls.txt)
