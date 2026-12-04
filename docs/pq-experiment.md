# Experiment: what does post-quantum TLS cost a serverless app? (WP 3.3)

**Question.** Spill The Tea's database link accepts only the hybrid post-quantum group `X25519MLKEM768` (see `docs/tls.md` section 7). Does that make connections slower or bigger, and does it matter compared with everything else a request does?

**Short answer.** The hybrid handshake sends about 1.2 KB more in each direction and takes about 1 ms longer (under 2%, inside the normal variation). Opening a database connection costs about 6 times as much as a query on an open one, so reusing connections (T8) matters far more than the choice of key exchange.

## Method

`npm run pq-bench` (`scripts/pq-bench.js`) runs from a laptop with Node 24.16.0 / OpenSSL 3.5.6:

1. **TLS handshake only**, against the live site (Vercel edge) and Neon. For each of six TLS 1.3 groups it opens a TCP connection, then times the TLS handshake and counts the bytes sent and received. For Neon it first sends the Postgres `SSLRequest`, as `pg` does. Each attempt offers **one group only**, so a successful handshake proves that group was used. The certificate is verified every time.
2. **Full connection to Neon** with the app's own `poolOptions()` (TCP + TLS + SCRAM login), comparing X25519 with `X25519MLKEM768`.
3. **`SELECT 1` on an already open connection**, which is what a request costs when the pool reuses a connection.

Groups are measured in round-robin order (one of each per round, 30 rounds), so network changes during the run affect every group equally. Results show the median and the 90th percentile. Raw samples: `evidence/3.3-pq-bench.csv`; full output: `evidence/3.3-pq-bench.txt`.

Run it again (takes about 2 minutes; Neon is included only when `DATABASE_URL` is set):

```
npm run pq-bench -- 30 evidence/3.3-pq-bench.csv
```

## Results (4 Dec 2026, 30 rounds)

![Hybrid post-quantum TLS: about 1.2 KB more per handshake, no measurable time cost](../evidence/3.3-pq-bench-chart.png)

Chart files: `evidence/3.3-pq-bench-chart.png` (for the report and slides) and `evidence/3.3-pq-bench-chart.svg` (scales without blurring).

**TLS 1.3 handshake only**

| Server | Group | Median ms | p90 ms | Bytes sent | Bytes received |
|--------|-------|-----------|--------|-----------:|---------------:|
| Vercel edge | X25519 (classical) | 111.0 | 115.0 | 254 | 4,660 |
| Vercel edge | P-256 (classical) | 111.2 | 113.1 | 287 | 4,693 |
| Vercel edge | **X25519MLKEM768 (hybrid)** | **112.2** | 114.3 | **1,430** | **5,748** |
| Neon | X25519 (classical) | 59.9 | 62.4 | 288 | 4,590 |
| Neon | P-256 (classical) | 59.4 | 63.0 | 321 | 4,623 |
| Neon | **X25519MLKEM768 (hybrid)** | **61.0** | 62.9 | **1,464** | **5,678** |

`SecP256r1MLKEM768`, `SecP384r1MLKEM1024` and pure `MLKEM768` failed 30/30 on both servers: neither offers them.

**Neon, with the app's settings**

| Test | X25519 median (p90) | X25519MLKEM768 median (p90) |
|------|--------------------|-----------------------------|
| Full connection (TCP + TLS + login) | 345.5 ms (354.4) | 346.8 ms (358.0) |
| `SELECT 1` on an open connection | 56.1 ms (57.5) | 55.6 ms (57.5) |

## What the numbers mean

1. **The extra bytes are exactly the ML-KEM-768 sizes.** The client sends 1,176 more bytes: its key share grows from a 32-byte X25519 key to 1,216 bytes (the 1,184-byte ML-KEM public key plus the X25519 key). The server sends 1,088 more bytes: the ML-KEM-768 ciphertext. Both match FIPS 203.
2. **No extra round trip.** Each handshake takes about one round trip (Neon: about 56 ms, the same as one query). The largest flight, about 5.7 KB from the server, still fits in TCP's first send window (about 14 KB, RFC 6928), so TCP never has to wait for an acknowledgement. That is why the hybrid handshake costs about 1 ms, not a whole round trip.
3. **The handshake is a small part of a new connection.** A full Neon connection costs about 346 ms (about 6 round trips: TCP, SSLRequest, TLS, login), and the hybrid group doesn't change that. A query on an open connection costs about 56 ms (one round trip). Keeping idle connections for 60 s (T8) saves about 290 ms on a warm request; switching back to classical TLS would save about 1 ms.
4. **Only one hybrid group works in practice.** Both Vercel and Neon support `X25519MLKEM768` and nothing else post-quantum. Pinning exactly this group is therefore the right choice, but it also means that if Neon ever removed it, the database connection would fail. That is caught by `/api/health` and `npm run tls-check`, and reversed by rolling back the deployment (runbook).

## Limitations

- Measured from one laptop far from Frankfurt (round trip about 56 ms). In production, Vercel `fra1` and Neon `eu-central-1` are both in Frankfurt (round trip about 1–2 ms), so every absolute number is much smaller there. The comparison between groups should stay the same; measuring from inside a Vercel function would need a new protected endpoint, which was left out.
- 30 rounds from one home network. The differences between groups (about 1 ms) are smaller than the p90 spread, so we report "no measurable difference" rather than an exact cost.
- Client CPU time for ML-KEM is included in the handshake time but not measured on its own. It is far below a millisecond on a modern CPU.
- Certificates were classical (RSA) on both servers. Post-quantum certificates (ML-DSA) would add several KB per certificate and could overflow TCP's first window, adding a round trip. That is the open problem for the next step, not something this app faces today.
