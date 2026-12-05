# PQ cold vs warm benchmark (2026-12-05T08:45:48.059Z)

Node v24.16.0, OpenSSL 3.5.6, win32/x64. 5 cold processes; warm = median of 30 calls (3 for SLH-DSA signing).

| Process start-up | Median (ms) |
|---|---:|
| New Node process: spawn → crypto modules loaded → exit | 44.180 |
| Import crypto modules (backend/crypto.js, pq/dualSign.js) | 3.967 |

| Operation | Cold first call (ms) | Warm median (ms) | Cold / warm |
|---|---:|---:|---:|
| ML-KEM-768 keygen | 0.082 | 0.031 | 2.6× |
| ML-KEM-768 encapsulate | 0.051 | 0.021 | 2.5× |
| ML-KEM-768 decapsulate | 0.103 | 0.026 | 4.0× |
| X25519 keygen + ECDH | 0.187 | 0.050 | 3.7× |
| ML-DSA-65 sign | 0.321 | 0.466 | 0.7× |
| ML-DSA-65 verify | 0.220 | 0.096 | 2.3× |
| SLH-DSA-SHA2-192s sign | 482.027 | 485.599 | 1.0× |
| SLH-DSA-SHA2-192s verify | 0.493 | 0.421 | 1.2× |
| Dual-sign role grant (both) | 486.399 | 487.977 | 1.0× |
| AES-256-GCM encrypt | 0.220 | 0.010 | 22.9× |
| AES-256-GCM decrypt | 0.213 | 0.012 | 17.0× |

| Memory (median of cold runs) | MB |
|---|---:|
| RSS at end | 43.2 |
| RSS growth during PQ work | 3.0 |
| JS heap used | 5.8 |

| Bundle footprint (direct runtime dependencies, unpacked; Vercel traces only imported files) | KB |
|---|---:|
| backend/ (all files incl. tests: upper bound) | 510.2 |
| keys/ (PQ public trust stores) | 3.0 |
| node_modules/bcryptjs | 109.7 |
| node_modules/express | 74.8 |
| node_modules/google-auth-library | 766.8 |
| node_modules/pg | 100.2 |
| node_modules/qrcode | 461.7 |
| node_modules/speakeasy | 67.7 |
| node_modules/zod | 6004.8 |
| PQ library (none: node:crypto / OpenSSL 3.5) | 0.0 |
