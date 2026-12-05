# Documentation index

Start with [architecture.md](architecture.md). File names stay flat because code comments link to
them (for example `docs/runbook.md`).

## Overview and planning
| File | Contents |
|---|---|
| [architecture.md](architecture.md) | One-page architecture overview |
| [project-rules.md](project-rules.md) | Team rules: stack, Git/CI, the numbered privacy rules cited in code as "project rule N" |
| [security-architecture.svg](security-architecture.svg) / [.png](security-architecture.png) | Architecture diagram |
| [screenshots/](screenshots/) | In-app screenshots used in the main README (local build, synthetic test accounts) |
| [PLAN.html](PLAN.html) | Delivery plan and work packages |
| [TASKS.md](TASKS.md) | Team task briefs |
| [GLOSSARY.html](GLOSSARY.html) | Terms used in the project |

## Security design
| File | Contents |
|---|---|
| [threat-model.md](threat-model.md) | STRIDE threat model, assets and mitigations |
| [permissions.md](permissions.md) | The four roles and what each may do (RBAC) |
| [accounts.md](accounts.md) | Sign-in (Google, staff password), sessions, roles |
| [mfa.md](mfa.md) | TOTP MFA, recovery codes, step-up |
| [crypto.md](crypto.md) | AES-256-GCM encryption and HMAC tags |
| [data-model.md](data-model.md) | Tables and database-enforced rules |
| [db-roles.md](db-roles.md) | Database roles and grants |
| [tls.md](tls.md) | TLS in transit, hybrid post-quantum key exchange |

## Post-quantum cryptography
| File | Contents |
|---|---|
| [tls-pqc-plan.html](tls-pqc-plan.html) | PQ TLS plan |
| [pq-experiment.md](pq-experiment.md) | PQ TLS experiment and benchmark |
| [pq-signatures-plan.md](pq-signatures-plan.md) / [pq-signatures.md](pq-signatures.md) | Dual-signed role grants and audit checkpoints |
| [pq-kem-audit.md](pq-kem-audit.md) | ML-KEM sealed account details with an offline key |

## Operations and contingency
| File | Contents |
|---|---|
| [runbook.md](runbook.md) | Incident runbook: first hour, scenarios A to H |
| [continuity.md](continuity.md) | Backup, restore and business continuity |
| [key-rotation.md](key-rotation.md) | Rotating `DATA_KEY` |

## Verification
| File | Contents |
|---|---|
| [verification-checklist.md](verification-checklist.md) | Report verification IDs and PASS criteria |
