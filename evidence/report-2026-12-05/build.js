// Builds the Spill The Tea technical report (FFM-style evidence pack) as a .docx.
const fs = require('fs');
const path = require('path');
const {
  Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, ImageRun, AlignmentType,
  HeadingLevel, WidthType, ShadingType, BorderStyle, PageBreak, TableOfContents, Footer, Header,
  PageNumber, LevelFormat, ExternalHyperlink, TabStopType,
} = require('docx');

const ROOT = process.argv[2];
const OUT = process.argv[3];
const EV = path.join(ROOT, 'evidence');
const RUN = path.join(EV, 'report-2026-12-05');
const FIG = path.join(RUN, 'figures');
const read = (p) => fs.readFileSync(p, 'utf8');

const W = 9026; // A4 content width in DXA with 1" margins
const FONT = 'Calibri';
const MONO = 'Consolas';
const ACCENT = '1F3864';

// ---------- helpers ----------
function runs(text, base = {}) {
  // **bold** and `code` inline markup
  const out = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(new TextRun({ text: text.slice(last, m.index), ...base }));
    const t = m[0];
    if (t.startsWith('**')) out.push(new TextRun({ text: t.slice(2, -2), bold: true, ...base }));
    else out.push(new TextRun({ text: t.slice(1, -1), font: MONO, size: (base.size || 22) - 2, ...base, }));
    last = m.index + t.length;
  }
  if (last < text.length) out.push(new TextRun({ text: text.slice(last), ...base }));
  return out;
}
const P = (text, opts = {}) => new Paragraph({ children: runs(text, opts.run || {}), spacing: { after: 120, line: 276 }, alignment: opts.align, ...opts.p });
const H1 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun(t)], pageBreakBefore: true });
const H1n = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun(t)] });
const H2 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun(t)] });
const H3 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun(t)] });
const B = (t, level = 0) => new Paragraph({ numbering: { reference: 'bullets', level }, children: runs(t), spacing: { after: 60 } });
const N = (t, ref = 'steps') => new Paragraph({ numbering: { reference: ref, level: 0 }, children: runs(t), spacing: { after: 60 } });
const BR = () => new Paragraph({ children: [new PageBreak()] });

let tableNo = 0, figNo = 0;
const tableList = [], figList = [];
function caption(kind, text) {
  const n = kind === 'Table' ? ++tableNo : ++figNo;
  (kind === 'Table' ? tableList : figList).push(`${kind} ${n}: ${text}`);
  return new Paragraph({
    children: [new TextRun({ text: `${kind} ${n}: `, bold: true, size: 20, color: ACCENT }), new TextRun({ text, italics: true, size: 20 })],
    spacing: { before: kind === 'Table' ? 160 : 60, after: kind === 'Table' ? 80 : 200 }, keepNext: kind === 'Table',
    alignment: kind === 'Figure' ? AlignmentType.CENTER : AlignmentType.LEFT,
  });
}
const border = { style: BorderStyle.SINGLE, size: 4, color: 'A6A6A6' };
const borders = { top: border, bottom: border, left: border, right: border };
function cell(text, width, { head = false, fill, mono = false, bold = false } = {}) {
  const paras = String(text).split('\n').map((line) => new Paragraph({
    children: runs(line, { size: mono ? 16 : 18, bold: head || bold, color: head ? 'FFFFFF' : undefined, font: mono ? MONO : undefined }),
    spacing: { after: 20 },
  }));
  return new TableCell({
    borders, width: { size: width, type: WidthType.DXA },
    shading: head ? { fill: ACCENT, type: ShadingType.CLEAR, color: 'auto' } : fill ? { fill, type: ShadingType.CLEAR, color: 'auto' } : undefined,
    margins: { top: 50, bottom: 50, left: 90, right: 90 }, children: paras,
  });
}
function T(title, headers, rows, widths, opts = {}) {
  const total = widths.reduce((a, b) => a + b, 0);
  const scaled = widths.map((w) => Math.round((w / total) * W));
  scaled[scaled.length - 1] += W - scaled.reduce((a, b) => a + b, 0);
  const trs = [new TableRow({ tableHeader: true, children: headers.map((h, i) => cell(h, scaled[i], { head: true })) })];
  rows.forEach((r, ri) => trs.push(new TableRow({
    children: r.map((c, i) => cell(c, scaled[i], { fill: ri % 2 ? 'F2F5FA' : undefined, mono: opts.monoCols?.includes(i), bold: opts.boldFirst && i === 0 })),
  })));
  const out = [];
  if (title) out.push(caption('Table', title));
  out.push(new Table({ width: { size: W, type: WidthType.DXA }, columnWidths: scaled, rows: trs }));
  out.push(new Paragraph({ children: [], spacing: { after: 120 } }));
  return out;
}
function KV(title, pairs) {
  return T(title, ['Item', 'Details'], pairs, [28, 72], { boldFirst: true });
}
function pngSize(file) {
  const b = fs.readFileSync(file);
  return { w: b.readUInt32BE(16), h: b.readUInt32BE(20) };
}
function FIGURE(file, text, maxIn = 6.27) {
  const { w, h } = pngSize(file);
  const maxPx = maxIn * 96;
  const scale = Math.min(1, maxPx / w, (8.3 * 96) / h);
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 120, after: 40 },
      children: [new ImageRun({ type: 'png', data: fs.readFileSync(file), transformation: { width: Math.round(w * scale), height: Math.round(h * scale) },
        altText: { title: text, description: text, name: path.basename(file) } })] }),
    caption('Figure', text),
  ];
}
function CODE(lines, label) {
  const arr = Array.isArray(lines) ? lines : lines.split(/\r?\n/);
  const out = [];
  if (label) out.push(new Paragraph({ children: [new TextRun({ text: label, bold: true, size: 18, color: '595959' })], spacing: { before: 80, after: 20 }, keepNext: true }));
  arr.forEach((l, i) => out.push(new Paragraph({
    children: [new TextRun({ text: l.length ? l.replace(/\t/g, '    ') : ' ', font: MONO, size: 16 })],
    shading: { fill: 'F3F3F3', type: ShadingType.CLEAR, color: 'auto' },
    spacing: { after: 0, line: 240 }, keepLines: true, keepNext: i < arr.length - 1 && arr.length < 30,
    border: { left: { style: BorderStyle.SINGLE, size: 12, color: '2E75B6', space: 6 } },
    indent: { left: 120 },
  })));
  out.push(new Paragraph({ children: [], spacing: { after: 120 } }));
  return out;
}
const CALLOUT = (title, text, fill = 'E8F1FB', edge = '2E75B6') => new Paragraph({
  children: [new TextRun({ text: title + ' ', bold: true }), ...runs(text)],
  shading: { fill, type: ShadingType.CLEAR, color: 'auto' },
  border: { left: { style: BorderStyle.SINGLE, size: 24, color: edge, space: 8 } },
  spacing: { before: 120, after: 160, line: 276 }, indent: { left: 160, right: 120 },
});
const ev = (f) => read(path.join(EV, f)).trimEnd().split(/\r?\n/);
const rv = (f) => read(path.join(RUN, f)).trimEnd().split(/\r?\n/);

// ---------- content ----------
const C = [];

// Cover
C.push(
  new Paragraph({ spacing: { before: 600, after: 120 }, alignment: AlignmentType.CENTER, children: [new TextRun({ text: 'BUE Data Privacy (26CSCN26H)', size: 28, color: '595959' })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 600 }, children: [new TextRun({ text: 'Coursework — Option 1: Secure & Privacy-Hardened Mini-Application', size: 24, color: '595959' })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 160 }, children: [new TextRun({ text: 'Spill The Tea', size: 64, bold: true, color: ACCENT })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 500 }, children: [new TextRun({ text: 'An anonymous campus tea board on a serverless cloud stack', size: 26, italics: true })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 80 }, children: [new TextRun({ text: 'Technical Report', size: 40, bold: true })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 600 }, children: [new TextRun({ text: 'Services, Security Controls and a Post-Quantum Cryptography Proof of Concept — Technical Evidence Pack', size: 26 })] }),
);
C.push(...T(null, ['Item', 'Details'], [
  ['Report date', '5 December 2026'],
  ['Deployed application', 'https://spill-the-tea-jet.vercel.app'],
  ['GitHub repository', 'https://github.com/Kaliharfoosh/Spill-The-Tea'],
  ['Code state examined', 'branch habiba, head 3aceb3c "Record production PQ rollout in build log", schema v12'],
  ['Runtime', 'Node.js v24.16.0, OpenSSL 3.5.6 (local) · nodejs24.x on Vercel fra1 (deployed)'],
], [30, 70], { boldFirst: true }));
C.push(new Paragraph({ children: [new TextRun({ text: 'Group Members', bold: true, size: 24 })], spacing: { before: 200, after: 80 } }));
C.push(...T(null, ['No.', 'Student', 'Student ID', 'Main work packages', 'GitHub branch'], [
  ['S1', 'Habiba Mohamed Harfoosh', '240639', 'Schema, permission matrix, sessions, Google sign-in, validation, headers, rate limits, WP 3.3 TLS/PQC, PQ signatures (PQ-ACIL), standards coverage', 'habiba'],
  ['S2', 'Mayan Tamer Nassar', '__________', 'AES-256-GCM crypto module, TOTP MFA, audit log and Admin console, runbook tooling, continuity drill, UI', 'mayan'],
  ['S3', 'Moaaz Mohamed Saeed', '__________', 'Threat model and risk register, encryption in transit (WP 3.3 owner), TLS documentation', 'moaaz'],
], [6, 22, 12, 46, 14]));

// Document info
C.push(H1n('Report Information'));
C.push(...KV('Document administrative information', [
  ['Project name', 'Spill The Tea (STT)'],
  ['Module', 'Data Privacy (26CSCN26H), British University in Egypt'],
  ['Report full title', 'Technical Report — Services, Security Controls and Post-Quantum Cryptography Proof of Concept'],
  ['Report short title', 'TechReport-PQC'],
  ['Document identifier', 'STT-TechReport-PQC-v1.0'],
  ['Report version', 'v1.0'],
  ['Evidence folder', 'SpillTheTea/evidence/ (new captures for this report in evidence/report-2026-12-05/)'],
  ['Authors', 'Habiba, Mayan, Moaaz'],
  ['Status', 'draft for team review'],
]));
C.push(CALLOUT('Evidence rule.', 'Every claim in this report points to a file, commit, test or evidence capture in the repository. Test suites, the PQC attack proofs, the TLS probe and the live production checks were re-run on 5 Dec 2026 for this report; their raw outputs are in `evidence/report-2026-12-05/` and are reproduced as figures and in Appendix C. One unit test failed in the full run; it is reported as found (Section 9.3).'));

// TOC
C.push(H1n('Table of Contents'));
C.push(new TableOfContents('Table of Contents', { hyperlink: true, headingStyleRange: '1-2' }));
C.push(P('(If the table above is empty, right-click it in Word and choose Update Field.)', { run: { italics: true, size: 18, color: '808080' } }));

// Abbreviations
C.push(H1('List of Abbreviations'));
C.push(...T(null, ['Abbreviation', 'Meaning'], [
  ['AAD', 'Additional Authenticated Data (AES-GCM)'], ['AES-GCM', 'Advanced Encryption Standard, Galois/Counter Mode'],
  ['ASVS', 'OWASP Application Security Verification Standard (we target Level 2)'], ['CBOM', 'Cryptographic Bill of Materials'],
  ['CDN', 'Content Delivery Network'], ['CI', 'Continuous Integration (GitHub Actions)'], ['CSP', 'Content Security Policy'],
  ['CSRF', 'Cross-Site Request Forgery'], ['FIPS', 'US Federal Information Processing Standard'], ['HMAC', 'Hash-based Message Authentication Code'],
  ['HNDL', 'Harvest Now, Decrypt Later'], ['HSTS', 'HTTP Strict Transport Security'], ['IDOR', 'Insecure Direct Object Reference'],
  ['KEM', 'Key-Encapsulation Mechanism'], ['ML-DSA', 'Module-Lattice Digital Signature Algorithm (FIPS 204)'],
  ['ML-KEM', 'Module-Lattice Key-Encapsulation Mechanism (FIPS 203)'], ['MFA', 'Multi-Factor Authentication'],
  ['OIDC', 'OpenID Connect'], ['PITR', 'Point-In-Time Restore (Neon)'], ['PKCE', 'Proof Key for Code Exchange'],
  ['PQ / PQC', 'Post-Quantum / Post-Quantum Cryptography'], ['PQ-ACIL', 'Post-Quantum Authority & Change Integrity Layer (our signed grants + audit checkpoints)'],
  ['RBAC', 'Role-Based Access Control'], ['SLH-DSA', 'Stateless Hash-based Digital Signature Algorithm (FIPS 205)'],
  ['STRIDE', 'Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege'],
  ['TLS', 'Transport Layer Security'], ['TOTP', 'Time-based One-Time Password (RFC 6238)'],
], [22, 78]));

// Requirements checklist
C.push(H1('Requirements Checklist'));
C.push(P('Table 2 maps every Option 1 requirement from the brief, and the PQC proof of concept asked for in this report, to the section where it is evidenced.'));
C.push(...T('Requirements and where they are evidenced', ['Requirement', 'How Spill The Tea meets it', 'Section', 'Done'], [
  ['Starter app running locally or in a container', '`npm run dev` (React on :5173, API on :3001, PGlite in memory); live on Vercel + Neon', '2, 6', '✔'],
  ['RBAC with ≥3 roles, enforced at API/DB layer', 'Four roles (sipper, spiller, moderator, admin) in a frozen matrix; `requirePerm()` on every route; DB triggers; PQ-signed role grants', '4, 8.4', '✔'],
  ['TOTP MFA in the login flow', 'speakeasy TOTP, replay-protected, step-up, 8 bcrypt-hashed recovery codes; mandatory for Moderator/Admin', '3.2, 5', '✔'],
  ['Sensitive field encrypted at rest (AES) + TLS in transit', 'AES-256-GCM on email, student ID, TOTP secret, cup content, “About you”; TLS 1.3 on every hop, hybrid PQ', '5, 8', '✔'],
  ['k-anonymised dataset loaded back into the app', '`analytics/k_anonymity.py` (k ≥ 5, homogeneity check) → `npm run load-stats` → Campus Stats page', '3.2, 5', '✔'],
  ['List all services', 'Cloud/platform services (Table 6) and ten application services with every endpoint (Section 3.2)', '3', '✔'],
  ['List all security measures', '44 controls in 12 areas, with control IDs, files and evidence (Section 5)', '5', '✔'],
  ['PQC proof of concept on a serverless web app', 'Hybrid X25519MLKEM768 on the function → Neon link, dual-family ML-DSA-65 + SLH-DSA signatures over role grants and audit checkpoints, live in production', '8', '✔'],
  ['Evidence', 'Fresh captures (5 Dec 2026), deployed runtime logs, test outputs, benchmarks, screenshots', '8.7, 9, App. A–C', '✔'],
  ['Contingency runbook referencing our tooling', 'Runbook scenarios A–G with the Admin incident tools and PQ scripts', '10.2', '✔'],
], [26, 52, 11, 7]));

// 1 Problem definition
C.push(H1('1 Problem Definition'));
C.push(P('Students want somewhere to share campus “tea” (news, confessions, complaints) without being identified. Existing confession pages run on social media accounts or forms whose owners can see who posted. Spill The Tea makes anonymity a technical property, not a promise: nobody, including staff with database access, can link a post (a **cup**) to its author.'));
C.push(H2('1.1 The Problem'));
C.push(P('Anonymous boards fail in three ways: (1) a privileged insider looks up who posted; (2) a database leak exposes identities and content; (3) an attacker escalates to a moderator or admin role. A fourth, newer risk applies to any app whose traffic must stay private for years: an adversary can record encrypted traffic today and decrypt it once a large quantum computer exists (“harvest now, decrypt later”).'));
C.push(H2('1.2 Intended Users and Roles'));
C.push(...T('Intended users and their roles', ['User', 'Role', 'Main goal'], [
  ['Visitor (not signed in)', '—', 'Read the public feed of served cups'],
  ['Student, posting suspended', 'sipper', 'Read, react (☕ 🧊 🫖), mark “I saw this”, report abuse'],
  ['Student (default for new accounts)', 'spiller', 'All of the above + post cups under an app-generated pseudonym, edit while brewing, delete own'],
  ['Moderator', 'moderator', 'Work the reports queue, drain (hide) cups, resolve reports, suspend/restore posting, read Campus Stats; MFA required'],
  ['Admin (seeded, password login)', 'admin', 'Manage accounts and roles, incident tools, read the audit log and the raw-encrypted inspect view, Campus Stats; MFA required; cannot unmask posters'],
], [26, 14, 60]));
C.push(H2('1.3 Benefit'));
C.push(B('**Private by design:** posts carry no user id; ownership is an HMAC tag only the server can recompute.'));
C.push(B('**Breach-resistant:** a stolen database shows only AES-256-GCM ciphertext, HMAC tags and hashes.'));
C.push(B('**Quantum-ready:** the link that carries decrypted session data (function → Neon) uses only the hybrid post-quantum group, and the records that decide who holds power are post-quantum signed.'));
C.push(B('**Cheap:** Vercel Hobby + Neon Free: £0 a month at coursework scale.'));
C.push(H2('1.4 Scope'));
C.push(...T('Project scope', ['In scope', 'Out of scope'], [
  ['Google sign-in for students, password + TOTP for the seeded Admin', 'Self-service Admin creation'],
  ['Cups, reactions, witness marks, reports, moderation, 3-day retention', 'Image uploads (no uploads, so no EXIF risk)'],
  ['Four-role RBAC enforced in the API and the database', 'Unmasking a poster (no route, permission or column exists)'],
  ['AES-256-GCM at rest, TLS 1.3 in transit, hybrid PQ key exchange', 'PQ server certificates (not yet available in the Web PKI)'],
  ['Dual-family PQ signatures over role grants and audit checkpoints', 'Hardware-backed key storage (KMS/HSM) for PQ signing keys'],
  ['k-anonymised Campus Stats loaded back into the app', 'Differential privacy, l-diversity'],
], [50, 50]));

// 2 Architecture
C.push(H1('2 Architecture'));
C.push(P('Spill The Tea is a serverless web application. Vercel serves the React build from its edge network and runs the whole Express API as one Node.js serverless function (`api/index.js`) in Frankfurt (`fra1`). The database is Neon serverless Postgres in `eu-central-1`. Figure 1 shows each layer with the cloud service behind it and the TLS settings on each hop; Figure 2 is the team’s security architecture map.'));
C.push(...FIGURE(path.join(FIG, 'fig-pqc-architecture.png'), 'Serverless architecture of Spill The Tea and the post-quantum protection on each network hop'));
C.push(...FIGURE(path.join(ROOT, 'docs', 'security-architecture.png'), 'Security architecture map: layers, controls and the attackers they stop (docs/security-architecture.png)'));
C.push(H2('2.1 How the Layers Communicate'));
[
  'The browser loads the React build over HTTPS from Vercel’s edge. TLS 1.3 with `X25519MLKEM768` is negotiated by default; HSTS (2 years, includeSubDomains) keeps the browser on HTTPS.',
  'The browser calls `/api/...` with JSON, sending the `__Host-sid` session cookie (HttpOnly, Secure, SameSite=Strict) and, on every write, the `X-Requested-With: spill-the-tea` header. Same origin, so no CORS headers are ever sent.',
  'Vercel rewrites `/api/*` to the serverless function. Express runs the shared middleware in order: request id → security headers → CSRF header check → JSON-only body (20 kb) → session load (which verifies the PQ-signed role grant) → profile → MFA step → MFA setup gate → route.',
  'Each route runs `requirePerm()` (default deny), `validate()` with a strict zod schema, rate limits/throttles, then the service code.',
  'Service code queries Neon through `query(sql, params)` (parameterised only) over a TLS 1.3 connection that offers **only** `X25519MLKEM768` and verifies the certificate. Sensitive fields are decrypted in the function with keys from Vercel environment variables.',
  'Privileged changes write an audit row in the same transaction, linked into a SHA-384 hash chain; role changes also store a dual PQ-signed grant. The JSON answer carries `X-Request-Id`, which also appears in the log line.',
].forEach((t) => C.push(N(t)));
C.push(H2('2.2 Technology Stack'));
C.push(...T('Technology stack', ['Layer', 'Technology', 'Version'], [
  ['Frontend', 'React SPA, built with Vite, served by Vercel edge', 'React 19, Vite 6'],
  ['Backend / API', 'Node.js + Express in one Vercel serverless function; zod validation', 'Node 24.x, Express 5, zod 4'],
  ['Database (cloud)', 'Neon serverless Postgres via pooler; node-postgres', 'pg 8.23.1, pg-pool 3.14.0'],
  ['Database (local / tests / CI)', 'PGlite (Postgres compiled to WASM), in memory', '0.3.x'],
  ['Identity', 'Google OIDC (google-auth-library), bcryptjs (Admin), speakeasy + qrcode (TOTP)', 'gal 11.3, bcryptjs 3.0.3, speakeasy 2.0'],
  ['Cryptography', '`node:crypto` and `node:tls` only, backed by OpenSSL 3.5 (no third-party PQ library)', 'OpenSSL 3.5.6'],
  ['Analytics', 'Python k-anonymity transform (standard library)', 'Python 3.12'],
  ['CI / quality', 'GitHub Actions: node --test, npm audit, Semgrep, pip-audit, dangerous-sink check, gitleaks; k6 load tests', 'Semgrep 1.188, k6 2.4'],
], [20, 56, 24]));

// 3 Services
C.push(H1('3 Services and API'));
C.push(P('This section lists every service the system uses: first the cloud and platform services it runs on (3.1), then the ten application services inside the API with every endpoint (3.2), then the data model (3.3). All API paths start with `/api`.'));
C.push(H2('3.1 Cloud and Platform Services'));
C.push(...T('Cloud and platform services used, with their security role', ['Service', 'Provider', 'What it does for Spill The Tea', 'Security configuration / responsibility'], [
  ['Edge Network / CDN', 'Vercel', 'Serves the static React build worldwide; terminates browser TLS', 'TLS 1.3 + X25519MLKEM768 by default (Vercel-managed); security headers from `vercel.json`; HSTS 2 y'],
  ['Serverless Functions', 'Vercel', 'Runs `api/index.js` (Express) on demand, region fra1', 'Node 24.x (OpenSSL 3.5.6); `maxDuration: 10` s; `includeFiles: keys/**` ships the PQ trust store'],
  ['Cron Jobs', 'Vercel', '`GET /api/cron/prune` daily at 03:00 UTC: 3-day cup retention, rate-limit and session pruning', 'Requires `Authorization: Bearer CRON_SECRET`, compared in constant time'],
  ['Environment Variables (Sensitive)', 'Vercel', 'Holds DATABASE_URL, DATA_KEY(s), PEPPER, Google client secret, CRON_SECRET, PQ private keys', 'Production-only Sensitive vars; never in git; gitleaks scans full history in CI'],
  ['Deployments & Instant Rollback', 'Vercel', 'Preview per branch, Production from `main`; one-click rollback', 'Used by runbook scenarios A, B and the continuity drill'],
  ['Runtime Logs', 'Vercel', 'Collects the one-line JSON events from `logSafe()`', 'Evidence of `db.tls.hybrid-verified`; Hobby plan keeps ~1 h'],
  ['Serverless Postgres', 'Neon', 'Stores users, cups, reactions, reports, sessions, audit log, role grants, stats', 'TLS 1.3 only, X25519MLKEM768 only, certificate + hostname verified; EU region; append-only triggers'],
  ['Branching / Point-in-time restore', 'Neon', 'Restore into a new branch, never onto production', 'Continuity drill `docs/continuity.md`, `scripts/check-restore.js`'],
  ['OpenID Connect (Google sign-in)', 'Google', 'Authenticates students; only `openid email` scopes', 'PKCE S256, state + nonce in AES-GCM cookie, ID token signature/aud/iss/exp checked; hybrid PQ TLS accepted'],
  ['Source control', 'GitHub', 'Repository, pull requests, `protect-main` ruleset', 'PQ public keys and signed audit checkpoints are committed and reviewed by PR'],
  ['GitHub Actions CI', 'GitHub', 'Jobs `test` and `secrets` on every PR', 'Tests, `npm audit --audit-level=high`, Semgrep OWASP, pip-audit, sink check, build, gitleaks'],
  ['PGlite (local)', 'ElectricSQL', 'Postgres in WASM for dev, tests and CI', 'No credentials needed; CI never gets DATABASE_URL'],
], [16, 9, 37, 38]));
C.push(H2('3.2 Application Services'));
C.push(P('The API is one Express application, organised as ten services. Each table lists the service’s business rules; the endpoint tables list the guard on each route and the status codes it returns.'));

const svc = (no, name, owner, code, rules, endpoints) => {
  C.push(H3(`3.2.${no} ${name}`));
  C.push(...KV(`${name}: summary`, [['Code location', code], ['Main owner', owner], ['Business / security rules', rules]]));
  if (endpoints) C.push(...T(`${name}: endpoints`, ['Method', 'Path', 'Guard and validation', 'Success', 'Errors'], endpoints, [9, 25, 40, 10, 16], { monoCols: [1] }));
};
svc(1, 'Authentication & Session Service', 'Habiba', 'backend/session.js, backend/google.js, backend/routes/{google,auth,account}.js, backend/passwords.js',
  'Students sign in only with Google OIDC (PKCE, state, nonce, `email_verified`); a Google account can never become Admin (DB constraint `one_way_to_sign_in`). Admin signs in with a bcrypt (cost 12) password, 12+ chars, checked against a 10k common-password list; unknown usernames run a dummy bcrypt compare. Session token = 32 random bytes; only its SHA-256 is stored; cookie `__Host-sid`; 30 min idle, 12 h absolute; new token on login, MFA and role change; sign-out-everywhere via `session_version`.',
  [
    ['GET', '/auth/google', 'Starts OIDC: PKCE verifier, state, nonce → encrypted 10-min cookie', '302', '400'],
    ['GET', '/auth/google/callback', 'zod `googleCallback`; rateLimit(google); state/nonce/ID token checks', '302', '400, 401, 429'],
    ['POST', '/auth/admin/login', 'rateLimit(login) per IP + account, backoff 1/5/15 min', '200', '400, 401, 429'],
    ['POST', '/auth/password', 'Session; fresh TOTP; rateLimit(password); revokes other sessions', '200', '400, 401, 403, 429'],
    ['GET', '/me', 'Session (role, MFA state, handle)', '200', '401'],
    ['POST', '/auth/logout', 'CSRF header; deletes session row', '204', '403'],
    ['POST', '/me/profile', '“About you” (birth year 18+, opt-in faculty/year/gender, encrypted)', '200', '400, 401'],
    ['PUT', '/me/stats', 'Stats consent on/off; withdrawing erases the attributes (Law 151/2020)', '200', '400, 401'],
  ]);
svc(2, 'MFA Service', 'Mayan (WP 3.1), Habiba (WP 3.5 hardening)', 'backend/mfa.js, backend/routes/mfa.js',
  'TOTP (SHA-1, 6 digits, 30 s, ±1 step); secret AES-256-GCM encrypted; the last accepted time step is consumed atomically so a code works once, even across two concurrent logins. Eight single-use recovery codes, bcrypt-hashed. Step-up (fresh code) for password change, role changes, MFA reset, disable and session revocation, with a 5-min grace window for account actions. Moderator/Admin routes are refused until MFA is on; other accounts may skip setup 3 times.',
  [
    ['POST', '/mfa/enrol', 'Session; new secret + QR code', '200', '401, 409'],
    ['POST', '/mfa/enrol/confirm', 'rateLimit(mfa); code; issues recovery codes; rotates session', '200', '400, 401, 429'],
    ['POST', '/mfa/verify', 'rateLimit(mfa); TOTP or recovery code; step consumed once', '200', '400, 401, 429'],
    ['POST', '/mfa/recovery-codes', '`requireFreshMfa`; replaces the set', '200', '401, 403'],
    ['POST', '/mfa/lock', 'Ends MFA state for the session', '204', '401'],
    ['POST', '/mfa/skip', 'Only for roles that may skip, max 3 times', '204', '401, 403'],
  ]);
svc(3, 'Cups Service', 'Habiba', 'backend/routes/cups.js, backend/crypto.js',
  'Cups publish under an app-generated pseudonym; content AES-256-GCM encrypted (`v1:iv:tag:ct`, field name as AAD). Ownership = HMAC-SHA256(PEPPER, "author:" + user_id + ":" + post_id) — no user id on `posts`. Times stored rounded to the hour; clients see fuzzy labels only. Edit only while brewing; trigger `posts_guard` enforces legal status moves. Throttles: 10 cups/h, 60 reactions/h, 20 reports/h.',
  [
    ['POST', '/cups', 'cups:create; throttle; zod `createCup` (≤1000 chars, no control chars)', '201', '400, 401, 403, 429'],
    ['GET', '/cups/mine', 'cups:edit-own; author tag recomputed per cup', '200', '401, 403'],
    ['PUT', '/cups/:id', 'cups:edit-own, status must be brewing (from DB)', '200', '400, 403, 404'],
    ['DELETE', '/cups/:id', 'cups:delete-own; ownership by author tag (IDOR-safe)', '204', '403, 404'],
    ['POST', '/cups/:id/reactions', 'cups:react; throttle; HMAC reaction tag', '200', '400, 403, 404, 429'],
    ['POST', '/cups/:id/witness', 'cups:react; shares the reaction budget', '200', '403, 404, 429'],
    ['POST', '/cups/:id/report', 'cups:report; throttle; reporter stored as HMAC tag only', '201', '400, 403, 404, 409, 429'],
  ]);
svc(4, 'Feed Service', 'Habiba', 'backend/routes/feed.js',
  'Public read of served cups only, decrypted in the function; fuzzy time labels; per-viewer `reportedByMe` computed by recomputing the viewer’s reporter tag; a cup whose ciphertext fails its GCM tag is omitted, not shown.',
  [['GET', '/posts', 'No session needed; empty query only', '200', '400']]);
svc(5, 'Moderation Service', 'Habiba', 'backend/routes/cups.js (queue, drain, resolve), backend/routes/admin.js (role)',
  'Moderators see open reports only, can drain a served cup (one-way: a drained cup can never be served again), resolve reports, and grant/revoke posting (sipper ↔ spiller only). Cup events in the audit log carry no actor; report events carry no reporter.',
  [
    ['GET', '/queue', 'queue:read (moderator, MFA)', '200', '401, 403'],
    ['POST', '/cups/:id/drain', 'cups:moderate, served → drained only (STATUS_CHANGES)', '200', '403, 404'],
    ['POST', '/cups/:id/reports/resolve', 'reports:resolve', '200', '403, 404'],
    ['POST', '/users/:id/role', 'users:grant-posting / users:revoke-posting / users:manage; ROLE_CHANGES from DB role; fresh TOTP; dual-signed grant', '200', '400, 403, 404, 409'],
  ]);
svc(6, 'Admin & Incident Tools Service', 'Mayan (WP 2.4, 5.2)', 'backend/routes/admin.js, backend/audit.js, backend/inspect.js',
  'Admin manages student roles and accounts but can never create or remove an Admin, and has no unmask capability. Incident tools: MFA reset, revoke one user’s sessions, revoke a whole role’s sessions, disable an account — all need a fresh TOTP code and are audited. The inspect view shows raw rows (ciphertext and tags) to prove encryption at rest.',
  [
    ['GET', '/admin/users', 'users:manage', '200', '401, 403'],
    ['POST', '/admin/users/:id/disable', 'users:manage; fresh TOTP', '200', '403, 404'],
    ['POST', '/admin/users/:id/mfa-reset', 'users:manage; fresh TOTP; never an Admin', '200', '403, 404'],
    ['POST', '/admin/users/:id/revoke-sessions', 'users:manage; fresh TOTP', '200', '403, 404'],
    ['POST', '/admin/roles/:role/revoke-sessions', 'users:manage; fresh TOTP (runbook A)', '200', '400, 403'],
    ['GET', '/admin/audit', 'audit:read; zod `auditQuery`; paged', '200', '400, 403'],
    ['GET', '/admin/inspect', 'data:inspect; ciphertext only', '200', '403'],
  ]);
svc(7, 'Campus Stats (k-anonymity) Service', 'Habiba (WP 4.x)', 'analytics/k_anonymity.py, scripts/load-stats.js, backend/stats.js, backend/routes/stats.js',
  'Only consented, opt-in attributes are exported; direct identifiers and post counts are never exported. The Python transform generalises quasi-identifiers, suppresses groups with k < 5, checks homogeneity, and the loader refuses files that fail. Only the anonymised table is loaded back into `campus_stats`.',
  [['GET', '/stats', 'stats:read (moderator/admin after MFA); groups < k suppressed', '200', '400, 401, 403']]);
svc(8, 'Retention (Cron) Service', 'Habiba', 'backend/retention.js, backend/routes/cron.js',
  'Deletes cups older than 3 days (reactions, marks and reports cascade); cups with an open report are kept until a Moderator acts. Also prunes old rate-limit rows (so IP tags cannot map to activity) and expired sessions.',
  [['GET', '/cron/prune', 'Bearer CRON_SECRET, `safeEqual` (constant time)', '200', '401']]);
svc(9, 'Health Service', 'Habiba', 'backend/app.js',
  'Reports whether the database answered and whether the runtime has both PQ signature algorithms. Exposes booleans only.',
  [['GET', '/health', 'Public; `cache-control: no-store`', '200', '500 (database down)']]);
svc(10, 'Post-Quantum Signing Service (PQ-ACIL)', 'Habiba', 'backend/pq/dualSign.js, backend/pq/canonical.js, backend/roleGrants.js, backend/auditChain.js, backend/auditCheckpoints.js',
  'Internal service (no public route). Signs and verifies role grants and audit checkpoints with ML-DSA-65 **and** SLH-DSA-SHA2-192s (2-of-2). Verifies the caller’s grant on every privileged request (`effectiveRole()` in `loadSession()`); under `PQ_ENFORCE=enforce` an invalid grant downgrades the request to sipper. Details in Section 8.', null);

C.push(H2('3.3 Data Model'));
C.push(P('Schema version 12 (`backend/db/schema.js`), thirteen tables in one Neon database. No table links a cup to a user id.'));
C.push(...T('Tables, sensitive columns and their protection', ['Table', 'Purpose', 'Sensitive data and protection'], [
  ['users', 'Accounts and roles', '`email_enc`, `student_id_enc`, `totp_secret_enc`, “About you”: AES-256-GCM; `email_hash` blind index (HMAC); Google id stored as hash; bcrypt password (Admin only); `role_version`'],
  ['posts', 'Cups', '`content_enc` AES-256-GCM; `author_tag` HMAC; `created_at` hour-rounded; trigger `posts_guard`'],
  ['sessions', 'Server-side sessions', 'SHA-256 of token only; idle/absolute expiry; MFA step'],
  ['recovery_codes', 'MFA recovery', 'bcrypt hashes, single use'],
  ['reactions / reaction_marks', 'Reactions', 'HMAC reaction tag, never a user id'],
  ['witness_marks', '“I saw this”', 'HMAC tag'],
  ['reports', 'Abuse reports', '`reporter_tag` HMAC, never a reporter id'],
  ['rate_limits', 'Login/MFA/write limits', 'IP stored as HMAC(PEPPER, "ip:"+ip); pruned daily'],
  ['audit_log', 'Privileged actions', 'Append-only triggers; `prev_hash`, `hash` (SHA-384 chain); cup events carry no actor'],
  ['role_grants', 'PQ-signed role grants', 'Dual-signed artifact JSON; append-only trigger'],
  ['campus_stats', 'Anonymised statistics', 'k ≥ 5 groups only'],
  ['schema_version', 'Migration state', '—'],
], [17, 22, 61]));

// 4 RBAC
C.push(H1('4 Role and Permission Matrix'));
C.push(P('The matrix lives only in `backend/permissions.js`, is frozen at start-up, and is asked through `requirePerm()` on every route. Unknown roles or permissions are refused (default deny, ASVS-AC-01/03). A refusal returns 403 and logs `authz.denied` with route, permission and role. No role has an unmask permission.'));
C.push(...T('Role and permission matrix (✔ allowed, — refused with 403; signed out → 401)', ['Permission / action', 'sipper', 'spiller', 'moderator', 'admin', 'Enforced at'], [
  ['Read feed (`cups:read`), react, report', '✔', '✔', '✔', '✔', 'requirePerm in routes/cups.js'],
  ['Post a cup (`cups:create`)', '—', '✔', '—', '—', 'requirePerm + throttle'],
  ['Edit own cup while brewing / delete own', '—', '✔', '—', '—', 'requirePerm + author tag + STATUS_CHANGES'],
  ['Reports queue, drain, resolve reports', '—', '—', '✔ (MFA)', '—', 'requirePerm + DB trigger'],
  ['Grant / revoke posting (sipper ↔ spiller)', '—', '—', '✔ (MFA)', '—', 'ROLE_CHANGES from DB role'],
  ['Campus Stats (`stats:read`)', '—', '—', '✔ (MFA)', '✔ (MFA)', 'requirePerm'],
  ['Manage users/roles, incident tools', '—', '—', '—', '✔ (MFA + step-up)', 'requirePerm + requireFreshMfa + signed grant'],
  ['Audit log, inspect raw rows', '—', '—', '—', '✔ (MFA)', 'requirePerm'],
  ['Make someone Admin / remove an Admin', '—', '—', '—', '—', 'Not in ROLE_CHANGES; DB constraint'],
  ['Unmask a poster', '—', '—', '—', '—', 'No permission, no route, no column'],
  ['Act with a role written straight into the DB', '—', '—', '—', '—', 'No valid dual-signed grant → acts as sipper'],
], [33, 9, 9, 11, 13, 25]));

// 5 Security controls
C.push(H1('5 Security Controls'));
C.push(P('Table 28 lists every security measure in the system, grouped by area, with the standard control it applies (our baseline is OWASP ASVS Level 2), where it is implemented and how it is evidenced.'));
const ctrl = [
  ['Identity', 'Google OIDC with PKCE S256, state, nonce; ID token sig/aud/iss/exp; `email_verified`', 'ASVS-SESS-03', 'backend/google.js', 'google.test.js'],
  ['Identity', 'Minimal scopes `openid email`; Google id stored as hash', 'Privacy by design', 'backend/google.js', 'Code review'],
  ['Identity', 'Admin password bcrypt cost 12, min 12 chars, 10k common-password list, no truncation', 'ASVS-AUTH-01/02', 'backend/passwords.js', 'auth.test.js'],
  ['Identity', 'Non-enumerating login errors + dummy bcrypt compare', 'ASVS-AUTH-04', 'routes/auth.js', 'auth.test.js'],
  ['Identity', 'Rate limit per IP + account, backoff 1/5/15 min, 429 + Retry-After', 'ASVS-AUTH-03, API-03', 'backend/rateLimit.js', 'V-ASVS-05'],
  ['MFA', 'TOTP mandatory for Moderator/Admin; privileged routes blocked until enrolled', 'NIST 800-63B AAL2', 'routes/mfa.js, app.js', 'mfa-flow.test.js'],
  ['MFA', 'Replay protection: time step consumed atomically', 'Spec 2.2', 'routes/mfa.js', '3.5-mfa-hardening-tests.txt'],
  ['MFA', 'Step-up for password/role/MFA reset/disable/revoke; 5-min grace', 'Spec 2.2', 'requireFreshMfa / requireRecentMfa', 'stepup-grace.test.js'],
  ['MFA', '8 single-use recovery codes, bcrypt-hashed', 'Spec 2.2', 'routes/mfa.js', 'mfa.test.js'],
  ['Session', '`__Host-sid` HttpOnly, Secure, SameSite=Strict, Path=/', 'ASVS-SESS-02', 'backend/session.js', 'session.test.js'],
  ['Session', 'Token hash only at rest; rotation on login/MFA/role change', 'ASVS-SESS-01', 'backend/session.js', 'session.test.js'],
  ['Session', '30 min idle / 12 h absolute; revoke on logout, password change, role change, disable', 'ASVS-SESS-04', 'backend/session.js', 'session.test.js'],
  ['Access control', 'Central frozen matrix + `requirePerm()` on every route, default deny', 'ASVS-AC-01/03', 'backend/permissions.js', 'rbac.test.js, V-ASVS-07'],
  ['Access control', 'State transitions from DB status, never the body', 'ASVS-AC-03', 'STATUS_CHANGES, posts_guard', 'permissions.test.js'],
  ['Access control', 'IDOR defence by recomputing the HMAC author tag', 'ASVS-AC-02', 'routes/cups.js', 'V-ASVS-06'],
  ['Access control', 'Role changes limited to ROLE_CHANGES pairs; no path to/from Admin', 'ASVS-AC-03', 'permissions.js, DB constraint', 'admin.test.js'],
  ['Access control', 'PQ dual-signed role grants checked on every privileged request', 'Integrity (PQ-ACIL)', 'backend/roleGrants.js', 'roleGrants.test.js, PQ-02'],
  ['Input / API', 'Strict zod schemas on params, query, body; unknown fields 400', 'ASVS-VAL-01, AC-04', 'schemas.js, validate.js', 'V-ASVS-03'],
  ['Input / API', 'JSON-only writes (415), 20 kb body limit', 'ASVS-API-01', 'app.js', 'validate.test.js'],
  ['Input / API', 'Parameterised SQL only via `query(sql, params)`', 'Baseline rule 2', 'db/connection.js', 'V-ASVS-04'],
  ['Input / API', 'CSRF: `X-Requested-With` required on writes + SameSite=Strict; no CORS', 'ASVS-API-04, API-02', 'backend/csrf.js', 'csrf.test.js, live 403'],
  ['Input / API', 'Write throttles: 10 cups/h, 20 reports/h, 60 reactions/h', 'ASVS-API-03', 'rateLimit.js `throttle()`', 'throttle.test.js'],
  ['Input / API', 'Timeouts: statement 5 s < maxDuration 10 s; connect timeout', 'ASVS-API-01', 'connection.js, vercel.json', 'timeout.test.js'],
  ['Crypto at rest', 'AES-256-GCM, random 96-bit IV, 128-bit tag, field name as AAD', 'Spec 3.1, SC-28', 'backend/crypto.js', 'V-PQC-09/10, crypto.test.js'],
  ['Crypto at rest', 'Versioned ciphertext `v1:` + key rotation script', 'Spec 3.1', 'crypto.js, scripts/rotate-data-key.js', 'rotate-data-key.test.js'],
  ['Crypto at rest', 'HMAC-SHA256 tags (author, reporter, reaction, witness, IP, blind index) with separate prefixes', 'Anonymity', 'crypto.js', 'crypto.test.js'],
  ['Crypto at rest', 'Keys only in env vars; never in DB or git', 'Baseline rule 4', 'Vercel env', 'gitleaks job'],
  ['Transport', 'HTTPS everywhere; HSTS 63072000 s includeSubDomains', 'ASVS-HDR-01', 'vercel.json, securityHeaders.js', 'live headers (Fig. 8)'],
  ['Transport', 'Function → Neon: TLS 1.3 only, X25519MLKEM768 only, certificate + hostname verified', 'Spec 3.1, CNSA/NSA PQC guidance', 'backend/tlsPolicy.js', 'tls.test.js, production log'],
  ['Transport', 'pg URL SSL flags stripped so they cannot weaken the policy (finding F2)', 'Spec 3.1', 'db/connection.js', 'tls.test.js'],
  ['Headers', 'CSP (script-src self, object-src none, frame-ancestors none), nosniff, Referrer-Policy no-referrer, Permissions-Policy', 'ASVS-HDR-02', 'securityHeaders.js + vercel.json', 'headers.test.js, csp.test.js'],
  ['Logging', 'One-line JSON `logSafe()`: redacts secrets, PII, authorship; strips control chars', 'ASVS-LOG-02', 'backend/log.js', 'log.test.js'],
  ['Logging', 'Request id per request; clients get `{ error, requestId }` only', 'Baseline rule 5', 'app.js, errorHandler', 'errors.test.js'],
  ['Logging', 'Audit log of privileged actions, 403s, logins; append-only triggers', 'ASVS-LOG-01', 'backend/audit.js, schema', 'audit.test.js'],
  ['Logging', 'Tamper-evident audit: SHA-384 chain + dual PQ-signed Merkle checkpoints in git', 'PQ-ACIL Milestone C', 'backend/auditChain.js', 'audit-poc (Fig. 12)'],
  ['Privacy', 'No user id on posts; no unmask route; times rounded to hour; fuzzy labels', 'Spec 1.1', 'schema, feed.js', 'inspect view'],
  ['Privacy', 'k-anonymity k ≥ 5 + homogeneity; consent-gated attributes; erasure on withdrawal', 'NIST PF CT.DP', 'analytics/, stats.js', '4.2-campus-stats-access.txt'],
  ['Privacy', '3-day retention of cups via daily cron', 'Data minimisation', 'retention.js', 'cron.test.js'],
  ['Privacy', 'Fonts self-hosted (`frontend/public/fonts`), so no visitor IP goes to Google Fonts', 'Threat I8', 'frontend/src/styles.css', 'Code review'],
  ['Supply chain', '`npm audit --audit-level=high`, Semgrep OWASP + React, pip-audit, dangerous-sink check', 'NIST SSDF', '.github/workflows/ci.yml', '1.6-security-checks.txt'],
  ['Supply chain', 'gitleaks over full history; no PQ third-party library (node:crypto only)', 'Baseline rule 4', 'ci.yml', 'CI `secrets` job'],
  ['Supply chain', 'Node pinned `24.x` (OpenSSL 3.5) in engines, CI and Vercel', 'Crypto agility', 'package.json', 'vercel-runtime.txt'],
  ['Availability', 'Fail-fast if runtime lacks ML-KEM; `/api/health` reports DB + PQ support', 'Resilience', 'tlsPolicy.js, app.js', 'live /api/health'],
  ['Availability', 'Neon PITR into a branch; Vercel instant rollback; incident runbook A–G', 'Continuity', 'docs/runbook.md, continuity.md', 'Section 10'],
];
C.push(...T('Security controls and where they are implemented', ['Area', 'Control', 'Standard', 'Where', 'Evidence'], ctrl, [11, 37, 15, 19, 18]));
C.push(H2('5.1 Shared Responsibility'));
C.push(...T('Shared responsibility between the providers and the team', ['Layer', 'Provider (Vercel / Neon / Google)', 'Team (our code and configuration)'], [
  ['Physical, network, DDoS', 'Data centres, volumetric DDoS protection, edge network', 'Edge cache on the feed, rate limits and throttles in the API'],
  ['Browser TLS', 'Certificate, TLS versions, groups (hybrid PQ on by default; TLS 1.2 still allowed)', 'HSTS and security headers in `vercel.json`'],
  ['Function runtime', 'Node 24 image with OpenSSL 3.5.6, isolation, scaling', 'Pin Node 24.x; fail-fast PQ checks; `maxDuration` 10 s'],
  ['Database TLS', 'Neon offers TLS 1.3 + X25519MLKEM768, RSA certificate', 'Force TLS 1.3 + hybrid-only + verification in `tlsPolicy.js`'],
  ['Data', 'Encryption of disks, backups, PITR', 'Field-level AES-256-GCM, HMAC tags, schema triggers, k-anonymity'],
  ['Identity', 'Google account security, ID-token signing (RS256)', 'OIDC checks, MFA for privileged roles, sessions, RBAC'],
  ['Secrets', 'Encrypted Sensitive environment variables', 'Never commit secrets; gitleaks; rotation scripts; least exposure'],
], [18, 41, 41]));
C.push(H2('5.2 Secrets and Keys'));
C.push(...T('Secrets, what they protect and where they live (values never shown)', ['Secret', 'Protects', 'Storage', 'Rotation'], [
  ['DATA_KEY (+ DATA_KEY_PREVIOUS, DATA_KEY_VERSION)', 'AES-256-GCM fields', 'Vercel Sensitive env / .env', '`scripts/rotate-data-key.js`, `docs/key-rotation.md`'],
  ['PEPPER', 'All HMAC tags and blind indexes', 'Vercel Sensitive env', 'Not rotated (would orphan ownership tags; RR4)'],
  ['DATABASE_URL', 'Neon access', 'Vercel Sensitive env', 'Neon password reset'],
  ['GOOGLE_CLIENT_SECRET', 'OIDC code exchange', 'Vercel Sensitive env', 'Google Cloud console'],
  ['CRON_SECRET', 'Cron endpoint', 'Vercel Sensitive env', 'Regenerate'],
  ['PQ_MLDSA_PRIVATE_KEY, PQ_SLHDSA_PRIVATE_KEY', 'Signing role grants and checkpoints', 'Production-only Sensitive env; git-ignored .env.production.local', '`npm run pq-keys -- production` then `--revoke <keyId>`'],
  ['PQ public keys', 'Verification trust store', '`keys/pq-public.production.json` in git (public)', 'PR review'],
], [27, 22, 26, 25]));

// 6 Deployment
C.push(H1('6 Deployment Approach'));
C.push(...T('Deployment choices per layer', ['Layer', 'Choice', 'Why'], [
  ['Frontend', 'Vercel static build (`framework: vite`, `outputDirectory: frontend/dist`)', 'Global CDN, automatic HTTPS with hybrid PQ TLS, security headers per path'],
  ['API', 'One Vercel serverless function `api/index.js` (Express)', 'Scales to zero; one code path for all routes; easy to explain'],
  ['Region', '`fra1` (function) + Neon `eu-central-1`', 'Same metro: ~1–2 ms function → DB; EU data location'],
  ['Database pool', '`max: 3`, `idleTimeoutMillis: 60000`, statement timeout 5 s', 'Warm invocations reuse the TLS connection: saves ~290 ms per warm request'],
  ['Branches', 'Preview per branch, Production from `main` via PR', 'CI must be green; `protect-main` ruleset'],
  ['Local', '`npm run dev` with PGlite', 'No secrets needed to run or test'],
], [16, 44, 40]));
C.push(...CODE(read(path.join(ROOT, 'vercel.json')).split(/\r?\n/), 'vercel.json (deployment and header configuration)'));
C.push(...T('Deployed endpoints', ['Endpoint', 'URL'], [
  ['Live application', 'https://spill-the-tea-jet.vercel.app'],
  ['Health (DB + PQ runtime)', 'https://spill-the-tea-jet.vercel.app/api/health'],
  ['Production deployment checked', 'dpl_2FsxfAxW8v8xnAfFvFgvCLFWR78F (main @ dea7bef), runtime nodejs24.x'],
], [30, 70]));

// 7 Threat model
C.push(H1('7 Threat Model'));
C.push(P('The full STRIDE register is `docs/threat-model.md` (owner Moaaz). The main attacker is the **curious admin** (T1). Table 33 lists the highest-scoring threats and the PQC-relevant ones.'));
C.push(...T('Threat model (score = likelihood × impact, 6–9 high)', ['ID', 'Threat', 'Score', 'Control', 'Test'], [
  ['E1', 'A Sipper calls a Moderator/Admin endpoint directly', '9', '`requirePerm()` default deny on every route', 'V-ASVS-07, live 401/403'],
  ['I1', 'Admin looks up who posted a cup', '6', 'No user id on posts, HMAC author tag, no unmask route', 'inspect view'],
  ['I2', 'Timing correlation of post time and logins', '6', 'Hour-rounded times, fuzzy labels', 'schema tests'],
  ['I3', 'Logs reveal author, reporter or secrets', '6', '`logSafe()` redaction, actor-free cup events', 'log.test.js'],
  ['I4', 'Database thief reads PII and content', '6', 'AES-256-GCM, keys in env only', '3.2 evidence, V-PQC-09/10'],
  ['S1', 'Stolen Admin password or hijacked Google account', '6', 'bcrypt, rate limit, mandatory TOTP', 'mfa tests'],
  ['T-4', 'Stored XSS through cup content', '6', 'React escaping, sink check in CI, CSP', 'csp.test.js'],
  ['E2 / E5', 'Role escalation or misconfigured role', '6', 'ROLE_CHANGES, step-up, signed grants; runbook A', 'roleGrants.test.js'],
  ['I5', 'Sniffer reads traffic', '3', 'TLS 1.3, HSTS, verified certificates', 'tls-check'],
  ['**I10**', '**Harvest now, decrypt later** (quantum)', '3', 'Hybrid X25519MLKEM768; function → Neon hybrid-only', 'Section 8 PoC'],
  ['PQ-02', 'Privilege escalation by writing `users.role` directly', '—', 'Dual-signed grant required (enforce)', 'PQ-02 test'],
  ['PQ-11/12', 'DB owner disables trigger and rewrites audit_log', '—', 'SHA-384 chain + signed checkpoints in git', 'audit-poc C-1…C-7'],
  ['RR9', 'Old browsers get classical key exchange from Vercel', 'residual', 'Outside our control; accepted', 'tls-check INFO lines'],
], [9, 34, 8, 31, 18]));

// 8 PQC PoC  (numbered 7 in text? keep sections sequential)
C.push(H1('8 Post-Quantum Cryptography Proof of Concept'));
C.push(P('This section is the proof of concept of implementing post-quantum cryptography in a serverless web application. It covers why (8.1), what was inventoried (8.2), the design and standards (8.3), the implementation (8.4), what is specific to serverless (8.5), how to run it (8.6), the evidence (8.7), negative tests (8.8), performance (8.9) and limitations (8.10).'));
C.push(CALLOUT('Result in one paragraph.', 'The production serverless function connects to Neon over TLS 1.3 using **only** the hybrid group `X25519MLKEM768` (X25519 + ML-KEM-768, FIPS 203), with the certificate verified; the runtime log event `db.tls.hybrid-verified` proves it on Preview and Production. Role grants and audit checkpoints are signed with **two** post-quantum algorithms from unrelated families — ML-DSA-65 (FIPS 204, lattice) and SLH-DSA-SHA2-192s (FIPS 205, hash-based) — and both must verify. Enforcement is on in production. On 5 Dec 2026 the attack PoC rejected 15/15 forgeries, the audit PoC detected 7/7 tampering cases (plus 1 documented limit), 64/64 PQ unit tests and 17/17 verification tests passed, and every TLS hop passed the PQ-only probe. All of it uses Node’s built-in OpenSSL 3.5: **no third-party PQ library and 0 KB added to the function bundle.**', 'E2F0D9', '548235'));
C.push(H2('8.1 Motivation: Harvest Now, Decrypt Later'));
C.push(P('Shor’s algorithm on a large fault-tolerant quantum computer would break the elliptic-curve and RSA mathematics used today for key exchange and signatures. Key exchange is the urgent part: an adversary can record encrypted traffic now and decrypt it later. For an anonymity app, a recording of the function → database link would expose decrypted session data, identities and cup content years from now. Signatures matter for long-lived records: a classical signature over a role grant could be forged later by anyone holding the public key from git. The NSA’s December 2026 advisory “Immediate Actions to Push Toward Post-Quantum” orders exactly these steps: inventory cryptography, move TLS to 1.3 with PQC settings (hybrid per RFC 10024), then update signing.'));
C.push(H2('8.2 Cryptographic Inventory (CBOM) Before and After'));
C.push(...T('Cryptographic inventory and quantum status', ['#', 'Primitive', 'Used for', 'Quantum status', 'After this work'], [
  ['1', 'TLS key exchange function → Neon (unpinned; `ssl` object silently overwritten by `sslmode`)', 'DB link', 'Depended on defaults', '**X25519MLKEM768 only, TLS 1.3 only**'],
  ['2', 'TLS key exchange browser → Vercel (hybrid, with X25519 and TLS 1.2 fallbacks)', 'Public site', 'Hybrid: PQ; fallbacks Shor-vulnerable', 'Unchanged (Vercel); RR9'],
  ['3', 'RSA certificates (Vercel WR1, Neon rsa_pss_rsae_sha512)', 'Server auth', 'Shor-vulnerable, forgery needs live attack', 'Unchanged; verified'],
  ['4', 'AES-256-GCM', 'Fields at rest', 'Grover-reduced to ~128-bit: adequate', 'Unchanged'],
  ['5', 'HMAC-SHA256 with PEPPER', 'Tags, blind index', 'Not affected', 'Unchanged'],
  ['6', 'SHA-256, bcrypt (cost 12), TOTP HMAC-SHA1, CSPRNG', 'Tokens, passwords, MFA', 'Not affected', 'Unchanged'],
  ['7', 'RS256 Google ID token', 'Sign-in', 'Shor-vulnerable (live forgery only)', 'Unchanged (Google)'],
  ['8', 'Role authority: plain `users.role` column', 'Who is Moderator/Admin', 'No integrity at all', '**Dual PQ-signed grants**'],
  ['9', 'Audit log: trigger only', 'Admin history', 'Owner can disable trigger', '**SHA-384 chain + dual PQ-signed Merkle checkpoints**'],
], [4, 34, 14, 22, 26]));
C.push(H2('8.3 Design and Standards Alignment'));
C.push(...T('Algorithms, standards and NIST security category', ['Algorithm', 'Role in the app', 'Standard', 'Category'], [
  ['ML-KEM-768 (in X25519MLKEM768)', 'TLS 1.3 key encapsulation, function → Neon (and negotiated on the other hops)', 'FIPS 203; hybrid per RFC 10024 / draft-ietf-tls-ecdhe-mlkem', '3'],
  ['X25519 (in the hybrid)', 'Classical half: safe if ML-KEM is ever broken', 'RFC 7748', '~128-bit classical'],
  ['ML-DSA-65', 'Signature family 1 (lattice), fast', 'FIPS 204', '3'],
  ['SLH-DSA-SHA2-192s', 'Signature family 2 (hash-based), relies only on SHA-2', 'FIPS 205', '3'],
  ['SHA-384', 'Audit hash chain and RFC 6962-style Merkle tree', 'FIPS 180-4', '—'],
], [24, 40, 26, 10]));
C.push(H3('Key exchange: hybrid, and hybrid-only on the link we control'));
C.push(P('In one TLS 1.3 handshake the client sends an X25519 share and an ML-KEM-768 encapsulation key; the server answers with its X25519 share and a 1,088-byte ML-KEM ciphertext; both secrets feed the key schedule, so an attacker must break **both**. The combination happens inside OpenSSL 3.5.6; our job is to force that group and nothing else. The original plan kept classical fallbacks; the implementation deliberately offers the hybrid group **alone** and throws at start-up if the runtime cannot build it, so a downgrade fails loudly instead of silently.'));
C.push(H3('Signatures: pure PQ, two families, 2-of-2'));
C.push(P('Both algorithms sign the same canonical bytes (RFC 8785-subset JSON). Verification needs both (`checks.mldsa === true && checks.slhdsa === true`, never OR). A lattice break alone, or one leaked private key alone, is not enough. The algorithm is never read from the artifact: it comes from the pinned public key in `keys/pq-public.<env>.json`, shipped with the function and reviewed by pull request. The signed body binds context, suite, environment, type, subject, version and key ids, which defeats replay, cross-environment and downgrade attacks.'));
C.push(H2('8.4 Implementation'));
C.push(...T('Files created or changed for the PQC work', ['File', 'Responsibility', 'Commit'], [
  ['backend/tlsPolicy.js (new)', 'Single DB TLS policy: TLS 1.3, X25519MLKEM768 only, verify cert; fail-fast', '3cd8ff4'],
  ['backend/db/connection.js', '`poolOptions()` applies the policy, strips URL SSL flags (F2), logs `db.tls.hybrid-verified`, idle 60 s', '3cd8ff4, T8'],
  ['backend/db/tls.test.js (new)', 'Policy survives Neon-style URL; URL cannot disable verification; idle timeout', '3cd8ff4'],
  ['scripts/tls-check.js, scripts/pq-bench.js (new)', 'PQ-only probe of every hop; handshake time/bytes for six groups', 'dc6c9e5'],
  ['backend/pq/canonical.js, backend/pq/dualSign.js (new)', 'Canonical JSON; keys, trust store, `signArtifact()`, `verifyArtifact()`, `pqSupport()`', '90f2ef2'],
  ['scripts/gen-pq-keys.js, pq-signature-poc.js, pq-signature-bench.js (new)', 'Key generation/revocation; 15-attack PoC; benchmark', '90f2ef2'],
  ['backend/roleGrants.js, migrate-v11.js, session.js', 'Signed role grants, `PQ_ENFORCE` modes, check on every privileged request', '90f918a'],
  ['backend/auditChain.js, auditCheckpoints.js, migrate-v12.js', 'SHA-384 chain, Merkle root, signed checkpoints', 'f417033'],
  ['scripts/audit-checkpoint.js, verify-artifacts.js, audit-chain-poc.js', 'Sign checkpoint; verify (exit 4 on tamper); 8-case PoC', 'f417033'],
  ['keys/pq-public.production.json, audit-checkpoints/production-00000N.json', 'Pinned production public keys; signed checkpoints', 'f892699, b37b81f'],
  ['vercel.json, package.json, .github/workflows/ci.yml', '`includeFiles: keys/**`; Node 24.x; pq/tls/audit scripts', '90f918a, 08255d0'],
], [36, 50, 14], { monoCols: [] }));
C.push(...CODE(read(path.join(ROOT, 'backend', 'tlsPolicy.js')).split(/\r?\n/), 'backend/tlsPolicy.js — the whole transport policy'));
C.push(...CODE([
  '// backend/db/connection.js (poolOptions, abridged)',
  'const ssl = databaseTlsOptions();',
  '// pg replaces the entire ssl object when the URL carries SSL options (finding F2).',
  "for (const [parameter, option] of [['sslcert', 'cert'], ['sslkey', 'key'], ['sslrootcert', 'ca']]) {",
  '  const path = url.searchParams.getAll(parameter).at(-1);',
  '  if (path) ssl[option] = readFileSync(path);',
  '  url.searchParams.delete(parameter);',
  '}',
  "url.searchParams.delete('ssl');",
  "url.searchParams.delete('sslmode');",
  '...',
  '// The client offers exactly one group, so a successful connection used it.',
  "logSafe('db.tls.hybrid-verified', { protocol: MIN_TLS_VERSION, group: PQ_GROUP });",
], 'Applying the policy to node-postgres and proving it at run time'));
C.push(...CODE([
  '// backend/pq/dualSign.js (abridged)',
  "const CONTEXT = 'SpillTheTea/PQ-ACIL/v1';",
  "const SUITE = 'ml-dsa-65+slh-dsa-sha2-192s';",
  "const FAMILIES = { mldsa: 'ml-dsa-65', slhdsa: 'slh-dsa-sha2-192s' };",
  '',
  'export function signArtifact(fields, privateKeys) {',
  '  const keyIds = {};',
  '  for (const [family, alg] of Object.entries(FAMILIES)) {',
  '    if (privateKeys?.[family]?.asymmetricKeyType !== alg) throw new PqError(`${family} private key must be ${alg}`);',
  '    keyIds[family] = keyId(privateKeys[family]);        // SHA-256 of SPKI, first 16 hex',
  '  }',
  '  const body = buildBody({ ...fields, keyIds });       // context, suite, env, type, subject, version, payload',
  '  const bytes = Buffer.from(canonicalize(body), "utf8");',
  '  const signatures = {};',
  '  for (const family of Object.keys(FAMILIES)) signatures[family] = sign(null, bytes, privateKeys[family]).toString("base64");',
  '  return { body, signatures };',
  '}',
  '// verifyArtifact(): algorithm from the pinned trust file, checks context, suite, env, type, subject,',
  '// version/minVersion, unknown families, trusted + non-revoked key ids, then BOTH signatures:',
  'const ok = reasons.length === 0 && checks.mldsa === true && checks.slhdsa === true; // 2 of 2, never OR',
], 'Dual-family signing and verification'));
C.push(H3('How it is used in the request path'));
C.push(B('**Role grants (Milestone B):** an Admin role change runs `recordGrant()` in the same transaction: it signs `{type:"role-grant", subject:"user:<id>", version:<role_version>, payload:{role}}`. If signing keys are missing the role change rolls back.'));
C.push(B('**Every privileged request:** `loadSession()` → `effectiveRole()` loads the newest grant, verifies it and cross-checks role and version against `users`. Under `PQ_ENFORCE=enforce` a failure downgrades the request to sipper and logs `pq.grant.invalid`; any unrecognised value of `PQ_ENFORCE` counts as enforce, so a typo cannot switch the control off.'));
C.push(B('**Audit checkpoints (Milestone C):** each audit row stores `hash = SHA-384(canonical{v, prev_hash, at, actor_id, action, target, request_id})` under an advisory lock. A checkpoint is the Merkle root + count + last id + chain head, dual-signed and committed to git; `verify-artifacts` exits 4 on tampering.'));
C.push(H2('8.5 What Is Specific to Serverless'));
C.push(...T('Serverless constraints and how the design handles them', ['Constraint', 'Risk for PQC', 'How it is handled', 'Evidence'], [
  ['No control over the runtime image', 'A Node with OpenSSL < 3.5 has no ML-KEM/ML-DSA/SLH-DSA', '`engines: "24.x"`; Vercel dashboard changed 26.x → 24.x; fail-fast `pqSupport()`; `/api/health` exposes booleans', 'Live /api/health (Fig. 8)'],
  ['Edge TLS is the platform’s', 'Cannot pin groups for browser → Vercel', 'Prove it instead (tls-check); pin the hop we own (function → Neon)', 'Fig. 6'],
  ['Cold starts', 'PQ key handling could slow first request', 'Measured: importing crypto modules 3.97 ms; ML-KEM ops < 0.11 ms cold', 'Table 42'],
  ['Short-lived instances, connection churn', 'Each new connection repeats the larger hybrid handshake', 'Pool idle 60 s, `max: 3`: warm requests reuse the TLS session', 'Table 41'],
  ['Bundle size limits', 'A PQ library adds MBs and native code', 'Zero: `node:crypto` / OpenSSL only', 'Table 42'],
  ['Read-only filesystem, no local key store', 'Where do keys live?', 'Public trust store shipped via `includeFiles: keys/**`; private keys in production-only Sensitive env vars', 'vercel.json'],
  ['maxDuration 10 s', 'SLH-DSA signing ~0.49 s', 'Sign only on rare Admin role changes and checkpoints; verify (0.56 ms) on hot path', 'Fig. 16'],
  ['Short log retention (Hobby ~1 h)', 'Runtime proof disappears', 'Captured immediately after deploy into evidence/', '3.3-production-hybrid-tls.txt'],
], [19, 22, 39, 20]));
C.push(H2('8.6 How to Run the Proof of Concept'));
C.push(...T('PoC execution guide (prerequisite: Node 24, OpenSSL ≥ 3.5, `npm ci`)', ['Goal', 'Command', 'Needs'], [
  ['PQ unit tests', 'node --test backend/pq/*.test.js backend/db/tls.test.js backend/auditChain.test.js backend/roleGrants.test.js', 'nothing (PGlite)'],
  ['Verification suite', 'npm run verify', 'nothing'],
  ['Probe every TLS hop (PQ only)', 'npm run tls-check', 'network; DATABASE_URL for the Neon line'],
  ['TLS benchmark', 'npm run pq-bench -- 30 evidence/3.3-pq-bench.csv', 'network'],
  ['Signature attack PoC', 'npm run pq-poc', 'nothing (throwaway keys)'],
  ['Audit-log attack PoC', 'npm run audit-poc', 'nothing'],
  ['Signature benchmark / cold-warm', 'npm run pq-sig-bench · npm run pq-coldwarm', 'nothing'],
  ['Generate / revoke keys', 'npm run pq-keys -- <env> [--revoke <keyId>]', 'prints private keys: .env only'],
  ['Sign / verify checkpoints', 'npm run audit-checkpoint -- --env <env> · npm run verify-artifacts -- --env <env>', 'keys (sign only)'],
  ['Deployed check', 'GET /api/health, then Vercel runtime log for db.tls.hybrid-verified', 'Vercel access'],
], [24, 52, 24], { monoCols: [1] }));

C.push(H2('8.7 Evidence'));
C.push(P('The evidence is layered from the outside in: what the servers actually choose on the wire (8.7.1–8.7.3), what the deployed serverless function does in production (8.7.4–8.7.6), what the PQ signature layer accepts and rejects (8.7.7–8.7.11), and the production records it protects (8.7.12). Table 39 summarises it.'));

C.push(H3('8.7.1 Wire-level capture: the server selects X25519MLKEM768'));
C.push(P('Node cannot report a negotiated hybrid group (`getEphemeralKeyInfo()` returns `{}`), and no packet-capture tool was available, so `scripts/wire-handshake.mjs` runs the TLS socket over a recording stream and parses the plaintext ClientHello and ServerHello bytes itself. The ServerHello `key_share` names the group the **server** picked, so this proves the choice directly rather than by restriction.'));
C.push(B('With Node’s default list (hybrid first, then classical), Vercel, Google and Neon all **select** `X25519MLKEM768 (0x11EC)`: the servers prefer the post-quantum group whenever a client offers it.'));
C.push(B('Sizes on the wire match FIPS 203: client `key_share` 1,216 B (1,184 B ML-KEM-768 encapsulation key + 32 B X25519), server `key_share` 1,120 B (1,088 B ML-KEM ciphertext + 32 B X25519).'));
C.push(B('Negative: pure `MLKEM768 (0x0201)` is refused by Vercel with a handshake_failure alert, which is why the hybrid group is used.'));
C.push(B('Why the app policy matters: Neon still accepts a classical-only client (last block). Without `backend/tlsPolicy.js` a misconfigured client could silently fall back to X25519; the app offers only the hybrid group, so that cannot happen.'));
C.push(...FIGURE(path.join(FIG, 'fig-wire-handshake.png'), 'Raw ClientHello/ServerHello capture: Vercel, Google and Neon select X25519MLKEM768 (0x11EC); pure ML-KEM refused', 6.0));

C.push(H3('8.7.2 Real browser: Chrome NetLog of the live site'));
C.push(P('Headless Chrome 158 with a fresh profile loaded the live site while writing a NetLog (the format of chrome://net-export). Every `SSL_CONNECT` event for the app reports `key_exchange_group: 4588`, i.e. 0x11EC = X25519MLKEM768, over TLS 1.3. The server signature is classical (`rsa_pss_rsae_sha256`): the certificate is not post-quantum, only the key exchange is. Figure 5 is the screenshot Chrome took in the same session.'));
C.push(...FIGURE(path.join(FIG, 'fig-chrome-netlog.png'), 'Chrome NetLog: all three browser connections to spill-the-tea-jet.vercel.app used X25519MLKEM768'));
C.push(...FIGURE(path.join(FIG, 'fig-chrome-live-feed.png'), 'The live site as rendered by the same headless Chrome session (5 Dec 2026)', 5.2));

C.push(H3('8.7.3 Every hop accepts the hybrid group alone (npm run tls-check)'));
C.push(P('`npm run tls-check` offers **only** `X25519MLKEM768` with TLS 1.3; a server without the group would fail the handshake. The INFO lines show the classical fallbacks Vercel still keeps for old browsers (residual risk RR9). An independent OpenSSL 3.5 probe of Neon gave the same result.'));
C.push(...FIGURE(path.join(FIG, 'fig-tls-check.png'), 'npm run tls-check on 5 Dec 2026: site, Google sign-in and Neon all pass with the hybrid group only'));
C.push(...CODE(ev('3.3-neon-pqc-openssl.txt'), 'evidence/3.3-neon-pqc-openssl.txt (OpenSSL s_client -starttls postgres -groups X25519MLKEM768)'));

C.push(H3('8.7.4 The deployed serverless function uses the hybrid group (runtime logs)'));
C.push(P('Each new function instance logs `db.tls.hybrid-verified` after its first successful database transaction. Because the client offers only the hybrid group, the event cannot appear on a classical connection. Figure 7 shows fresh production events fetched through the Vercel API on 5 Dec 2026, from instances in fra1 and sfo1; the original rollout capture from 4 Dec follows.'));
C.push(...FIGURE(path.join(FIG, 'fig-vercel-logs.png'), 'Vercel production runtime logs, 5 Dec 2026: db.tls.hybrid-verified, TLSv1.3, X25519MLKEM768'));
C.push(...CODE(ev('3.3-production-hybrid-tls.txt'), 'evidence/3.3-production-hybrid-tls.txt (first production rollout, 4 Dec 2026)'));

C.push(H3('8.7.5 Live production check'));
C.push(P('Captured on 5 Dec 2026 at 09:10 UTC with `curl.exe`: `/api/health` reports the database reached over the hybrid link and both PQ signature algorithms available in the Vercel runtime; every security header is present; protected routes refuse anonymous callers; a write without the CSRF header gets 403.'));
C.push(...FIGURE(path.join(FIG, 'fig-live.png'), 'Live production: /api/health with PQ runtime booleans, security headers, 401/403 refusals'));

C.push(H3('8.7.6 Production incident observed during evidence capture'));
C.push(P('At 09:38 and again at 10:02 UTC a deployment (PRs #57 and #59, account details sealed with an offline ML-KEM key, schema v13) went to production before the production database was migrated from v12, so every API request returned 500 with “Database has schema v12 but the code needs v13” (`evidence/report-2026-12-05/14-vercel-runtime-logs.txt`). It was caught by the `/api/health` check in this evidence run and fixed by migrating the production database to v13; the next production deployment (`dpl_5L7vog6X54UaZEBkRpC5Hhn2RTRY`) answered 200 at 10:29 UTC and its runtime logs show `db.tls.hybrid-verified` again from 10:25, so the hybrid link kept working across the change. A follow-up commit (`efab6f0`, “Tell older schemas to migrate, not reset”) changed the error message. It shows why the runbook’s schema-version check before deploy matters, and that the app fails closed (no request runs against a mismatched schema). The read-only evidence scripts did not cause it.'));

C.push(H3('8.7.7 ML-KEM-768 hybrid computation, production keys and checkpoints (offline)'));
C.push(P('`scripts/pq-artifacts-offline.mjs` needs no private key and no database. Part [1] performs the same computation as one X25519MLKEM768 handshake, and its sizes match the wire capture exactly. Part [2] loads the committed production trust store: the keys really are `ml-dsa-65` and `slh-dsa-sha2-192s`, and their key ids recompute. Part [3] verifies both committed production checkpoints with both signatures. Part [4] tampers with copies in memory: a one-digit change to the Merkle root, a lowered row count, one flipped bit in either signature, a dropped signature, relabelling as preview, a suite downgrade and an added Ed25519 signature are all rejected.'));
C.push(...FIGURE(path.join(FIG, 'fig-pq-artifacts-offline.png'), 'ML-KEM hybrid step by step; production trust store; production checkpoints verified; 8 tampered copies rejected', 6.0));

C.push(H3('8.7.8 PQ unit tests'));
C.push(...FIGURE(path.join(FIG, 'fig-pq-tests.png'), 'Five PQ test suites: 64 tests, 64 pass, 0 fail (5 Dec 2026)', 5.6));
C.push(H3('8.7.9 Signature attack proof of concept'));
C.push(...FIGURE(path.join(FIG, 'fig-pq-poc.png'), 'npm run pq-poc: only the authentic artifact is accepted; 15/15 attacks behave as expected'));
C.push(H3('8.7.10 Tamper-evident audit log proof of concept'));
C.push(...FIGURE(path.join(FIG, 'fig-audit-poc.png'), 'npm run audit-poc: edits, deletions, insertions and forged checkpoints detected; C-8 is the documented limit'));
C.push(H3('8.7.11 Verification suite (PQC + TLS + ASVS)'));
C.push(P('`tests/verification/` adds 17 checks with explicit PASS criteria (`docs/verification-checklist.md`). V-PQC-01…04 exercise ML-KEM-768 directly (round trip, hybrid secret needs both halves, implicit rejection of a tampered ciphertext, freshness); V-PQC-05…07 run a real loopback TLS 1.3 handshake with the app’s database options and show that classical-only and TLS 1.2 clients, and untrusted certificates, are refused.'));
C.push(...FIGURE(path.join(FIG, 'fig-verify.png'), 'npm run verify: 17/17 verification checks pass'));

C.push(H3('8.7.12 Production records: audit log and role grants (read-only)'));
C.push(P('Both checks ran against the production Neon database in a `READ ONLY` transaction, over the app’s own hybrid TLS policy. `verify-artifacts` recomputed the SHA-384 chain over all 14 audit rows and checked both signed checkpoints against them. The grant check runs the same `checkGrant()` that `loadSession()` runs on every privileged request: all three privileged accounts have a valid dual-signed grant. Only account ids and roles are printed.'));
C.push(...FIGURE(path.join(FIG, 'fig-production-verify.png'), 'Production: audit log intact (chain + 2 signed checkpoints); every Moderator/Admin grant valid'));

C.push(H3('8.7.13 Evidence summary'));
C.push(...T('Deployed verification summary', ['Claim', 'Method', 'Result', 'Evidence'], [
  ['Servers choose the hybrid group when offered', 'Raw ServerHello parsed (wire-handshake.mjs)', 'Vercel, Google, Neon select 0x11EC; key shares 1,216 / 1,120 B', '09-wire-handshake.txt'],
  ['A real browser gets the hybrid group', 'Chrome 158 NetLog, live site', 'key_exchange_group 4588 on all 3 app connections', '10-chrome-netlog.txt'],
  ['Every hop accepts the hybrid group alone', 'npm run tls-check; OpenSSL s_client', 'PASS ×3; Negotiated X25519MLKEM768, Verification OK', '03-tls-check.txt, 3.3-neon-pqc-openssl.txt'],
  ['Production function → Neon is hybrid', 'Vercel runtime logs (4 and 5 Dec)', 'db.tls.hybrid-verified TLSv1.3 X25519MLKEM768', '14-vercel-runtime-logs.txt, 3.3-production-hybrid-tls.txt'],
  ['Vercel runtime has ML-DSA-65 and SLH-DSA', '/api/health', '"pq":{"ml-dsa-65":true,"slh-dsa-sha2-192s":true}', '07-live-production.txt'],
  ['Production trust store and checkpoints are genuine', 'Offline verification + 8 tampered copies', '2/2 checkpoints valid; 8/8 tampered copies rejected', '11-pq-artifacts-offline.txt'],
  ['Production audit log intact', 'verify-artifacts --env production (read-only)', 'Chain OK, both checkpoints valid', '12-verify-artifacts-production.txt'],
  ['Grants enforced and valid in production', 'checkGrant() on every privileged account (read-only)', '3/3 VALID', '13-role-grants-production.txt'],
], [26, 28, 26, 20]));

C.push(H2('8.8 Negative and Edge-Case Testing'));
C.push(...T('Negative tests: every attack must fail', ['Case', 'Expected', 'Observed', 'Evidence'], [
  ['Server offers only classical groups', 'Connection fails', 'Rejected', 'V-PQC-06, 3.3-tls-pqc.txt'],
  ['TLS 1.2 client against the DB policy', 'Refused', 'Refused', 'V-PQC-06'],
  ['Untrusted certificate over the hybrid group', 'Refused', 'Refused', 'V-PQC-07'],
  ['URL tries `ssl=no-verify&sslmode=disable`', 'Policy kept', 'Kept', 'tls.test.js'],
  ['Runtime lacks ML-KEM', 'Start-up error, no silent fallback', 'Throws', 'tlsPolicy.js'],
  ['Unsupported groups (SecP256r1MLKEM768, SecP384r1MLKEM1024, pure MLKEM768)', 'Fail', '0/30 on Vercel and Neon', '3.3-pq-bench.txt'],
  ['Tampered ML-KEM ciphertext', 'Wrong secret (implicit rejection)', 'Never the real secret', 'V-PQC-03'],
  ['Payload edited / moved to another user', 'Reject', 'Both families BAD / subject mismatch', 'PoC A-1, A-2'],
  ['One signature removed / corrupted / swapped', 'Reject (2-of-2)', 'Rejected', 'PQ-04/05/06, A-3'],
  ['Only one private key stolen', 'Reject', 'Other family BAD', 'PQ-09, PQ-10'],
  ['Attacker’s own keys / revoked keys', 'Reject', 'not trusted / revoked', 'PQ-07, PQ-14'],
  ['Replay of an older grant', 'Reject', 'version older than 3', 'PQ-08'],
  ['Preview artifact in production', 'Reject', 'signed for preview', 'PQ-13'],
  ['Downgrade to ML-DSA only / Ed25519 instead', 'Reject', 'suite mismatch / unknown signature', 'PQ-15a, PQ-15b'],
  ['Moderator written straight into the DB', 'Acts as sipper', '403 on /queue, pq.grant.invalid', 'PQ-02, Fig. 10'],
  ['Audit row edited and every later hash recomputed', 'Detect', 'Signed Merkle root differs', 'C-3'],
  ['Rows newer than the last checkpoint deleted', 'Known limit', 'Not detected', 'C-8 (runbook G: checkpoint often)'],
], [38, 18, 22, 22]));

C.push(H2('8.9 Performance and Payload'));
C.push(...T('TLS 1.3 handshake cost: classical vs hybrid (30 rounds, 4 Dec 2026)', ['Metric', 'X25519', 'X25519MLKEM768', 'Difference'], [
  ['Vercel edge handshake, median (p90)', '111.0 ms (115.0)', '112.2 ms (114.3)', '+1.2 ms, inside p90 spread'],
  ['Neon handshake, median (p90)', '59.9 ms (62.4)', '61.0 ms (62.9)', '+1.1 ms, inside spread'],
  ['Neon full connection (TCP + SSLRequest + TLS + SCRAM)', '345.5 ms', '346.8 ms', '+1.3 ms'],
  ['SELECT 1 on an open connection', '56.1 ms', '55.6 ms', 'none'],
  ['Handshake bytes client / server (Neon)', '288 / 4,590', '1,464 / 5,678', '+1,176 / +1,088 (ML-KEM key / ciphertext)'],
  ['Extra round trips', '—', '0', 'largest flight ~5.7 KB < TCP initial window'],
], [36, 18, 20, 26]));
C.push(...FIGURE(path.join(EV, '3.3-pq-bench-chart.png'), 'Handshake time and bytes for each key-exchange group (evidence/3.3-pq-bench-chart.png)'));
C.push(...FIGURE(path.join(FIG, 'fig-sig-bench.png'), 'npm run pq-sig-bench (5 Dec 2026): Ed25519 baseline vs ML-DSA-65, SLH-DSA-SHA2-192s and the deployed dual suite'));
C.push(...T('Serverless cold vs warm cost of the crypto operations (npm run pq-coldwarm, 5 Dec 2026)', ['Operation', 'Cold first call', 'Warm median'], [
  ['Import crypto modules (crypto.js, pq/dualSign.js)', '3.967 ms', '—'],
  ['ML-KEM-768 keygen / encapsulate / decapsulate', '0.082 / 0.051 / 0.103 ms', '0.031 / 0.021 / 0.026 ms'],
  ['X25519 keygen + ECDH', '0.187 ms', '0.050 ms'],
  ['ML-DSA-65 sign / verify', '0.321 / 0.220 ms', '0.466 / 0.096 ms'],
  ['SLH-DSA-SHA2-192s sign / verify', '482.0 / 0.493 ms', '485.6 / 0.421 ms'],
  ['Dual-sign role grant', '486.4 ms', '488.0 ms'],
  ['AES-256-GCM encrypt / decrypt', '0.220 / 0.213 ms', '0.010 / 0.012 ms'],
  ['Memory: RSS growth during PQ work', '3.0 MB', '—'],
  ['Bundle added by PQ (no library)', '0 KB', '—'],
], [46, 27, 27]));
C.push(P('**Conclusions.** The hybrid handshake has no measurable time cost; it costs about 2.2 KB per new connection, and the 60-second idle pool means warm serverless invocations rarely pay even that. Dual signing (~0.49 s) only happens on rare Admin actions; verification (~0.56 ms) runs on every privileged request. A dual signature is 19,533 bytes (≈26 KB as base64 JSON) per grant or checkpoint — acceptable for low-volume records.'));

C.push(H2('8.10 Limitations of the PoC'));
C.push(...T('PQC limitations and mitigations', ['Limitation', 'Mitigation'], [
  ['Hybrid-only DB link is brittle: if Neon drops the group the app cannot reach the DB', '`/api/health` 500 + `npm run tls-check` detect it; Vercel instant rollback'],
  ['Browser → Vercel still accepts classical X25519 and TLS 1.2 (RR9)', 'Vercel-controlled; all current major browsers offer the hybrid group'],
  ['Certificates (Vercel, Neon) and Google ID tokens are RSA', 'Authentication only: forging needs a live quantum attacker, so no HNDL exposure; track ML-DSA certificates'],
  ['PQ private keys live in Vercel env vars, not a KMS/HSM', 'Production-only Sensitive vars; revocation script; KMS on roadmap'],
  ['Theft of BOTH private keys defeats the signatures', 'Revoke via `pq-keys --revoke`; runbook F'],
  ['Audit rows newer than the last checkpoint rely on the unkeyed chain (C-8)', 'Checkpoint daily and before each demo (runbook G)'],
  ['2-of-2 composition is our own design, not externally reviewed', 'Built only from FIPS primitives; 64 tests + PoC'],
  ['Benchmarks from one laptop (~56 ms RTT); in-region fra1 → Neon not measured', 'Reported as “no measurable difference”'],
  ['Preview shares the production Neon database', 'Separate Neon branch for Preview is future work'],
], [52, 48]));

// 9 Security testing
C.push(H1('9 Security Testing'));
C.push(H2('9.1 Security Tests'));
C.push(...T('Security tests and results', ['ID', 'Test', 'Expected', 'Result'], [
  ['V-ASVS-01', 'Every API response carries HSTS, nosniff, strict CSP, no-store', 'Headers present', 'PASS'],
  ['V-ASVS-02', 'React page gets the same headers from vercel.json', 'Identical', 'PASS'],
  ['V-ASVS-03', 'zod rejects unknown fields, wrong types, oversize, non-JSON', '400 / 415', 'PASS'],
  ['V-ASVS-04', 'SQL injection payloads', 'Rejected or stored as data', 'PASS'],
  ['V-ASVS-05', '6th failed Admin login in a row', '429 + Retry-After', 'PASS'],
  ['V-ASVS-06', 'IDOR: spiller edits/deletes another spiller’s cup', '403/404', 'PASS'],
  ['V-ASVS-07', 'Lower roles call higher-role routes directly', '403', 'PASS'],
  ['LIVE-01', 'GET /api/queue and /api/admin/inspect signed out (production)', '401', 'PASS (Fig. 8)'],
  ['LIVE-02', 'POST /api/cups without CSRF header (production)', '403', 'PASS (Fig. 8)'],
  ['LIVE-03', 'Security headers on API and React page (production)', 'All present', 'PASS (Fig. 8)'],
  ['CSRF', 'Cross-site form (text/plain), wrong header value', '403', 'PASS (csrf.test.js)'],
  ['MFA', 'Concurrent logins reuse one TOTP step; recovery code reuse', 'Only one succeeds', 'PASS (3.5 evidence)'],
  ['Stats', 'GET /api/stats by each role', '200 only for Moderator/Admin after MFA', 'PASS (4.2 evidence)'],
  ['SAST', 'Semgrep p/owasp-top-ten + p/react, 218 rules, 78 files', '0 findings', 'PASS (1.6 evidence)'],
  ['Deps', 'npm audit --audit-level=high; pip-audit', 'No high vulns', 'PASS (CI)'],
  ['Secrets', 'gitleaks over full history', 'No leaks', 'PASS (CI)'],
], [12, 46, 22, 20]));
C.push(H2('9.2 Full Test Suite'));
C.push(...FIGURE(path.join(FIG, 'fig-full-tests.png'), 'npm test on 5 Dec 2026: 419 tests, 416 pass, 1 fail, 2 skipped; the failing test passes on re-run'));
C.push(H2('9.3 Test Finding: One Flaky Assertion'));
C.push(P('The full run on 5 Dec 2026 had **one failure**: `ipTag hides the address, is stable per IP, and is separate from the other tags` (`backend/crypto.test.js:148`). The test uses a random PEPPER each run and asserts that the 64-character hex tag does not contain the substrings “203” or “113” (from the sample IP 203.0.113.7). A random hex string contains one of those by chance in roughly 1 run in 30, which is what happened. Re-running the file three times gave 24/24 passes each time (`evidence/report-2026-12-05/06b-flaky-test-rerun.txt`).'));
C.push(P('This is a flaw in the test, not in `ipTag()`: the tag is a keyed HMAC and never contains the IP. **Fix to make:** replace the substring check with a check that the tag differs from a plain hash of the IP and from tags under a different pepper. The 2 skipped tests need an external Postgres (`TEST_DATABASE_URL`) and run in CI.'));
C.push(H2('9.4 Load Test (k6)'));
C.push(...T('k6 load test, local stack (5 Dec 2026)', ['VUs', 'Homepage p95', 'Feed p95', 'Requests/s', 'HTTP errors'], [
  ['5', '3.17 ms', '4.64 ms', '10.20', '0%'], ['10', '2.57 ms', '3.78 ms', '20.06', '0%'],
  ['25', '3.66 ms', '5.11 ms', '49.90', '0%'], ['50', '6.38 ms', '9.83 ms', '99.47', '0%'],
], [12, 22, 22, 22, 22]));
C.push(P('Local only (Vercel requires prior approval for hosted load tests). Raw logs: `evidence/performance/`.'));

// 10 Logging and monitoring
C.push(H1('10 Logging, Monitoring and Recovery'));
C.push(H2('10.1 Log Sources'));
C.push(...T('Log and monitoring sources', ['Source', 'What it records', 'Where to read it'], [
  ['`logSafe()` JSON events', 'auth, mfa.step-up, role.changed, authz.denied, csrf.rejected, pq.grant.invalid, db.tls.hybrid-verified; request id on each', 'Vercel runtime logs'],
  ['audit_log table', 'Privileged actions, logins, 403s; hash-chained', 'Admin → Audit page (`/api/admin/audit`)'],
  ['Signed checkpoints', 'Merkle root of the audit log at a point in time', '`audit-checkpoints/` in git; `npm run verify-artifacts`'],
  ['/api/health', 'DB reachable over hybrid TLS; PQ algorithms present', 'Browser / uptime check'],
  ['Vercel + Neon usage graphs', 'Traffic, compute, errors', 'Dashboards (runbook E)'],
], [22, 50, 28]));
C.push(H2('10.2 Contingency Runbook'));
C.push(P('`docs/runbook.md` defines roles during an incident, a first-hour timeline, and seven scenarios. Each uses tooling we built.'));
C.push(...T('Recovery approach per incident type', ['Scenario', 'Detect', 'Contain (first hour)', 'Recover / verify'], [
  ['A: role misconfigured', 'Attack suite fails; authz anomalies in audit log', 'Vercel rollback; Admin → “Sign out a whole role”', 'Fix matrix + test; re-run `npm run attack`; review audit for the window'],
  ['B: MFA secret leaked', 'Unexpected mfa events, user report', 'Admin → MFA reset (fresh TOTP) + revoke sessions; for an Admin, second Admin acts', 'Re-enrol; new recovery codes; audit review'],
  ['C: key exposure (DATA_KEY / PEPPER)', 'gitleaks alert, env access review', 'Rotate DATA_KEY (`rotate-data-key.js`); sign out every role', 'Breach decision (Law 151/2020)'],
  ['D: k too low', 'Stats review', 'Stop exports', 'Raise k; re-run `k_anonymity.py`; `npm run load-stats`'],
  ['E: flood attack', 'Vercel/Neon graphs, 429 spikes', 'Attack Challenge Mode, Firewall rule', 'Review rate limits'],
  ['F: PQ signing key compromised', 'Unknown grants, pq.grant.invalid', '`npm run pq-keys -- production --revoke <keyId>`; new pair', '`pq-bootstrap --resign`; `verify-artifacts`'],
  ['G: audit log changed', '`verify-artifacts` exit 4 (TAMPERING DETECTED)', 'Freeze Admin actions; preserve DB branch', 'Neon PITR into a branch; compare with signed checkpoint'],
  ['DB TLS failure after a TLS change', '`/api/health` 500, TLS error in logs', 'Vercel instant rollback', 'Revert commit; `npm run tls-check`'],
], [18, 24, 30, 28]));

// 11 Limitations
C.push(H1('11 Limitations and Future Work'));
C.push(...T('Limitations and proposed improvements', ['Limitation', 'Proposed improvement'], [
  ['Live app connects to Neon as the database owner, so the owner could disable triggers (detected, not prevented)', 'Set up the least-privilege `spill_app` role (INSERT/SELECT only on audit_log, role_grants)'],
  ['PQ private keys in env vars', 'Move signing to a KMS/HSM that supports FIPS 204/205 keys'],
  ['Checkpoints are manual', 'Automate daily via CI or Vercel Cron'],
  ['Preview uses the production database', 'Separate Neon branch for Preview'],
  ['CSP still lists fonts.googleapis.com and fonts.gstatic.com although the fonts are now self-hosted', 'Remove the two unused Google origins from the CSP in both securityHeaders.js and vercel.json (headers.test.js keeps them in step)'],
  ['Flaky `ipTag` assertion (Section 9.3)', 'Rewrite the assertion'],
  ['Classical certificates and ID tokens', 'Track ML-DSA certificates in the Web PKI and Google’s PQ roadmap; watch TCP initial-window effects of larger certificates'],
  ['Hybrid handshake evidence is a parsed byte capture and a Chrome NetLog, not a Wireshark PCAP', 'Optional: capture a PCAP with Wireshark for the presentation'],
  ['Code reached production before its schema migration (8.7.6)', 'Add a CI or deploy check that the target database is at SCHEMA_VERSION before promoting'],
], [50, 50]));

// References
C.push(H1('References'));
[
  'National Institute of Standards and Technology (2024) FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard. Gaithersburg: NIST.',
  'National Institute of Standards and Technology (2024) FIPS 204: Module-Lattice-Based Digital Signature Standard. Gaithersburg: NIST.',
  'National Institute of Standards and Technology (2024) FIPS 205: Stateless Hash-Based Digital Signature Standard. Gaithersburg: NIST.',
  'IETF (2026) RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement for TLS 1.3. Available at: https://www.rfc-editor.org/rfc/rfc10024.html',
  'IETF (2026) draft-ietf-tls-ecdhe-mlkem: Post-quantum hybrid ECDHE-MLKEM key agreement for TLSv1.3. Available at: https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/',
  'National Security Agency (2026) Immediate Actions to Push Toward Post-Quantum, Cybersecurity Advisory PP-26-4956, December 2026.',
  'Vercel (2025) Vercel’s response to the NSA guidance on post-quantum cryptography. Available at: https://vercel.com/blog/vercels-response-to-the-nsa-guidance-on-post-quantum-cryptography',
  'Vercel (2026) Encryption and TLS. Available at: https://vercel.com/docs/cdn-security/encryption',
  'Node.js (2025) Node.js v22.20.0 release notes (OpenSSL 3.5). Available at: https://nodejs.org/en/blog/release/v22.20.0',
  'OWASP Foundation (2021) Application Security Verification Standard 4.0.3. Available at: https://owasp.org/www-project-application-security-verification-standard/',
  'NIST (2017) SP 800-63B: Digital Identity Guidelines — Authentication and Lifecycle Management.',
  'NIST (2022) SP 800-218: Secure Software Development Framework (SSDF) v1.1.',
  'IETF (2013) RFC 6962: Certificate Transparency (Merkle tree hashing). · IETF (2020) RFC 8785: JSON Canonicalization Scheme.',
  'Arab Republic of Egypt (2020) Law No. 151 of 2020 on the Protection of Personal Data.',
].forEach((r) => C.push(N(r, 'refs')));

// Contribution statement
C.push(H1('Individual Contribution Statement'));
C.push(P('To be completed and signed by each member. Percentages are placeholders for the team to agree and must sum to about 100%.'));
C.push(...T(null, ['Name', 'Role(s)', 'Tasks led / contributed', 'Est. % effort', 'Signature / date'], [
  ['Habiba Mohamed Harfoosh', 'Lead developer, standards owner', 'Schema, RBAC, sessions, Google sign-in, validation, headers, rate limits, retention, WP 3.3 TLS/PQC, PQ-ACIL signatures and audit chain, verification suite', '', ''],
  ['Mayan Tamer Nassar', 'Crypto, MFA and audit', 'AES-256-GCM module, TOTP MFA, audit log and Admin console, runbook tooling, continuity drill, UI', '', ''],
  ['Moaaz Mohamed Saeed', 'Threat modelling, transport security', 'STRIDE threat model and risk register, WP 3.3 ownership, TLS documentation', '', ''],
], [20, 18, 38, 10, 14]));

// Appendices
C.push(H1('Appendix A. Evidence Index'));
C.push(...T(null, ['File (under SpillTheTea/)', 'What it shows'], [
  ['evidence/report-2026-12-05/00-runtime.txt', 'Node and OpenSSL versions used for the re-runs'],
  ['evidence/report-2026-12-05/01-pq-poc.txt', 'Signature attack PoC, 15/15'],
  ['evidence/report-2026-12-05/02-audit-poc.txt', 'Audit-log tamper PoC'],
  ['evidence/report-2026-12-05/03-tls-check.txt', 'PQ-only TLS probe of every hop'],
  ['evidence/report-2026-12-05/04-pq-tests.txt', '64 PQ unit tests'],
  ['evidence/report-2026-12-05/05-pq-sig-bench.txt', 'Signature benchmark'],
  ['evidence/report-2026-12-05/06-full-tests.txt, 06b-flaky-test-rerun.txt', 'Full suite (419 tests) and the flaky-test re-run'],
  ['evidence/report-2026-12-05/07-live-production.txt', 'Live headers, /api/health, 401/403 refusals'],
  ['evidence/report-2026-12-05/08-verification-suite.txt', '17 verification checks'],
  ['evidence/report-2026-12-05/09-wire-handshake.txt', 'Parsed ClientHello/ServerHello: server-selected group and key-share sizes'],
  ['evidence/report-2026-12-05/10-chrome-netlog.txt', 'Chrome NetLog extract: key_exchange_group 4588 for the live site'],
  ['evidence/report-2026-12-05/11-pq-artifacts-offline.txt', 'ML-KEM hybrid demo, production keys, checkpoint verification and tampering'],
  ['evidence/report-2026-12-05/12-verify-artifacts-production.txt, 13-role-grants-production.txt', 'Read-only production audit-log and role-grant verification'],
  ['evidence/report-2026-12-05/14-vercel-runtime-logs.txt', 'Fresh production runtime logs and the v13 incident record'],
  ['evidence/report-2026-12-05/scripts/', 'The evidence scripts (wire-handshake, pq-artifacts-offline, verify-grants-production)'],
  ['evidence/report-2026-12-05/figures/', 'Rendered figures used in this report'],
  ['evidence/3.3-*.txt, 3.3-pq-bench.csv', 'TLS/PQC probes, deployed runtime logs, benchmark raw data'],
  ['evidence/pq-signatures/', 'Signature proofs, privilege-escalation test, Vercel runtime check'],
  ['evidence/performance/', 'k6 runs and PQ cold/warm benchmark'],
  ['evidence/verification/2026-12-05/', 'Verification run outputs and latency data'],
  ['audit-checkpoints/production-00000N.json, keys/pq-public.production.json', 'Signed production checkpoints and pinned public keys'],
], [45, 55], { monoCols: [0] }));
C.push(H1('Appendix B. Application Screenshots'));
C.push(...FIGURE(path.join(EV, 'feed-desktop.png'), 'Feed on desktop: cups under app-generated pseudonyms with fuzzy times'));
C.push(...FIGURE(path.join(EV, '3.1-mfa-prompt.png'), 'TOTP MFA prompt for a Moderator during sign-in'));
C.push(...FIGURE(path.join(EV, '3.1-mfa-reports.png'), 'Moderator reports queue after MFA'));
C.push(...FIGURE(path.join(EV, 'account-mobile.png'), 'Account page on mobile', 2.6));
C.push(H1('Appendix C. Raw Outputs'));
C.push(...CODE(rv('03-tls-check.txt'), 'C.1 npm run tls-check (5 Dec 2026)'));
C.push(...CODE(rv('09-wire-handshake.txt'), 'C.1b Wire-level handshake capture (5 Dec 2026)'));
C.push(...CODE(rv('10-chrome-netlog.txt'), 'C.1c Chrome NetLog extract (5 Dec 2026)'));
C.push(...CODE(rv('11-pq-artifacts-offline.txt'), 'C.1d Offline PQ artifact check (5 Dec 2026)'));
C.push(...CODE(rv('07-live-production.txt').map((l) => (l.length > 150 ? l.slice(0, 150) + '…' : l)), 'C.2 Live production check (5 Dec 2026)'));
C.push(...CODE(ev('3.3-pq-bench.txt').filter((l) => !l.startsWith('round')), 'C.3 npm run pq-bench -- 30 (4 Dec 2026)'));
C.push(...CODE(ev('pq-signatures/vercel-runtime.txt'), 'C.4 Vercel runtime PQ check'));
C.push(...CODE(rv('05-pq-sig-bench.txt').filter((l) => !/done$/.test(l)), 'C.5 npm run pq-sig-bench (5 Dec 2026)'));

// ---------- document ----------
const doc = new Document({
  creator: 'Spill The Tea team',
  title: 'Spill The Tea — Technical Report: Services, Security Controls and PQC Proof of Concept',
  features: { updateFields: true },
  styles: {
    default: { document: { run: { font: FONT, size: 22 } } },
    paragraphStyles: [
      { id: 'Heading1', name: 'Heading 1', basedOn: 'Normal', next: 'Normal', quickFormat: true,
        run: { font: FONT, size: 34, bold: true, color: ACCENT }, paragraph: { spacing: { before: 240, after: 160 }, keepNext: true, outlineLevel: 0 } },
      { id: 'Heading2', name: 'Heading 2', basedOn: 'Normal', next: 'Normal', quickFormat: true,
        run: { font: FONT, size: 28, bold: true, color: '2E75B6' }, paragraph: { spacing: { before: 240, after: 120 }, keepNext: true, outlineLevel: 1 } },
      { id: 'Heading3', name: 'Heading 3', basedOn: 'Normal', next: 'Normal', quickFormat: true,
        run: { font: FONT, size: 24, bold: true, color: '404040' }, paragraph: { spacing: { before: 200, after: 80 }, keepNext: true, outlineLevel: 2 } },
    ],
  },
  numbering: {
    config: [
      { reference: 'bullets', levels: [{ level: 0, format: LevelFormat.BULLET, text: '•', alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 270 } } } },
        { level: 1, format: LevelFormat.BULLET, text: '–', alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 1000, hanging: 270 } } } }] },
      { reference: 'steps', levels: [{ level: 0, format: LevelFormat.DECIMAL, text: '%1.', alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 300 } } } }] },
      { reference: 'refs', levels: [{ level: 0, format: LevelFormat.DECIMAL, text: '[%1]', alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 600, hanging: 600 } } } }] },
    ],
  },
  sections: [{
    properties: { page: { margin: { top: 1440, bottom: 1440, left: 1440, right: 1440 } } },
    headers: { default: new Header({ children: [new Paragraph({ alignment: AlignmentType.RIGHT, children: [new TextRun({ text: 'Spill The Tea — Technical Report (STT-TechReport-PQC-v1.0)', size: 16, color: '808080' })] })] }) },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: 'Page ', size: 18, color: '808080' }), new TextRun({ children: [PageNumber.CURRENT], size: 18, color: '808080' })] })] }) },
    children: C,
  }],
});

Packer.toBuffer(doc).then((buf) => { fs.writeFileSync(OUT + '.lists.txt', tableList.concat(figList).join(String.fromCharCode(10))); fs.writeFileSync(OUT, buf); console.log('written', OUT, buf.length, 'bytes;', tableNo, 'tables,', figNo, 'figures'); });
