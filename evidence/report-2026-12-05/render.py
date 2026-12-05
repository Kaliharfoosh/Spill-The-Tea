import sys, os, re
from PIL import Image, ImageDraw, ImageFont
EV = sys.argv[1]; OUT = os.path.join(EV, 'figures')
MONO = ImageFont.truetype('C:/Windows/Fonts/consola.ttf', 15)
MONOB = ImageFont.truetype('C:/Windows/Fonts/consolab.ttf', 15)
SANS = ImageFont.truetype('C:/Windows/Fonts/arial.ttf', 17)
SANSB = ImageFont.truetype('C:/Windows/Fonts/arialbd.ttf', 18)
SMALL = ImageFont.truetype('C:/Windows/Fonts/arial.ttf', 14)

def term(name, title, lines, maxw=118):
    wrapped = []
    for l in lines:
        l = l.rstrip('\n').replace('\t', '    ')
        while len(l) > maxw:
            wrapped.append(l[:maxw]); l = '    ' + l[maxw:]
        wrapped.append(l)
    lh = 19; w = 9 + 8.3 * maxw + 30; h = 46 + lh * len(wrapped) + 18
    img = Image.new('RGB', (int(w), int(h)), (24, 26, 32)); d = ImageDraw.Draw(img)
    d.rectangle([0, 0, w, 32], fill=(48, 51, 60))
    for i, c in enumerate([(237, 106, 94), (245, 191, 79), (98, 197, 84)]):
        d.ellipse([12 + i * 22, 10, 24 + i * 22, 22], fill=c)
    d.text((86, 8), title, font=SMALL, fill=(210, 212, 220))
    y = 42
    for l in wrapped:
        col = (220, 223, 228); f = MONO
        if re.search(r'\b(PASS|pass \d+|✔|DETECTED|as expected|exit 0|All required|Every result|15/15|tests \d+)', l): col = (126, 211, 138)
        if re.search(r'(REJECT|BAD|✖|FAIL|fail [1-9]|HTTP 40[13])', l): col = (240, 170, 110)
        if re.search(r'^(PS |\$ |> |===)', l): col = (120, 180, 250); f = MONOB
        if 'INFO' in l: col = (150, 190, 240)
        d.text((14, y), l, font=f, fill=col); y += lh
    img.save(os.path.join(OUT, name)); print(name, img.size)

def rd(f): return open(os.path.join(EV, f), encoding='utf-8', errors='replace').read().splitlines()

term('fig-tls-check.png', 'PowerShell - npm run tls-check (5 Dec 2026)', ['> npm run tls-check'] + rd('03-tls-check.txt'))
poc = rd('01-pq-poc.txt')
term('fig-pq-poc.png', 'PowerShell - npm run pq-poc (dual-family PQ signature attack PoC)', ['> npm run pq-poc'] + poc)
term('fig-audit-poc.png', 'PowerShell - npm run audit-poc (tamper-evident audit log PoC)', ['> npm run audit-poc'] + rd('02-audit-poc.txt'))
t = [l for l in rd('04-pq-tests.txt') if l.startswith(('✔', '✖', 'ℹ', 'exit'))]
term('fig-pq-tests.png', 'PowerShell - PQ unit test suites (node --test, 5 suites)', ['> node --test backend/pq/*.test.js backend/db/tls.test.js backend/auditChain.test.js backend/roleGrants.test.js'] + t, maxw=128)
v = [l for l in rd('08-verification-suite.txt') if l.startswith(('✔', '✖', 'ℹ', 'exit'))]
term('fig-verify.png', 'PowerShell - npm run verify (PQC, TLS and ASVS verification suite)', ['> npm run verify'] + v, maxw=124)
term('fig-sig-bench.png', 'PowerShell - npm run pq-sig-bench', ['> npm run pq-sig-bench'] + [l for l in rd('05-pq-sig-bench.txt') if 'done' not in l])
term('fig-live.png', 'PowerShell - curl.exe against the live production deployment', rd('07-live-production.txt'), maxw=124)
full = [l for l in rd('06-full-tests.txt') if l.startswith('ℹ') or l.startswith('✖ failing') or l.startswith('exit')]
term('fig-full-tests.png', 'PowerShell - npm test (full suite) and re-run of the flaky test', ['> npm test'] + full + [''] + ['> node --test backend/crypto.test.js   (x3)'] + rd('06b-flaky-test-rerun.txt')[1:4])

# ---------- PQC hop diagram ----------
W, H = 1500, 760
img = Image.new('RGB', (W, H), 'white'); d = ImageDraw.Draw(img)
def box(x, y, w, h, title, lines, fill, edge):
    d.rounded_rectangle([x, y, x + w, y + h], 14, fill=fill, outline=edge, width=3)
    d.text((x + 14, y + 10), title, font=SANSB, fill=(20, 20, 30))
    for i, l in enumerate(lines): d.text((x + 14, y + 40 + i * 22), l, font=SMALL, fill=(40, 40, 50))
def arrow(x1, y1, x2, y2, col, label, lab2=None, off=-34):
    d.line([x1, y1, x2, y2], fill=col, width=5)
    import math
    a = math.atan2(y2 - y1, x2 - x1)
    p = [(x2, y2), (x2 - 18 * math.cos(a - .4), y2 - 18 * math.sin(a - .4)), (x2 - 18 * math.cos(a + .4), y2 - 18 * math.sin(a + .4))]
    d.polygon(p, fill=col)
    mx, my = (x1 + x2) / 2, (y1 + y2) / 2
    d.text((mx - 110, my + off), label, font=SANSB, fill=col)
    if lab2: d.text((mx - 110, my + off + 22), lab2, font=SMALL, fill=(60, 60, 70))
d.text((30, 20), 'Spill The Tea: serverless architecture and post-quantum protection on each hop', font=ImageFont.truetype('C:/Windows/Fonts/arialbd.ttf', 24), fill=(20, 30, 60))
box(20, 120, 250, 170, 'Browser (React 19 SPA)', ['Chrome / Firefox / Safari', 'offers X25519MLKEM768', '__Host-sid cookie', 'X-Requested-With header'], (232, 240, 254), (66, 133, 244))
box(430, 90, 330, 230, 'Vercel edge (CDN, fra1)', ['TLS termination (Vercel-managed)', 'HSTS 2 y, CSP, nosniff (vercel.json)', 'Static React build (Vite)', 'Rewrites /api/* -> function', 'Cron: /api/cron/prune 03:00'], (243, 232, 255), (142, 68, 173))
box(430, 420, 330, 280, 'Serverless function api/index.js', ['Node 24 (OpenSSL 3.5.6), maxDuration 10 s', 'Express 5: requestId, headers, CSRF,', '  JSON 20 kb, session, MFA, requirePerm', 'AES-256-GCM fields  (backend/crypto.js)', 'tlsPolicy.js: TLS 1.3 + X25519MLKEM768', 'dualSign.js: ML-DSA-65 + SLH-DSA-192s', 'keys/pq-public.production.json (trust)', 'Env vars: keys, PEPPER, PQ private keys'], (255, 243, 224), (230, 126, 34))
box(1000, 420, 460, 200, 'Neon Postgres (eu-central-1, pooler)', ['Encrypted fields (v1: AES-GCM ciphertext)', 'role_grants: dual-signed artifacts', 'audit_log: SHA-384 hash chain', 'Certificate RSA (verified, hostname checked)'], (225, 245, 233), (39, 174, 96))
box(1000, 110, 460, 170, 'Google OAuth / OpenID Connect', ['oauth2.googleapis.com', 'PKCE S256, state + nonce, scopes openid email', 'ID token RS256 verified once at sign-in'], (253, 237, 236), (219, 68, 55))
box(1000, 660, 460, 80, 'GitHub (repo + Actions CI)', ['audit-checkpoints/*.json (signed Merkle roots), keys/'], (240, 240, 240), (100, 100, 100))
arrow(280, 205, 430, 205, (142, 68, 173), '', None)
d.text((290, 215), 'Hop 1: TLS 1.3', font=SANSB, fill=(142,68,173)); d.text((290, 240), 'X25519MLKEM768', font=SMALL, fill=(60,60,70)); d.text((290, 258), '(Vercel default)', font=SMALL, fill=(60,60,70))
arrow(595, 320, 595, 420, (90, 90, 90), '', None)
d.text((610, 355), 'internal (Vercel)', font=SMALL, fill=(90, 90, 90))
arrow(760, 540, 1000, 540, (39, 174, 96), 'Hop 2: TLS 1.3 ONLY', 'X25519MLKEM768 only (ours)', off=-50)
arrow(760, 460, 1000, 230, (219, 68, 55), 'Hop 3: TLS 1.3', 'X25519MLKEM768 accepted', off=-40)
d.line([760, 680, 1000, 700], fill=(120, 120, 120), width=3)
d.text((790, 700), 'checkpoints committed via PR', font=SMALL, fill=(90, 90, 90))
img.save(os.path.join(OUT, 'fig-pqc-architecture.png')); print('fig-pqc-architecture.png')

# ---------- extra PoC evidence (round 2) ----------
term('fig-wire-handshake.png', 'PowerShell - raw ClientHello / ServerHello capture (wire-handshake.mjs)', ['> node --env-file=.env evidence/report-2026-12-05/scripts/wire-handshake.mjs'] + rd('09-wire-handshake.txt'), maxw=128)
term('fig-chrome-netlog.png', 'Chrome NetLog - SSL_CONNECT events for spill-the-tea-jet.vercel.app', rd('10-chrome-netlog.txt'), maxw=128)
term('fig-pq-artifacts-offline.png', 'PowerShell - ML-KEM hybrid, production keys and checkpoints, tampered copies', ['> node evidence/report-2026-12-05/scripts/pq-artifacts-offline.mjs'] + rd('11-pq-artifacts-offline.txt'), maxw=128)
term('fig-production-verify.png', 'PowerShell - read-only verification against the production Neon database', ['> npm run verify-artifacts -- --env production'] + rd('12-verify-artifacts-production.txt')[2:] + ['', '> node --env-file=.env evidence/report-2026-12-05/scripts/verify-grants-production.mjs'] + rd('13-role-grants-production.txt')[1:], maxw=124)
term('fig-vercel-logs.png', 'Vercel runtime logs (production) - db.tls.hybrid-verified', rd('14-vercel-runtime-logs.txt')[:10], maxw=150)
