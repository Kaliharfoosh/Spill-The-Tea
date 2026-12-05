# Verification suite, part 4: live checks against the deployed site and Neon (checklist V-TLS-*,
# V-LIVE-*, V-PERF-03 in docs/verification-checklist.md). Windows PowerShell 5.1 or PowerShell 7.
#
#   powershell -ExecutionPolicy Bypass -File scripts/verify-live.ps1 -NeonHost ep-xxxx.eu-central-1.aws.neon.tech
#
# Read-only: TLS handshakes, HEAD/GET requests, and anonymous requests that the API must REFUSE.
# It never logs in, never writes data, and never reads or prints DATABASE_URL. Pass only the Neon
# HOST name (Neon console -> Connect -> the part after '@' and before '/'), not the connection string.
# Output is saved to evidence/verification/<date>/live.txt and latency.csv for the report.
param(
  [string]$Site = 'spill-the-tea-jet.vercel.app',
  [string]$NeonHost = '',
  [int]$LatencyRequests = 10
)
$ErrorActionPreference = 'Continue'
$outDir = Join-Path 'evidence/verification' (Get-Date -Format 'yyyy-MM-dd')
New-Item -ItemType Directory -Force $outDir | Out-Null
$log = Join-Path $outDir 'live.txt'
$results = New-Object System.Collections.ArrayList

function Write-Log([string]$text) { Write-Host $text; Add-Content -Path $log -Value $text -Encoding utf8 }
function Add-Result([string]$id, [string]$check, [bool]$pass, [string]$detail) {
  $verdict = if ($pass) { 'PASS' } else { 'FAIL' }
  [void]$results.Add([pscustomobject]@{ Id = $id; Check = $check; Result = $verdict; Detail = $detail })
  Write-Log ("[{0}] {1} {2} - {3}" -f $verdict, $id, $check, $detail)
}
# Runs openssl through cmd so stdin is empty (s_client exits at once) and stderr is merged as plain text.
function Invoke-OpenSsl([string]$arguments) { (cmd /c "openssl $arguments < NUL 2>&1") -join "`n" }

Set-Content -Path $log -Value "Spill The Tea live verification $(Get-Date -Format o)  site=$Site" -Encoding utf8

# ------------------------------------------------------------------ V-TLS: OpenSSL handshakes
$sslVersion = (cmd /c "openssl version 2>&1") -join ''
Write-Log "openssl: $sslVersion"
$hasPqOpenSsl = $sslVersion -match 'OpenSSL (3\.([5-9]|\d\d)|[4-9]\.)'

if ($hasPqOpenSsl) {
  # V-TLS-01: site offers TLS 1.3 + hybrid group when the client offers ONLY X25519MLKEM768.
  $o = Invoke-OpenSsl "s_client -connect ${Site}:443 -servername $Site -tls1_3 -groups X25519MLKEM768 -brief"
  Add-Content $log $o
  Add-Result 'V-TLS-01' 'Vercel: TLS 1.3 with X25519MLKEM768' (($o -match 'Protocol version: TLSv1\.3') -and ($o -match 'X25519MLKEM768') -and ($o -match 'Verification: OK')) (($o -split "`n" | Select-String 'Protocol version|group|Ciphersuite|Verification') -join '; ')

  # V-TLS-02: TLS 1.0/1.1 refused by the site.
  $o = Invoke-OpenSsl "s_client -connect ${Site}:443 -servername $Site -tls1_1 -brief"
  Add-Result 'V-TLS-02' 'Vercel: TLS 1.1 refused' (-not ($o -match 'Protocol version: TLSv1\.1')) 'handshake must fail'

  if ($NeonHost) {
    # V-TLS-03: Neon speaks TLS inside the Postgres protocol, so -starttls postgres.
    $o = Invoke-OpenSsl "s_client -starttls postgres -connect ${NeonHost}:5432 -servername $NeonHost -tls1_3 -groups X25519MLKEM768 -brief"
    Add-Content $log $o
    Add-Result 'V-TLS-03' 'Neon: TLS 1.3 with X25519MLKEM768' (($o -match 'Protocol version: TLSv1\.3') -and ($o -match 'X25519MLKEM768') -and ($o -match 'Verification: OK')) (($o -split "`n" | Select-String 'Protocol version|group|Ciphersuite|Verification') -join '; ')
    # V-TLS-04 (info): Neon still accepts classical clients; OUR client refuses them (tlsPolicy.js, V-PQC-06).
    $o = Invoke-OpenSsl "s_client -starttls postgres -connect ${NeonHost}:5432 -servername $NeonHost -groups X25519 -brief"
    Write-Log ("[INFO] V-TLS-04 Neon with classical X25519 only: " + (($o -split "`n" | Select-String 'Protocol version|group') -join '; '))
  } else {
    Write-Log '[SKIP] V-TLS-03/04 Neon: pass -NeonHost <host> to check the database endpoint'
  }
} else {
  Write-Log '[INFO] This openssl is older than 3.5 and cannot offer X25519MLKEM768.'
  Write-Log '       Falling back to npm run tls-check (Node 24 bundles OpenSSL 3.5). For the openssl CLI,'
  Write-Log '       use OpenSSL 3.5+ (e.g. WSL Ubuntu 25.04+, or: docker run --rm alpine/openssl ...).'
  $o = (cmd /c "npm run --silent tls-check 2>&1") -join "`n"
  Add-Content $log $o
  Add-Result 'V-TLS-01/03' 'Hybrid TLS via npm run tls-check' ($LASTEXITCODE -eq 0) 'see live.txt for each hop'
}

# ------------------------------------------------------------------ V-LIVE: headers on the real site
function Get-Headers([string]$url) {
  try { (Invoke-WebRequest -Uri $url -Method Get -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 15).Headers }
  catch { if ($_.Exception.Response) { $_.Exception.Response.Headers } else { @{} } }
}
foreach ($path in @('/', '/api/health')) {
  $h = Get-Headers "https://$Site$path"
  $hsts = "$($h['Strict-Transport-Security'])"
  $csp = "$($h['Content-Security-Policy'])"
  $ok = ($hsts -match 'max-age=(\d+)') -and ([int64]$Matches[1] -ge 31536000) -and ($hsts -match 'includeSubDomains') `
    -and ("$($h['X-Content-Type-Options'])" -eq 'nosniff') -and ($csp -match "default-src 'self'") -and ($csp -match "frame-ancestors 'none'")
  Add-Result 'V-LIVE-01' "Security headers on $path" $ok "HSTS=[$hsts] nosniff=[$($h['X-Content-Type-Options'])]"
}

# ------------------------------------------------------------------ V-LIVE: access control on the real API
function Get-Status([string]$method, [string]$path, [string]$body) {
  try {
    $p = @{ Uri = "https://$Site$path"; Method = $method; UseBasicParsing = $true; TimeoutSec = 15; Headers = @{ 'X-Requested-With' = 'spill-the-tea' } }
    if ($body) { $p.Body = $body; $p.ContentType = 'application/json' }
    (Invoke-WebRequest @p).StatusCode
  } catch { if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 } }
}
$s = Get-Status 'GET' '/api/admin/users' ''
Add-Result 'V-LIVE-02' 'Anonymous GET /api/admin/users refused' ($s -eq 401) "status $s (expect 401)"
$s = Get-Status 'POST' '/api/cups' '{"content":"verification probe"}'
Add-Result 'V-LIVE-03' 'Anonymous POST /api/cups refused' ($s -eq 401) "status $s (expect 401)"
$s = Get-Status 'DELETE' '/api/cups/1%20OR%201=1' ''
Add-Result 'V-LIVE-04' 'SQLi in path param refused' (@(400, 401) -contains $s) "status $s (expect 400 or 401)"

# ------------------------------------------------------------------ V-PERF-03: serverless latency, cold vs warm
# The first request after ~15 min idle usually lands on a new function instance (cold start); the rest are warm.
# /api/health runs pqSupport(), which makes ML-DSA + SLH-DSA test keys once per instance, so the cold
# request includes that one-off PQ cost. Run once after a long idle and once right after for the table.
$csv = Join-Path $outDir 'latency.csv'
if (-not (Test-Path $csv)) { Set-Content $csv 'timestamp,request,connect_ms,tls_ms,ttfb_ms,total_ms,http_code' -Encoding utf8 }
Write-Log "Latency: $LatencyRequests sequential GET /api/health"
for ($i = 1; $i -le $LatencyRequests; $i++) {
  $w = '%{time_connect},%{time_appconnect},%{time_starttransfer},%{time_total},%{http_code}'
  $line = (curl.exe -s -o NUL -w $w "https://$Site/api/health")
  $p = $line -split ','
  $ms = $p[0..3] | ForEach-Object { [math]::Round([double]::Parse($_, [Globalization.CultureInfo]::InvariantCulture) * 1000, 1) }
  Add-Content $csv ("{0},{1},{2},{3},{4},{5},{6}" -f (Get-Date -Format o), $i, $ms[0], $ms[1], $ms[2], $ms[3], $p[4]) -Encoding utf8
  Write-Log ("  #{0}: connect {1} ms, TLS done {2} ms, first byte {3} ms, total {4} ms, HTTP {5}" -f $i, $ms[0], $ms[1], $ms[2], $ms[3], $p[4])
}

Write-Log ''
$results | Format-Table -AutoSize | Out-String | ForEach-Object { Write-Log $_ }
Write-Log "Saved: $log and $csv"
if ($results | Where-Object Result -eq 'FAIL') { exit 1 } else { exit 0 }
