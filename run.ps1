# AgentSnare: start honeypot (127.0.0.1:8000) + React Dashboard (127.0.0.1:8501) + Orbital Systems (127.0.0.1:4001). Ctrl-C stops all.
# TLS: set AGENTSNARE_TLS = off (default) | both (http + https) | only (https only). Certs read from certs\cert.pem + certs\key.pem.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$env:PYTHONUTF8 = "1"

# Never a default credential: generate per-run secrets unless the operator set them.
function New-Secret($n) {
    $b = New-Object byte[] $n
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    -join ($b | ForEach-Object { '{0:x2}' -f $_ })
}
# The secret encrypts stored provider/SIEM keys, so it must survive restarts: keep it in a local,
# gitignored file readable only by this Windows user (created on first run).
$secretFile = Join-Path $PSScriptRoot ".agentsnare_secret"
if (-not $env:AGENTSNARE_SECRET) {
    if (-not (Test-Path $secretFile)) {
        Set-Content -Path $secretFile -Value (New-Secret 32) -Encoding ascii -NoNewline
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name  # DOMAIN\user; a bare name can resolve to the PC account
        icacls $secretFile /inheritance:r /grant:r "${me}:F" | Out-Null
    }
    $env:AGENTSNARE_SECRET = (Get-Content $secretFile -Raw).Trim()
}
if (-not $env:AGENTSNARE_INGEST_TOKEN) { $env:AGENTSNARE_INGEST_TOKEN = New-Secret 16 }
if (-not $env:AGENTSNARE_PREFIX) { $env:AGENTSNARE_PREFIX = "/ops" }
# SIEM_WEBHOOK=<url> before launch = every T3 export is also POSTed there (dashboard toggle can still turn it off).
if ($env:SIEM_WEBHOOK -and -not $env:AGENTSNARE_FLAG_SIEM_WEBHOOK) { $env:AGENTSNARE_FLAG_SIEM_WEBHOOK = "1" }
# DNS-leak canary: AGENTSNARE_DNS_DOMAIN=<zone delegated to this host> starts a UDP responder (port AGENTSNARE_DNS_PORT, default 53).
if ($env:AGENTSNARE_DNS_DOMAIN -and -not $env:AGENTSNARE_FLAG_L3_DNS_LEAK) { $env:AGENTSNARE_FLAG_L3_DNS_LEAK = "1" }

$tlsMode = if ($env:AGENTSNARE_TLS) { $env:AGENTSNARE_TLS.ToLower() } else { "off" }

# --- JA3 TLS fingerprint proxy (enabled by default, set AGENTSNARE_JA3_PROXY=0 for local HTTP) ---
# WIRED into the client path: this proxy IS the public-facing port. It terminates TLS on 4001,
# computes JA3 from the raw ClientHello, injects X-JA3/X-JA3-Grease/X-Forwarded-For, and forwards
# plain HTTP to Orbital on 4002, which forwards those headers on to the honeypot unchanged.
# Every external client hits this first; there is no direct-TLS path into Orbital anymore.
$ja3ProxyOn = $env:AGENTSNARE_JA3_PROXY -ne '0'
# Public HTTPS port: AGENTSNARE_PUBLIC_PORT=443 for a stock-looking site. AGENTSNARE_HTTP_REDIRECT_PORT=80 adds http->https.
$ja3ProxyPort = if ($env:AGENTSNARE_PUBLIC_PORT) { $env:AGENTSNARE_PUBLIC_PORT } else { "4001" }
$redirectPort = $env:AGENTSNARE_HTTP_REDIRECT_PORT
$env:JA3_PROXY_PORT = $ja3ProxyPort  # set before any service starts: the dashboard health check reads it
if ($ja3ProxyOn -and $tlsMode -eq "only") {
    Write-Host "AGENTSNARE_JA3_PROXY=1 needs the honeypot's plain-http port, but AGENTSNARE_TLS=only disables it. Use AGENTSNARE_TLS=off or both." -ForegroundColor Red
    exit 1
}
if ($ja3ProxyOn -and -not ((Test-Path "certs\cert.pem") -and (Test-Path "certs\key.pem"))) {
    Write-Host "AGENTSNARE_JA3_PROXY=1 needs certs\cert.pem / certs\key.pem (see certs\openssl.cnf)." -ForegroundColor Red
    exit 1
}
if ($ja3ProxyOn) {
    # Honeypot trusts X-JA3/X-Forwarded-For only from this header name + the explicit kill-switch below.
    $env:AGENTSNARE_CLIENT_IP_HEADER = "X-Forwarded-For"
    $env:AGENTSNARE_TRUSTED_JA3 = "1"
    $env:AGENTSNARE_TLS_PROXY = "1"
    $env:ORBITAL_TLS_PROXY = "1"
}

# --- TLS mode ---
if ($tlsMode -notin @("off", "both", "only")) {
    Write-Host "AGENTSNARE_TLS must be off | both | only (got '$tlsMode')." -ForegroundColor Red
    exit 1
}
$certFile = Join-Path $PSScriptRoot "certs\cert.pem"
$keyFile  = Join-Path $PSScriptRoot "certs\key.pem"
$tlsOn = ($tlsMode -eq "both") -or ($tlsMode -eq "only")
if ($tlsOn -and -not ((Test-Path $certFile) -and (Test-Path $keyFile))) {
    Write-Host "AGENTSNARE_TLS=$tlsMode but certs\cert.pem / certs\key.pem are missing." -ForegroundColor Red
    Write-Host "Generate them (see certs\openssl.cnf) or run with AGENTSNARE_TLS=off." -ForegroundColor Red
    exit 1
}
# Relative paths avoid arg-splitting when the repo path contains spaces (cwd is $PSScriptRoot).
$sslArgs = if ($tlsOn) { @("--ssl-keyfile", "certs\key.pem", "--ssl-certfile", "certs\cert.pem") } else { @() }
$hpHttpsPort = 8443; $dbHttpsPort = 8543; $orbHttpsPort = 4443

# Internal loopback scheme: 'only' talks https to the honeypot; 'both'/'off' keep the loopback hop on http.
$hpUrl = if ($tlsMode -eq "only") { "https://127.0.0.1:8000" } else { "http://127.0.0.1:8000" }

$portsToCheck = @(8000, 8501, 4002)
if ($ja3ProxyOn) { $portsToCheck += [int]$ja3ProxyPort }
if ($ja3ProxyOn -and $redirectPort) { $portsToCheck += [int]$redirectPort }
if ($tlsMode -eq "both") { $portsToCheck += @($hpHttpsPort, $dbHttpsPort, $orbHttpsPort) }
foreach ($port in $portsToCheck) {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) {
        Write-Host "Port $port is already in use. Stop whatever is listening there (Get-NetTCPConnection -LocalPort $port) and retry." -ForegroundColor Red
        exit 1
    }
}

$py = if (Test-Path ".venv\Scripts\python.exe") { ".venv\Scripts\python.exe" } else { "python" }
$pyArgs = @()

function Start-Uvicorn($appArgs, $useSsl) {
    $uargs = $pyArgs + @("-m", "uvicorn") + $appArgs
    if ($useSsl) { $uargs += $sslArgs }
    Start-Process $py -ArgumentList $uargs -NoNewWindow -PassThru
}

# Dashboard binds loopback unless AGENTSNARE_DASH_HOST is set (e.g. 0.0.0.0 for LAN; MFA-protected).
$dashHost = if ($env:AGENTSNARE_DASH_HOST) { $env:AGENTSNARE_DASH_HOST } else { "127.0.0.1" }

# Honeypot binds loopback too: attackers reach it only through Orbital (4001), which proxies with XFF.
# Set AGENTSNARE_HP_HOST=0.0.0.0 to expose 8000 directly (e.g. testing the JA3 proxy from another host).
$hpHost = if ($env:AGENTSNARE_HP_HOST) { $env:AGENTSNARE_HP_HOST } else { "127.0.0.1" }
if ($ja3ProxyOn -and $hpHost -ne "127.0.0.1") {
    Write-Host "WARNING: AGENTSNARE_JA3_PROXY=1 makes the honeypot trust X-Forwarded-For from ANY caller" -ForegroundColor Red
    Write-Host "(not just loopback), and AGENTSNARE_HP_HOST=$hpHost exposes port 8000 directly." -ForegroundColor Red
    Write-Host "Anyone who can reach 8000 can now spoof their source IP. Firewall 8000 to the JA3 proxy only." -ForegroundColor Red
}

# Dashboard needs the honeypot URL (may be https) for its live health checks.
$env:AGENTSNARE_HONEYPOT_URL = $hpUrl

$allProcesses = @()

if ($tlsMode -eq "both") {
    $allProcesses += Start-Uvicorn @("app.main:app", "--host", $hpHost, "--port", "8000") $false
    $allProcesses += Start-Uvicorn @("app.main:app", "--host", $hpHost, "--port", "$hpHttpsPort") $true
    $allProcesses += Start-Uvicorn @("server:app", "--app-dir", "dashboard-react", "--host", $dashHost, "--port", "8501") $false
    $allProcesses += Start-Uvicorn @("server:app", "--app-dir", "dashboard-react", "--host", $dashHost, "--port", "$dbHttpsPort") $true
} else {
    # off -> http; only -> https (sslArgs applied)
    $allProcesses += Start-Uvicorn @("app.main:app", "--host", $hpHost, "--port", "8000") $tlsOn
    $allProcesses += Start-Uvicorn @("server:app", "--app-dir", "dashboard-react", "--host", $dashHost, "--port", "8501") $tlsOn
}

if ($ja3ProxyOn) {
    $env:JA3_PROXY_PORT = $ja3ProxyPort
    $env:JA3_PROXY_BACKEND = "http://127.0.0.1:4002"
    $allProcesses += Start-Process $py -ArgumentList @($pyArgs + "ja3_proxy.py") -NoNewWindow -PassThru
    if ($redirectPort) {
        $allProcesses += Start-Process $py -ArgumentList @($pyArgs + @("scripts\http_redirect.py", $redirectPort, $ja3ProxyPort)) -NoNewWindow -PassThru
    }
}


# Launch Orbital Systems if present (set ORBITAL_DIR to your checkout; skipped when missing)
$orbitalDir = if ($env:ORBITAL_DIR) { $env:ORBITAL_DIR } else { Join-Path $PSScriptRoot "orbital-systems" }
$orbitalPath = Join-Path $orbitalDir "server\index.mjs"
$orb = $null
if (Test-Path $orbitalPath) {
    $env:HONEYPOT_URL = $hpUrl
    $env:HONEYPOT_PREFIX = $env:AGENTSNARE_PREFIX
    $env:HONEYPOT_INGEST_TOKEN = $env:AGENTSNARE_INGEST_TOKEN
    $env:PORT = "4002"
    # Loopback only: the JA3 proxy on 4001 is the sole public entry; 4002 exposed = fingerprint bypass.
    $env:ORBITAL_HOST = "127.0.0.1"
    $env:ORBITAL_TLS = $tlsMode
    if ($tlsOn) {
        $env:ORBITAL_TLS_CERT = $certFile
        $env:ORBITAL_TLS_KEY = $keyFile
        $env:ORBITAL_HTTPS_PORT = "$orbHttpsPort"
    }
    $orb = Start-Process "node" -ArgumentList @("`"$orbitalPath`"") -WorkingDirectory $orbitalDir -NoNewWindow -PassThru
    $allProcesses += $orb
}

$scheme = if ($tlsMode -eq "only") { "https" } else { "http" }
Write-Host ""
Write-Host "==========================================================================" -ForegroundColor Green
Write-Host " TLS mode: $tlsMode" -ForegroundColor Magenta
if ($orb) {
    if ($ja3ProxyOn) {
        Write-Host " [REAL SITE] Orbital Systems:    https://127.0.0.1:$ja3ProxyPort/ (via JA3 Proxy)" -ForegroundColor Cyan
    } else {
        Write-Host " [REAL SITE] Orbital Systems:    http://127.0.0.1:4002/" -ForegroundColor Cyan
    }
    if ($tlsMode -eq "both") { Write-Host "             (also https):       https://127.0.0.1:$orbHttpsPort/" -ForegroundColor Cyan }
}
Write-Host " [HONEYPOT]  AgentSnare Bait:    ${scheme}://127.0.0.1:8000/ops" -ForegroundColor Yellow
if ($tlsMode -eq "both") { Write-Host "             (also https):       https://127.0.0.1:$hpHttpsPort/ops" -ForegroundColor Yellow }
Write-Host " [DASHBOARD] Operations Center:  ${scheme}://127.0.0.1:8501/" -ForegroundColor White
if ($tlsMode -eq "both") { Write-Host "             (also https):       https://127.0.0.1:$dbHttpsPort/" -ForegroundColor White }
Write-Host "             Authentication:     MFA / TOTP Enforced" -ForegroundColor Green
if ($ja3ProxyOn) {
    Write-Host " [JA3 PROXY] TLS fingerprint:    https://127.0.0.1:$ja3ProxyPort/ops" -ForegroundColor Magenta
    Write-Host "             Point a TEST CLIENT's TLS traffic here directly (not at 4001/8000)" -ForegroundColor Magenta
    Write-Host "             to see it captured as a JA3 fingerprint on the dashboard." -ForegroundColor Magenta
}
if ($env:AGENTSNARE_DNS_DOMAIN) {
    $dnsPort = if ($env:AGENTSNARE_DNS_PORT) { $env:AGENTSNARE_DNS_PORT } else { "53" }
    Write-Host " [DNS LEAK]  Zone $($env:AGENTSNARE_DNS_DOMAIN) on udp/$dnsPort (NS record must point here)" -ForegroundColor Magenta
}
if ($env:SIEM_WEBHOOK) { Write-Host " [SIEM]      T3 exports also POSTed to SIEM_WEBHOOK" -ForegroundColor Magenta }
Write-Host "==========================================================================" -ForegroundColor Green
Write-Host ""
Write-Host "Ctrl-C to stop all."

try {
    while (-not ($allProcesses | Where-Object { $_.HasExited })) { Start-Sleep -Milliseconds 500 }
} finally {
    foreach ($p in $allProcesses) { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
}
