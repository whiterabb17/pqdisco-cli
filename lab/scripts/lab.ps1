# PQDisco protocol lab helper — init | up | down | probe | smoke | doctor | client-probe
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("init", "up", "down", "doctor", "probe", "smoke", "client-probe", "help")]
    [string]$Command = "help"
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LabDir = (Resolve-Path (Join-Path $ScriptDir "..")).Path
$RepoRoot = (Resolve-Path (Join-Path $LabDir "..")).Path
$ComposeFile = Join-Path $LabDir "compose.yaml"
$EnvFile = Join-Path $LabDir ".env"
$CertDir = Join-Path $LabDir "fixtures\certs"
$ProfileHost = "profiles/lab-protocol.yaml"
$ProfileCompose = "profiles/lab-protocol.compose.yaml"

function Show-Usage {
    @"
Usage: lab.ps1 <command>

  init          Generate throwaway TLS certs and .env (from .env.example)
  up            Start fixture containers (TLS/SSH/SNMP/IKE)
  down          Stop and remove lab containers
  doctor        Run pqdisco doctor against the host lab profile
  probe         Host-mode: pqdisco probe (+ collect for SNMPv3)
  smoke         Host-mode: probe/collect/score and assert expected tokens
  client-probe  Compose-mode: run probe inside pqdisco-client profile

Environment:
  PQDISCO_BIN   Override pqdisco executable
  LAB_SNMP_AUTH / LAB_SNMP_PRIV — SNMPv3 secrets (also via lab/.env)
"@
}

function Ensure-Env {
    if (-not (Test-Path $EnvFile)) {
        Copy-Item (Join-Path $LabDir ".env.example") $EnvFile
        Write-Host "Created $EnvFile from .env.example"
    }
    Get-Content $EnvFile | ForEach-Object {
        if ($_ -match '^\s*#' -or $_ -match '^\s*$') { return }
        $pair = $_.Split("=", 2)
        if ($pair.Count -eq 2) {
            $name = $pair[0].Trim()
            $value = $pair[1].Trim()
            if (-not [string]::IsNullOrEmpty($name)) {
                Set-Item -Path "Env:$name" -Value $value
            }
        }
    }
}

function Invoke-Compose {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$ComposeArgs)
    & docker compose -f $ComposeFile --env-file $EnvFile @ComposeArgs
    if ($LASTEXITCODE -ne 0) { throw "docker compose failed ($LASTEXITCODE)" }
}

function Invoke-OpenSsl {
    param([Parameter(Mandatory = $true)][string[]]$ArgList)
    # Pass as a single -ArgList array so PowerShell does not bind -out to -OutVariable.
    if (Get-Command openssl -ErrorAction SilentlyContinue) {
        & openssl @ArgList
        return $LASTEXITCODE
    }
    if (Get-Command docker -ErrorAction SilentlyContinue) {
        & docker run --rm -v "${CertDir}:/certs" alpine/openssl @ArgList
        return $LASTEXITCODE
    }
    throw "openssl (or Docker for alpine/openssl) is required for lab init"
}

function New-LabCert {
    param([string]$Name, [string]$Cn)
    $crt = Join-Path $CertDir "$Name.crt"
    $key = Join-Path $CertDir "$Name.key"
    if ((Test-Path $crt) -and (Test-Path $key)) {
        Write-Host "Keeping existing $Name cert"
        return
    }
    $useDocker = -not (Get-Command openssl -ErrorAction SilentlyContinue)
    $keyArg = if ($useDocker) { "/certs/$Name.key" } else { $key }
    $outArg = if ($useDocker) { "/certs/$Name.crt" } else { $crt }
    $subj = "/CN=$Cn/O=PQDisco Lab/C=ZZ"
    $argsWithSan = @(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
        "-keyout", $keyArg, "-out", $outArg, "-subj", $subj,
        "-addext", "subjectAltName=DNS:$Cn,DNS:localhost,IP:127.0.0.1"
    )
    $null = Invoke-OpenSsl -ArgList $argsWithSan
    if ($LASTEXITCODE -ne 0) {
        $argsBasic = @(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
            "-keyout", $keyArg, "-out", $outArg, "-subj", $subj
        )
        $null = Invoke-OpenSsl -ArgList $argsBasic
        if ($LASTEXITCODE -ne 0) { throw "openssl cert generation failed for $Name" }
    }
    Write-Host "Generated $Name cert ($Cn)"
}

function Invoke-LabInit {
    Ensure-Env
    New-Item -ItemType Directory -Force -Path $CertDir | Out-Null
    New-LabCert -Name "legacy" -Cn "tls-legacy.lab.pqdisco"
    New-LabCert -Name "modern" -Cn "tls-modern.lab.pqdisco"
    Write-Host "Lab init complete. Next: .\lab.ps1 up"
}

function Invoke-LabUp {
    Ensure-Env
    $legacy = Join-Path $CertDir "legacy.crt"
    $modern = Join-Path $CertDir "modern.crt"
    if (-not (Test-Path $legacy) -or -not (Test-Path $modern)) {
        Write-Host "Missing certs — running init first"
        Invoke-LabInit
    }
    # Use --detach (not -d): PowerShell binds -d to -Debug on the function call.
    Invoke-Compose up --detach --build
    Write-Host "Fixtures up. Host ports: TLS 8443/8444, SSH 2222/2223, SNMP 1161/udp, IKE 500/4500/udp"
}

function Invoke-LabDown {
    Ensure-Env
    Invoke-Compose down --remove-orphans
}

function Get-PqdiscoInvocation {
    # Return Object[] via Write-Output -NoEnumerate so callers never see a joined string.
    if ($env:PQDISCO_BIN) {
        Write-Output -NoEnumerate -InputObject ([string[]]@($env:PQDISCO_BIN))
        return
    }
    $candidates = New-Object System.Collections.Generic.List[string]
    if (Get-Command py -ErrorAction SilentlyContinue) {
        foreach ($minor in @(14, 13, 12)) {
            $exe = & py "-3.$minor" -c "import sys; print(sys.executable)" 2>$null
            if ($LASTEXITCODE -eq 0 -and $exe) { [void]$candidates.Add($exe.Trim()) }
        }
    }
    foreach ($name in @("python3.14", "python3.13", "python3.12", "python3", "python")) {
        $pythonCmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($pythonCmd) { [void]$candidates.Add($pythonCmd.Source) }
    }
    foreach ($py in $candidates) {
        if (-not $py -or -not (Test-Path -LiteralPath $py)) { continue }
        & $py -c "import pqdisco" 2>$null
        if ($LASTEXITCODE -eq 0) {
            Write-Output -NoEnumerate -InputObject ([string[]]@($py, "-m", "pqdisco"))
            return
        }
    }
    $cmd = Get-Command pqdisco -ErrorAction SilentlyContinue
    if ($cmd) {
        Write-Output -NoEnumerate -InputObject ([string[]]@($cmd.Source))
        return
    }
    throw "pqdisco not available; set PQDISCO_BIN or pip install -e '.[dev,remote,snmp]' from $RepoRoot"
}

function Invoke-HostPqdisco {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$PqArgs)
    $inv = Get-PqdiscoInvocation
    if ($inv -isnot [Array]) { $inv = @($inv) }
    $prevHome = $env:PQDISCO_HOME
    $env:PQDISCO_HOME = $LabDir
    if (-not $env:LAB_SNMP_AUTH) { $env:LAB_SNMP_AUTH = "lab-snmp-auth-change-me" }
    if (-not $env:LAB_SNMP_PRIV) { $env:LAB_SNMP_PRIV = "lab-snmp-priv-change-me" }
    Push-Location $LabDir
    try {
        $exe = [string]$inv[0]
        $prefix = @()
        if ($inv.Count -gt 1) { $prefix = @($inv[1..($inv.Count - 1)]) }
        & $exe @($prefix + @($PqArgs))
        if ($LASTEXITCODE -ne 0) { throw "pqdisco failed ($LASTEXITCODE): $($PqArgs -join ' ')" }
    }
    finally {
        Pop-Location
        if ($null -eq $prevHome) { Remove-Item Env:PQDISCO_HOME -ErrorAction SilentlyContinue }
        else { $env:PQDISCO_HOME = $prevHome }
    }
}

function Invoke-LabDoctor {
    Ensure-Env
    try { Invoke-HostPqdisco doctor --profile $ProfileHost --no-fix }
    catch { Write-Host $_ }
}

function Invoke-LabProbe {
    Ensure-Env
    Write-Host "== collect (SNMPv3 fingerprint) =="
    Invoke-HostPqdisco collect --profile $ProfileHost
    Write-Host "== probe (TLS/SSH/IKE) =="
    Invoke-HostPqdisco probe --profile $ProfileHost --depth deep
}

function Assert-SmokeTokens {
    $raw = Join-Path $LabDir "out\raw"
    if (-not (Test-Path $raw)) { throw "FAIL: missing $raw" }
    $files = Get-ChildItem -Path $raw -Filter *.jsonl -ErrorAction SilentlyContinue
    if (-not $files) { throw "FAIL: no JSONL under $raw" }
    $blob = ($files | ForEach-Object { Get-Content -Raw $_.FullName }) -join "`n"
    if ([string]::IsNullOrWhiteSpace($blob)) { throw "FAIL: empty JSONL under $raw" }
    $missing = $false
    Get-Content (Join-Path $LabDir "expected\smoke-tokens.txt") | ForEach-Object {
        $line = $_.Trim()
        if (-not $line -or $line.StartsWith("#")) { return }
        if ($blob.IndexOf($line, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
            Write-Host "FAIL: expected token not found in lab JSONL: $line"
            $missing = $true
        }
        else {
            Write-Host "OK: found '$line'"
        }
    }
    if ($missing) { throw "Smoke token checks failed" }
    Write-Host "Smoke token checks passed"
}

function Invoke-LabSmoke {
    Ensure-Env
    Invoke-LabUp
    Write-Host "Waiting for listeners..."
    Start-Sleep -Seconds 5
    Invoke-LabProbe
    Write-Host "== score =="
    try { Invoke-HostPqdisco score --customer lab-protocol }
    catch { Write-Host "score returned non-zero (continuing token checks)" }
    Assert-SmokeTokens
}

function Invoke-ClientProbe {
    Ensure-Env
    if (-not (Test-Path (Join-Path $CertDir "legacy.crt"))) { Invoke-LabInit }
    Invoke-Compose --profile client up --detach --build
    Write-Host "Waiting for listeners..."
    Start-Sleep -Seconds 5
    if (-not $env:LAB_SNMP_AUTH) { $env:LAB_SNMP_AUTH = "lab-snmp-auth-change-me" }
    if (-not $env:LAB_SNMP_PRIV) { $env:LAB_SNMP_PRIV = "lab-snmp-priv-change-me" }
    Invoke-Compose --profile client run --rm `
        -e "LAB_SNMP_AUTH=$($env:LAB_SNMP_AUTH)" `
        -e "LAB_SNMP_PRIV=$($env:LAB_SNMP_PRIV)" `
        pqdisco-client collect --profile $ProfileCompose
    Invoke-Compose --profile client run --rm `
        -e "LAB_SNMP_AUTH=$($env:LAB_SNMP_AUTH)" `
        -e "LAB_SNMP_PRIV=$($env:LAB_SNMP_PRIV)" `
        pqdisco-client probe --profile $ProfileCompose --depth deep
}

switch ($Command) {
    "init" { Invoke-LabInit }
    "up" { Invoke-LabUp }
    "down" { Invoke-LabDown }
    "doctor" { Invoke-LabDoctor }
    "probe" { Invoke-LabProbe }
    "smoke" { Invoke-LabSmoke }
    "client-probe" { Invoke-ClientProbe }
    default { Show-Usage }
}
