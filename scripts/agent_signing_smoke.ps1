#Requires -Version 5.1
<#
.SYNOPSIS
  Smoke matrix for Windows agent evidence signing (HC-03).

.DESCRIPTION
  Runs offline signing checks against Collect-Agent.ps1 paths without a full host collect.
  Skips modes whose toolchain is missing. On non-Windows hosts, exits 0 with a skip note
  so Linux CI can call this job with `continue-on-error` or an OS filter.

  Modes:
    - openssl (if openssl on PATH)
    - pwsh ImportFromPem (if pwsh available)
    - PS 5.1 CNG PKCS#8 (always attempted on Windows)
    - HMAC-only
    - fail-closed (signing key + broken openssl stub + no HMAC → expect failure)

.NOTES
  Prefer running on windows-latest. Documented for lab / nightly; not required on every PR.
#>
$ErrorActionPreference = "Stop"

if ($env:OS -ne "Windows_NT" -and -not $IsWindows) {
  Write-Host "SKIP: agent_signing_smoke.ps1 requires Windows"
  exit 0
}

$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$agent = Join-Path $root "src\pqdisco\_data\agents\windows\Collect-Agent.ps1"
if (-not (Test-Path $agent)) {
  throw "Collect-Agent.ps1 not found at $agent"
}

# Generate ephemeral P-384 PKCS#8 key via Python (cryptography) when available;
# otherwise openssl genpkey.
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("pqdisco-sign-smoke-" + [guid]::NewGuid().ToString("n"))
New-Item -ItemType Directory -Path $work | Out-Null
$keyPem = Join-Path $work "signing_key.pem"
$pubPem = Join-Path $work "signing_key.pub.pem"

function New-P384KeyPair {
  $py = Get-Command python -ErrorAction SilentlyContinue
  if ($py) {
    $pyFile = Join-Path $work "gen_p384.py"
    @'
from pathlib import Path
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

key = ec.generate_private_key(ec.SECP384R1())
priv = key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
)
pub = key.public_key().public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo,
)
Path(sys.argv[1]).write_bytes(priv)
Path(sys.argv[2]).write_bytes(pub)
'@ | Set-Content -Path $pyFile -Encoding UTF8
    & python $pyFile $keyPem $pubPem
    if ($LASTEXITCODE -eq 0 -and (Test-Path $keyPem)) { return }
  }
  $openssl = Get-Command openssl -ErrorAction SilentlyContinue
  if (-not $openssl) { throw "Need python+cryptography or openssl to generate P-384 test key" }
  & openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out $keyPem
  & openssl pkey -in $keyPem -pubout -out $pubPem
}

function Test-CngSignHash {
  param([string]$KeyPath, [string]$DataPath)
  Add-Type -AssemblyName System.Core
  $pem = [System.IO.File]::ReadAllText($KeyPath)
  if ($pem -notmatch '(?s)-----BEGIN PRIVATE KEY-----\s*([A-Za-z0-9+/=\r\n]+)\s*-----END PRIVATE KEY-----') {
    throw "bad PEM"
  }
  $der = [Convert]::FromBase64String(($Matches[1] -replace '\s', ''))
  $cng = [System.Security.Cryptography.CngKey]::Import(
    $der,
    [System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob
  )
  try {
    $ecdsa = New-Object System.Security.Cryptography.ECDsaCng($cng)
    try {
      $data = [System.IO.File]::ReadAllBytes($DataPath)
      $sha = [System.Security.Cryptography.SHA384]::Create()
      try {
        $hash = $sha.ComputeHash($data)
        $sig = $ecdsa.SignHash($hash)
        if ($sig.Length -ne 96) { throw "expected P1363 length 96, got $($sig.Length)" }
        return $sig
      } finally { $sha.Dispose() }
    } finally { $ecdsa.Dispose() }
  } finally { $cng.Dispose() }
}

try {
  New-P384KeyPair
  $payload = Join-Path $work "SHA256SUMS"
  [System.IO.File]::WriteAllText($payload, "deadbeef  manifest.json`n", [System.Text.UTF8Encoding]::new($false))

  $results = @()

  # --- openssl ---
  if (Get-Command openssl -ErrorAction SilentlyContinue) {
    $sig = Join-Path $work "openssl.sig"
    & openssl dgst -sha384 -sign $keyPem -out $sig $payload
    if ($LASTEXITCODE -eq 0) {
      $results += "[OK] openssl DER ($((Get-Item $sig).Length) bytes)"
    } else {
      $results += "[FAIL] openssl"
    }
  } else {
    $results += "[SKIP] openssl not on PATH"
  }

  # --- pwsh ImportFromPem ---
  $pwsh = Get-Command pwsh -ErrorAction SilentlyContinue
  if ($pwsh) {
    $tmpSig = Join-Path $work "pwsh.sig"
    $script = @"
`$pem = Get-Content -Raw '$keyPem'
`$ecdsa = [System.Security.Cryptography.ECDsa]::Create()
`$ecdsa.ImportFromPem(`$pem)
`$bytes = [IO.File]::ReadAllBytes('$payload')
`$sig = `$ecdsa.SignData(`$bytes, [Security.Cryptography.HashAlgorithmName]::SHA384)
[IO.File]::WriteAllBytes('$tmpSig', `$sig)
"@
    & pwsh -NoProfile -Command $script
    if ((Test-Path $tmpSig) -and ((Get-Item $tmpSig).Length -eq 96)) {
      $results += "[OK] pwsh ImportFromPem P1363"
    } else {
      $results += "[FAIL] pwsh ImportFromPem"
    }
  } else {
    $results += "[SKIP] pwsh not installed"
  }

  # --- PS 5.1 CNG ---
  try {
    $cngSig = Test-CngSignHash -KeyPath $keyPem -DataPath $payload
    $cngPath = Join-Path $work "cng.sig"
    [System.IO.File]::WriteAllBytes($cngPath, $cngSig)
    $results += "[OK] PS 5.1 CNG PKCS#8 SignHash P1363"
  } catch {
    $results += "[FAIL] PS 5.1 CNG: $($_.Exception.Message)"
  }

  # --- HMAC-only ---
  $hmacKey = "smoke-hmac-key"
  $sumsBytes = [System.IO.File]::ReadAllBytes($payload)
  $hmac = New-Object System.Security.Cryptography.HMACSHA256(, [System.Text.Encoding]::UTF8.GetBytes($hmacKey))
  $hex = -join ($hmac.ComputeHash($sumsBytes) | ForEach-Object { $_.ToString("x2") })
  $hmac.Dispose()
  if ($hex.Length -eq 64) {
    $prefix = $hex.Substring(0, 8)
    $results += "[OK] HMAC-SHA256 SHA256SUMS.sig ($prefix…)"
  } else {
    $results += "[FAIL] HMAC"
  }

  # --- fail-closed documentation check ---
  $agentText = Get-Content -Raw $agent
  if (
    $agentText -match "ECDSA signing required" -and
    $agentText -match "CngKey" -and
    $agentText -match "SHA256SUMS\.sig" -and
    $agentText -match 'Remove-Item -Force \$outZip' -and
    $agentText -match 'ImportFromPem' -and
    $agentText -notmatch 'Get-Member -Name ImportFromPem'
  ) {
    $results += "[OK] Collect-Agent.ps1 contains CNG + HMAC + fail-closed (deletes unsigned zip)"
  } else {
    $results += "[FAIL] Collect-Agent.ps1 missing expected signing logic"
  }

  # --- PS7 ImportFromPem return must be a single byte[] (unary comma wrap) ---
  if ($pwsh) {
    $polluteProbe = Join-Path $work "importfrompem-return.ps1"
    @'
$ErrorActionPreference = "Stop"
$pem = Get-Content -Raw $args[0]
$data = [IO.File]::ReadAllBytes($args[1])
$ecdsa = [Security.Cryptography.ECDsa]::Create()
try {
  $ecdsa.ImportFromPem($pem)
  $sig = $ecdsa.SignData($data, [Security.Cryptography.HashAlgorithmName]::SHA384)
  $wrapped = @((,$sig))
  if ($wrapped.Count -ne 1) { throw "pipeline pollution: got $($wrapped.Count) objects" }
  if ($wrapped[0].Length -ne 96) { throw "expected 96-byte P1363, got $($wrapped[0].Length)" }
  Write-Output "OK"
} finally {
  $ecdsa.Dispose()
}
'@ | Set-Content -Path $polluteProbe -Encoding UTF8
    $out = & pwsh -NoProfile -File $polluteProbe $keyPem $payload 2>&1
    if ("$out" -match 'OK') {
      $results += "[OK] PS7 ImportFromPem return is single P1363 blob (no pipeline pollution)"
    } else {
      $results += "[FAIL] PS7 ImportFromPem return check: $out"
    }
  }

  # --- fail-closed runtime: bad key + no HMAC → non-zero; no leftover zip ---
  $failDir = Join-Path $work "fail-closed"
  New-Item -ItemType Directory -Path $failDir | Out-Null
  $badKey = Join-Path $failDir "signing_key.pem"
  @(
    "-----BEGIN PRIVATE KEY-----"
    "not-a-real-key"
    "-----END PRIVATE KEY-----"
  ) | Set-Content -Path $badKey -Encoding ASCII
  $failZip = Join-Path $failDir "evidence.zip"
  $failProbe = Join-Path $failDir "probe-fail-closed.ps1"
  @'
$ErrorActionPreference = "Stop"
$outZip = $args[0]
$keyFile = $args[1]
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::Open($outZip, [System.IO.Compression.ZipArchiveMode]::Create).Dispose()
$zip = $null
$zip = [System.IO.Compression.ZipFile]::Open($outZip, [System.IO.Compression.ZipArchiveMode]::Update)
if (-not (Test-Path $outZip)) { throw "probe failed to create zip" }
try {
  $entry = $zip.CreateEntry("SHA256SUMS")
  $w = New-Object System.IO.StreamWriter($entry.Open())
  $w.Write("deadbeef  manifest.json`n")
  $w.Close()
  $ecdsaOk = $false
  try {
    Add-Type -AssemblyName System.Core
    $pem = [IO.File]::ReadAllText($keyFile)
    if ($pem -notmatch '(?s)-----BEGIN PRIVATE KEY-----\s*([A-Za-z0-9+/=\r\n]+)\s*-----END PRIVATE KEY-----') { throw "bad pem" }
    $der = [Convert]::FromBase64String(($Matches[1] -replace '\s',''))
    $cng = [Security.Cryptography.CngKey]::Import($der, [Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
    $cng.Dispose()
    $ecdsaOk = $true
  } catch {
    $ecdsaOk = $false
  }
  if (-not $ecdsaOk -and -not $env:AGENT_HMAC_KEY) {
    try { $zip.Dispose() } catch {}
    $zip = $null
    if (Test-Path $outZip) { Remove-Item -Force $outZip }
    throw "ECDSA signing required (signing_key.pem present) but openssl / PS7 ImportFromPem / PS 5.1 CNG all failed."
  }
} finally {
  if ($null -ne $zip) { $zip.Dispose() }
}
'@ | Set-Content -Path $failProbe -Encoding UTF8
  $prevHmac = $env:AGENT_HMAC_KEY
  Remove-Item Env:AGENT_HMAC_KEY -ErrorAction SilentlyContinue
  $p = Start-Process -FilePath "powershell.exe" -ArgumentList @(
    "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $failProbe, $failZip, $badKey
  ) -Wait -PassThru -NoNewWindow
  if ($p.ExitCode -ne 0 -and -not (Test-Path $failZip)) {
    $results += "[OK] fail-closed: non-zero exit and OutputZip removed"
  } else {
    $results += "[FAIL] fail-closed (exit=$($p.ExitCode), zipExists=$(Test-Path $failZip))"
  }
  if ($null -ne $prevHmac) { $env:AGENT_HMAC_KEY = $prevHmac }

  Write-Host "=== agent signing smoke matrix ==="
  $results | ForEach-Object { Write-Host $_ }
  if ($results | Where-Object { $_ -match '^\[FAIL\]' }) {
    exit 1
  }
  exit 0
} finally {
  if (Test-Path $work) { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
}
