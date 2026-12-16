#Requires -Version 5.1
<#
.SYNOPSIS
  Offline Windows host agent: runs bundled collectors and produces evidence.zip.
.PARAMETER CustomerId
  Customer id from the engagement profile (customer.id).
.PARAMETER RunId
  Engagement run id (must match assessor orchestrator run).
.PARAMETER OutputZip
  Path for evidence.zip returned to the assessor.
.PARAMETER CollectorsRoot
  Root containing collectors/windows/*.ps1 (default: ..\collectors next to agent bundle).
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$CustomerId,
  [Parameter(Mandatory = $true)]
  [string]$RunId,
  [Parameter(Mandatory = $true)]
  [string]$OutputZip,
  [string]$CollectorsRoot = ""
)

$ErrorActionPreference = "Stop"
$hostId = $env:COMPUTERNAME

function Get-Sha256Hex {
  param([string]$Path)
  $h = [System.Security.Cryptography.SHA256]::Create()
  $fs = [System.IO.File]::OpenRead($Path)
  try {
    $bytes = $h.ComputeHash($fs)
  } finally {
    $fs.Close()
  }
  return ([System.BitConverter]::ToString($bytes)).Replace("-", "").ToLower()
}

function Get-Sha256Bytes {
  param([byte[]]$Data)
  $h = [System.Security.Cryptography.SHA256]::Create()
  $bytes = $h.ComputeHash($Data)
  return ([System.BitConverter]::ToString($bytes)).Replace("-", "").ToLower()
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $CollectorsRoot) {
  $CollectorsRoot = Join-Path $scriptDir "..\..\collectors"
}
$CollectorsRoot = (Resolve-Path $CollectorsRoot -ErrorAction SilentlyContinue)
if (-not $CollectorsRoot) {
  throw "CollectorsRoot not found. Pass -CollectorsRoot pointing at bundled collectors/."
}

$staging = Join-Path ([System.IO.Path]::GetTempPath()) ("pqdisco-agent-" + [guid]::NewGuid().ToString("n"))
New-Item -ItemType Directory -Path $staging | Out-Null

try {
  $rawDir = Join-Path $staging "raw"
  New-Item -ItemType Directory -Path $rawDir | Out-Null

  $hostOut = Join-Path $rawDir "windows_host_${CustomerId}__${hostId}.jsonl"
  $entOut = Join-Path $rawDir "windows_enterprise_${CustomerId}__${hostId}.jsonl"

  $hostPs1 = Join-Path $CollectorsRoot "windows\Collect-HostCrypto.ps1"
  $entPs1 = Join-Path $CollectorsRoot "windows\Collect-EnterpriseSurfaces.ps1"

  & $hostPs1 -OutputPath $hostOut -CustomerId $CustomerId -RunId $RunId
  & $entPs1 -OutputPath $entOut -CustomerId $CustomerId -RunId $RunId

  $rawFiles = @(Get-ChildItem -Path $rawDir -File)
  $fileMeta = @()
  $sumLines = New-Object System.Collections.Generic.List[string]

  foreach ($f in $rawFiles) {
    $rel = "raw/$($f.Name)"
    $hash = Get-Sha256Hex -Path $f.FullName
    $fileMeta += [ordered]@{
      path   = $rel
      name   = $f.Name
      sha256 = $hash
      size   = $f.Length
    }
    $sumLines.Add("$hash  $rel")
  }

  $bundleId = $null
  foreach ($cand in @(
      (Join-Path $PSScriptRoot "..\..\BUNDLE.json"),
      (Join-Path $PSScriptRoot "..\BUNDLE.json"),
      (Join-Path $PSScriptRoot "BUNDLE.json"),
      ".\BUNDLE.json"
    )) {
    if (Test-Path $cand) {
      try {
        $bundleId = (Get-Content -Raw -Path $cand | ConvertFrom-Json).bundle_id
      } catch { $bundleId = $null }
      break
    }
  }

  $manifest = [ordered]@{
    run_id      = $RunId
    customer_id = $CustomerId
    host_id     = $hostId
    bundle_id   = $bundleId
    created_at  = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
    agent       = $true
    collectors  = @(
      "windows.Collect-HostCrypto",
      "windows.Collect-EnterpriseSurfaces"
    )
    files       = $fileMeta
    file_count  = $fileMeta.Count
  }
  $manifestJson = ($manifest | ConvertTo-Json -Depth 8)
  $manifestPath = Join-Path $staging "manifest.json"
  [System.IO.File]::WriteAllText($manifestPath, $manifestJson, [System.Text.UTF8Encoding]::new($false))
  $manifestHash = Get-Sha256Bytes -Data ([System.Text.Encoding]::UTF8.GetBytes($manifestJson))
  $sumLines.Add("$manifestHash  manifest.json")

  $sumsPath = Join-Path $staging "SHA256SUMS"
  [System.IO.File]::WriteAllText($sumsPath, (($sumLines -join "`n") + "`n"), [System.Text.UTF8Encoding]::new($false))

  $outZip = $OutputZip
  $outParent = Split-Path -Parent $outZip
  if ($outParent -and -not (Test-Path $outParent)) {
    New-Item -ItemType Directory -Path $outParent -Force | Out-Null
  }
  if (Test-Path $outZip) { Remove-Item -Force $outZip }

  Add-Type -AssemblyName System.IO.Compression.FileSystem
  [System.IO.Compression.ZipFile]::Open($outZip, [System.IO.Compression.ZipArchiveMode]::Create).Dispose()
  $zip = $null
  $zip = [System.IO.Compression.ZipFile]::Open($outZip, [System.IO.Compression.ZipArchiveMode]::Update)
  try {
    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $manifestPath, "manifest.json") | Out-Null
    foreach ($f in $rawFiles) {
      $entry = "raw/$($f.Name)"
      [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $f.FullName, $entry) | Out-Null
    }
    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $sumsPath, "SHA256SUMS") | Out-Null
    # ECDSA P-384 / SHA-384. Bundle layout: signing_key.pem at zip root; script at agent/windows/.
    # Order: openssl → PS7 ImportFromPem → PS 5.1 CNG (PKCS#8). Fail-closed if key present and all fail
    # unless AGENT_HMAC_KEY is set (legacy HMAC-SHA256 of SHA256SUMS → SHA256SUMS.sig).
    function Get-AgentEcdsaKeyPath {
      $keyFile = $env:AGENT_ECDSA_PRIVATE_KEY_FILE
      if ($keyFile -and (Test-Path $keyFile)) { return (Resolve-Path $keyFile).Path }
      $candidates = @(
        (Join-Path $PSScriptRoot "..\..\signing_key.pem"),
        (Join-Path $PSScriptRoot "..\signing_key.pem"),
        (Join-Path $PSScriptRoot "signing_key.pem"),
        ".\signing_key.pem"
      )
      foreach ($c in $candidates) {
        if (Test-Path $c) { return (Resolve-Path $c).Path }
      }
      return $null
    }
    function ConvertFrom-Pkcs8Pem {
      param([string]$PemText)
      if ($PemText -notmatch '(?s)-----BEGIN PRIVATE KEY-----\s*([A-Za-z0-9+/=\r\n]+)\s*-----END PRIVATE KEY-----') {
        throw "Unsupported PEM (need unencrypted PKCS#8 BEGIN PRIVATE KEY)"
      }
      $b64 = ($Matches[1] -replace '\s', '')
      return [Convert]::FromBase64String($b64)
    }
    function Sign-Sha256SumsEcdsa {
      param([string]$KeyPath, [string]$SumsFile)
      $sumsBytes = [System.IO.File]::ReadAllBytes($SumsFile)
      # 1) openssl — DER; works on PS 5.1 when openssl is on PATH.
      # Swallow openssl failures so ImportFromPem / CNG can still run ($ErrorActionPreference=Stop).
      $openssl = Get-Command openssl -ErrorAction SilentlyContinue
      if ($openssl) {
        $sigTmp = Join-Path ([System.IO.Path]::GetTempPath()) ("pqdisco-ecdsa-" + [guid]::NewGuid().ToString("n") + ".sig")
        try {
          $prevEap = $ErrorActionPreference
          $ErrorActionPreference = "Continue"
          try {
            & openssl dgst -sha384 -sign $KeyPath -out $sigTmp $SumsFile 2>$null | Out-Null
          } catch {
            # fall through
          } finally {
            $ErrorActionPreference = $prevEap
          }
          if ($LASTEXITCODE -eq 0 -and (Test-Path $sigTmp)) {
            return ,[System.IO.File]::ReadAllBytes($sigTmp)
          }
        } finally {
          if (Test-Path $sigTmp) { Remove-Item -Force $sigTmp -ErrorAction SilentlyContinue }
        }
      }
      # 2) PowerShell 7+ / .NET 5+ ImportFromPem → IEEE P1363
      # Call ImportFromPem directly inside try (no Get-Member / typed GetMethod gates).
      try {
        Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
        $pem = [System.IO.File]::ReadAllText($KeyPath)
        $ecdsa = [System.Security.Cryptography.ECDsa]::Create()
        try {
          $ecdsa.ImportFromPem($pem)
          $sig = $ecdsa.SignData($sumsBytes, [System.Security.Cryptography.HashAlgorithmName]::SHA384)
          return ,$sig
        } finally {
          if ($ecdsa) { $ecdsa.Dispose() }
        }
      } catch {
        # PS 5.1 / missing API → fall through to CNG
      }
      # 3) Windows PowerShell 5.1 — CNG PKCS#8 import + ECDsaCng.SignHash (P1363)
      Add-Type -AssemblyName System.Core
      $der = ConvertFrom-Pkcs8Pem -PemText ([System.IO.File]::ReadAllText($KeyPath))
      $cng = [System.Security.Cryptography.CngKey]::Import(
        $der,
        [System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob
      )
      try {
        $ecdsaCng = New-Object System.Security.Cryptography.ECDsaCng($cng)
        try {
          $sha = [System.Security.Cryptography.SHA384]::Create()
          try {
            $hash = $sha.ComputeHash($sumsBytes)
            return ,$ecdsaCng.SignHash($hash)
          } finally {
            $sha.Dispose()
          }
        } finally {
          $ecdsaCng.Dispose()
        }
      } finally {
        $cng.Dispose()
      }
    }
    function Write-ZipBytes {
      param($Archive, [string]$EntryName, [byte[]]$Bytes)
      $entry = $Archive.CreateEntry($EntryName)
      $stream = $entry.Open()
      try { $stream.Write($Bytes, 0, $Bytes.Length) } finally { $stream.Close() }
    }
    function Write-HmacSig {
      param($Archive, [string]$SumsFile, [string]$HmacKey)
      $sumsBytes = [System.IO.File]::ReadAllBytes($SumsFile)
      $keyBytes = [System.Text.Encoding]::UTF8.GetBytes($HmacKey)
      $hmac = New-Object System.Security.Cryptography.HMACSHA256(,$keyBytes)
      try {
        $digest = $hmac.ComputeHash($sumsBytes)
        $hex = -join ($digest | ForEach-Object { $_.ToString("x2") })
        $payload = [System.Text.Encoding]::UTF8.GetBytes($hex + "`n")
        Write-ZipBytes -Archive $Archive -EntryName "SHA256SUMS.sig" -Bytes $payload
      } finally {
        $hmac.Dispose()
      }
    }

    $keyFile = Get-AgentEcdsaKeyPath
    $hmacKey = $env:AGENT_HMAC_KEY
    $ecdsaOk = $false
    if ($keyFile) {
      try {
        $sigBytes = Sign-Sha256SumsEcdsa -KeyPath $keyFile -SumsFile $sumsPath
        if ($sigBytes -and $sigBytes.Length -gt 0) {
          Write-ZipBytes -Archive $zip -EntryName "SHA256SUMS.ecdsa" -Bytes $sigBytes
          Write-ZipBytes -Archive $zip -EntryName "SHA256SUMS.ecdsa.alg" -Bytes ([System.Text.Encoding]::UTF8.GetBytes("ECDSA-P384-SHA384`n"))
          $ecdsaOk = $true
        }
      } catch {
        Write-Warning "ECDSA signing failed: $($_.Exception.Message)"
      }
      if (-not $ecdsaOk) {
        if ($hmacKey) {
          Write-Warning "ECDSA failed; writing SHA256SUMS.sig via AGENT_HMAC_KEY fallback"
          Write-HmacSig -Archive $zip -SumsFile $sumsPath -HmacKey $hmacKey
        } else {
          # Fail-closed: dispose and delete unsigned pack so -OutputZip is not left ingestible.
          try { $zip.Dispose() } catch { }
          $zip = $null
          if (Test-Path $outZip) {
            Remove-Item -Force $outZip
            if (Test-Path $outZip) {
              throw "ECDSA signing failed and could not delete unsigned pack at $outZip — remove it manually before retrying."
            }
          }
          throw "ECDSA signing required (signing_key.pem present) but openssl / PS7 ImportFromPem / PS 5.1 CNG all failed. Set AGENT_HMAC_KEY for legacy fallback or fix the key toolchain."
        }
      }
    } elseif ($hmacKey) {
      Write-HmacSig -Archive $zip -SumsFile $sumsPath -HmacKey $hmacKey
    }
  } finally {
    if ($null -ne $zip) { $zip.Dispose() }
  }

  Write-Host "Wrote evidence pack: $outZip"
  Write-Host "host_id=$hostId run_id=$RunId customer_id=$CustomerId"
}
finally {
  if (Test-Path $staging) {
    Remove-Item -Recurse -Force $staging
  }
}