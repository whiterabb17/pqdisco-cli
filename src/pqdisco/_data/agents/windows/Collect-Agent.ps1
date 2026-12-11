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

  $manifest = [ordered]@{
    run_id      = $RunId
    customer_id = $CustomerId
    host_id     = $hostId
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
  $zip = [System.IO.Compression.ZipFile]::Open($outZip, [System.IO.Compression.ZipArchiveMode]::Update)
  try {
    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $manifestPath, "manifest.json") | Out-Null
    foreach ($f in $rawFiles) {
      $entry = "raw/$($f.Name)"
      [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $f.FullName, $entry) | Out-Null
    }
    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $sumsPath, "SHA256SUMS") | Out-Null
    $placeholder = "Set AGENT_HMAC_KEY on assessor to verify HMAC (v1: SHA256SUMS checksums only).`n"
    $pe = $zip.CreateEntry("SHA256SUMS.sig.placeholder")
    $sw = New-Object System.IO.StreamWriter($pe.Open())
    $sw.Write($placeholder)
    $sw.Close()
  } finally {
    $zip.Dispose()
  }

  Write-Host "Wrote evidence pack: $outZip"
  Write-Host "host_id=$hostId run_id=$RunId customer_id=$CustomerId"
}
finally {
  if (Test-Path $staging) {
    Remove-Item -Recurse -Force $staging
  }
}