# pqdisco - Windows install from a source checkout (editable, with optional extras)
# Usage: .\scripts\install_windows.ps1 [-Extras "dev,remote,snmp"]
param([string]$Extras = "remote,snmp")
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$Minors = @(14, 13, 12)

function Find-SupportedPython {
  foreach ($c in @(($Minors | ForEach-Object { "python3.$_" }) + @("python3", "python"))) {
    $cmd = Get-Command $c -ErrorAction SilentlyContinue
    if ($cmd) {
      try {
        & $cmd.Source -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)"
        if ($LASTEXITCODE -eq 0) { return $cmd.Source }
      } catch {}
    }
  }
  if (Get-Command py -ErrorAction SilentlyContinue) {
    foreach ($m in $Minors) {
      try {
        $exe = & py "-3.$m" -c "import sys; print(sys.executable)" 2>$null
        if ($LASTEXITCODE -eq 0 -and $exe) { return $exe.Trim() }
      } catch {}
    }
  }
  foreach ($m in $Minors) {
    foreach ($p in @("$env:LOCALAPPDATA\Programs\Python\Python3$m\python.exe", "C:\Python3$m\python.exe")) {
      if (Test-Path $p) { return $p }
    }
  }
  return $null
}

$Python = Find-SupportedPython
if (-not $Python) {
  Write-Error "Python 3.12+ not found. Install it from https://www.python.org/downloads/ and re-run."
  exit 1
}
Write-Host "Using Python: $Python"

& $Python -m venv .venv
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$VenvPy = Join-Path $Root ".venv\Scripts\python.exe"
& $VenvPy -m pip install --upgrade pip
$Target = if ($Extras) { ".[$Extras]" } else { "." }
& $VenvPy -m pip install -e $Target
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "Installed into $Root\.venv - activate it with: .\.venv\Scripts\Activate.ps1"
Write-Host "Next: pqdisco init --doctor"
Write-Host "      pqdisco doctor --fix   # installs optional tools (sslyze, paramiko, acdi, testssl.sh, OpenSSL)"
