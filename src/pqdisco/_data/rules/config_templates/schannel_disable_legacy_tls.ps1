# PQDisco config export — Schannel legacy TLS lockdown
# Host: $host | Host ID: $host_id | Posture: $posture | Run: $run_id
# DO NOT apply blindly. Review in change control; validate with: pqdisco probe
# Issue: $issue
# Evidence: $evidence_json

# Disable TLS 1.0 / 1.1 for Server and Client (requires admin + reboot may be needed)
$protocols = @(
  'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server',
  'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client',
  'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server',
  'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client'
)
foreach ($p in $protocols) {
  New-Item -Path $p -Force | Out-Null
  New-ItemProperty -Path $p -Name Enabled -Value 0 -PropertyType DWord -Force | Out-Null
  New-ItemProperty -Path $p -Name DisabledByDefault -Value 1 -PropertyType DWord -Force | Out-Null
}
# Prefer TLS 1.2 + 1.3 enabled
foreach ($ver in @('TLS 1.2', 'TLS 1.3')) {
  foreach ($role in @('Server', 'Client')) {
    $p = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$ver\$role"
    New-Item -Path $p -Force | Out-Null
    New-ItemProperty -Path $p -Name Enabled -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $p -Name DisabledByDefault -Value 0 -PropertyType DWord -Force | Out-Null
  }
}
Write-Host "Schannel legacy TLS disabled on $host — reboot if required, then re-probe."
