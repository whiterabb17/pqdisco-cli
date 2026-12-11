# PQDisco config export — Schannel cipher suite floor (CNSA-oriented)
# Host: $host | Host ID: $host_id | Posture: $posture | Run: $run_id
# DO NOT apply blindly. Review; validate with pqdisco probe / ssllabs-style checks.
# Issue: $issue
# Evidence: $evidence_json

# Example: disable weak suites via registry (adjust names to match your OS build)
# Prefer managing via GPO: Computer Config > Administrative Templates > Network > SSL Configuration Settings
# Or IIS Crypto / CipherSuites order policy.

$weak = @(
  'TLS_RSA_WITH_RC4_128_SHA',
  'TLS_RSA_WITH_3DES_EDE_CBC_SHA',
  'TLS_RSA_WITH_AES_128_CBC_SHA'
)
# Enumerate and document — operators should use SSL Cipher Suite Order GPO for production
Get-TlsCipherSuite | Where-Object { $weak -contains $_.Name } | Format-Table Name, Certificate, Cipher, Exchange
Write-Host "Review weak suites above on $host; set Cipher Suite Order to TLS 1.2/1.3 AES-GCM / ChaCha20 only."
Write-Host "On Windows Server 2025 / Win11: enable hybrid PQ groups via GPO/Intune after patching."
