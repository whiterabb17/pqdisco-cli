#Requires -Version 5.1
<#
.SYNOPSIS
  Host crypto inventory for Windows: cert stores, Schannel hints, SSH keys, IIS bindings.
.PARAMETER OutputPath
  JSONL output path
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$OutputPath,
  [string]$CustomerId = "",
  [string]$RunId = "",
  [double]$DefaultConfidence = 0.85
)

$ErrorActionPreference = "Continue"
$hostname = $env:COMPUTERNAME
$lines = New-Object System.Collections.Generic.List[string]

function Get-CertSans {
  param($Cert)
  $sans = @()
  try {
    foreach ($ext in $Cert.Extensions) {
      if ($ext.Oid.Value -eq "2.5.29.17") {
        $raw = $ext.Format($false)
        if ($raw) { $sans += ($raw -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
      }
    }
  } catch {}
  return ($sans -join "; ")
}

function Add-Finding {
  param(
    [string]$Surface,
    [string[]]$Algorithms,
    [hashtable]$Evidence,
    [string]$Key = "",
    [double]$Confidence = $DefaultConfidence
  )
  $ts = [DateTime]::UtcNow.ToString("o").Replace("+00:00", "Z")
  if (-not $Key) { $Key = ($Algorithms -join "|") }
  $hashInput = "$hostname|$Surface|$Key"
  $sha = [System.BitConverter]::ToString(
    [System.Security.Cryptography.SHA256]::Create().ComputeHash(
      [System.Text.Encoding]::UTF8.GetBytes($hashInput)
    )
  ).Replace("-", "").Substring(0, 16).ToLower()
  $algArr = @($Algorithms | Where-Object { $_ })
  $obj = [ordered]@{
    asset_id              = $sha
    host                  = $hostname
    host_id               = $hostname
    surface               = $Surface
    algorithms            = $algArr
    algorithm_or_protocol = ($algArr -join ", ")
    evidence              = $Evidence
    collector             = "windows.Collect-HostCrypto"
    timestamp             = $ts
    collected_at          = $ts
    confidence            = $Confidence
    customer_id           = $CustomerId
    run_id                = $RunId
  }
  $lines.Add(($obj | ConvertTo-Json -Compress -Depth 8))
}

function Get-CertBasics {
  param($Cert)
  $isCa = $false
  $ekus = @()
  foreach ($ext in $Cert.Extensions) {
    if ($ext.Oid.Value -eq "2.5.29.19") {
      try { $isCa = [bool]([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]$ext).CertificateAuthority } catch {}
    }
    if ($ext.Oid.Value -eq "2.5.29.37") {
      try { foreach ($o in ([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]$ext).EnhancedKeyUsages) { $ekus += $o.Value } } catch {}
    }
  }
  return @{
    is_ca        = $isCa
    self_signed  = ($Cert.Subject -eq $Cert.Issuer)
    eku          = $ekus
    code_signing = ($ekus -contains "1.3.6.1.5.5.7.3.3")
  }
}

function Get-SshPubKeyInfo {
  # Decode an OpenSSH public key blob (string type, then RSA e/n mpints) for algorithm + size.
  param([string]$Type, [string]$Blob)
  $r = @{ token = $null; key_size = $null }
  try {
    $b = [Convert]::FromBase64String($Blob)
    $off = 0
    $readStr = {
      $len = ([int]$b[$off] -shl 24) -bor ([int]$b[$off + 1] -shl 16) -bor ([int]$b[$off + 2] -shl 8) -bor [int]$b[$off + 3]
      $val = $b[($off + 4)..($off + 3 + $len)]
      $script:sshOff = $off + 4 + $len
      return , $val
    }
    $null = & $readStr; $off = $script:sshOff
    $base = $Type -replace "-cert-v01@openssh\.com$", ""
    if ($Type -ne $base) { $null = & $readStr; $off = $script:sshOff }
    if ($base -eq "ssh-rsa") {
      $null = & $readStr; $off = $script:sshOff
      $n = & $readStr
      $bytes = @($n)
      $i = 0
      while ($i -lt $bytes.Count -and $bytes[$i] -eq 0) { $i++ }
      if ($i -lt $bytes.Count) {
        $top = [int]$bytes[$i]; $bits = 0
        while ($top -gt 0) { $bits++; $top = $top -shr 1 }
        $r.key_size = ($bytes.Count - $i - 1) * 8 + $bits
        $r.token = "RSA-$($r.key_size)"
      }
    } elseif ($base -match "nistp(256|384|521)") { $r.token = "P-$($Matches[1])"; $r.key_size = [int]$Matches[1] }
    elseif ($base -match "ed25519") { $r.token = "Ed25519"; $r.key_size = 256 }
    elseif ($base -eq "ssh-dss") { $r.token = "DSA" }
  } catch {}
  return $r
}

function Get-KeyToken {
  param($Cert)
  $keySize = $null
  try { if ($Cert.PublicKey -and $Cert.PublicKey.Key) { $keySize = $Cert.PublicKey.Key.KeySize } } catch {}
  $oidVal = $Cert.PublicKey.Oid.Value
  if ($oidVal -eq "1.2.840.10045.2.1") {
    try {
      # Parameters are the DER-encoded curve OID as hex (dotted form on some runtimes)
      $param = $Cert.GetKeyAlgorithmParametersString()
      if ($param -match "(?i)06082A8648CE3D030107|1\.2\.840\.10045\.3\.1\.7") { return "P-256" }
      if ($param -match "(?i)06052B81040022|1\.3\.132\.0\.34") { return "P-384" }
      if ($param -match "(?i)06052B81040023|1\.3\.132\.0\.35") { return "P-521" }
    } catch {}
    return "ECC"
  }
  if ($oidVal -eq "1.2.840.113549.1.1.1" -and $keySize) { return "RSA-$keySize" }
  if ($oidVal -eq "1.3.101.112") { return "Ed25519" }
  $fn = $Cert.PublicKey.Oid.FriendlyName
  if ($fn) { return $fn }
  return $oidVal
}

# Public (Microsoft root program) anchors are summarized; enterprise-added anchors are itemized.
$publicRootThumbs = @{}
try {
  $ar = New-Object System.Security.Cryptography.X509Certificates.X509Store("AuthRoot", "LocalMachine")
  $ar.Open("ReadOnly")
  foreach ($c in $ar.Certificates) { $publicRootThumbs[$c.Thumbprint] = $true }
  $ar.Close()
} catch {}
$publicByKey = @{}
$publicCount = 0
$enterpriseAnchorCount = 0
# Built-in Windows roots that ship outside the AuthRoot auto-update list
$builtinRootPattern = "(?i)Microsoft|MSFT|Thawte Timestamping CA|VeriSign Time Stamping|Symantec Enterprise Mobile Root for Microsoft"
# GPO-deployed and AD-published anchors (thumbprint subkeys)
$enterpriseThumbs = @{}
foreach ($rk in @(
    "HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates",
    "HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates",
    "HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates"
  )) {
  if (Test-Path $rk) { Get-ChildItem $rk -ErrorAction SilentlyContinue | ForEach-Object { $enterpriseThumbs[$_.PSChildName.ToUpper()] = $true } }
}
$seenByStore = @{}

# --- Certificate stores ---
foreach ($storeName in @("My", "Root", "CA", "AuthRoot", "TrustedPublisher", "Disallowed")) {
  foreach ($storeLocation in @("LocalMachine", "CurrentUser")) {
    try {
      $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, $storeLocation)
      $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]"ReadOnly, OpenExistingOnly")
      foreach ($cert in $store.Certificates) {
        # CurrentUser views include LocalMachine certs — count each thumbprint once per store name
        $dedupeKey = "$storeName|$($cert.Thumbprint)"
        if ($seenByStore.ContainsKey($dedupeKey)) { continue }
        $seenByStore[$dedupeKey] = $true
        $basics = Get-CertBasics -Cert $cert
        $token = Get-KeyToken -Cert $cert
        $isEnterprise = $enterpriseThumbs.ContainsKey($cert.Thumbprint.ToUpper())
        $isPublicRoot = ($storeName -eq "AuthRoot") -or (
          $storeName -eq "Root" -and -not $isEnterprise -and (
            $publicRootThumbs.ContainsKey($cert.Thumbprint) -or $cert.Subject -match $builtinRootPattern
          )
        )
        if ($isPublicRoot) {
          $publicCount++
          if ($publicByKey.ContainsKey($token)) { $publicByKey[$token]++ } else { $publicByKey[$token] = 1 }
          continue
        }
        $role = switch ($storeName) {
          "Root" { "trust_anchor" }
          "CA" { "ca_store" }
          "TrustedPublisher" { "trusted_publisher" }
          "Disallowed" { "disallowed" }
          default { if ($basics.self_signed -and -not $basics.is_ca) { "self_signed_leaf" } elseif ($basics.is_ca) { "intermediate" } else { "leaf" } }
        }
        if ($role -eq "trust_anchor") { $enterpriseAnchorCount++ }
        if ($storeName -eq "Disallowed") {
          Add-Finding -Surface "cert" -Algorithms @("disallowed_cert") -Key "$storeLocation-$storeName-$($cert.Thumbprint)" -Evidence @{
            store = "$storeLocation\$storeName"; subject = $cert.Subject; thumbprint = $cert.Thumbprint
            key_token = $token; cert_role = $role
          }
          continue
        }
        $algs = @()
        $keySize = $null
        try {
          if ($cert.PublicKey -and $cert.PublicKey.Key) {
            $keySize = $cert.PublicKey.Key.KeySize
          }
        } catch {}
        $oid = $cert.PublicKey.Oid.FriendlyName
        if (-not $oid) { $oid = $cert.PublicKey.Oid.Value }
        if ($oid) { $algs += $oid }
        $sig = $cert.SignatureAlgorithm.FriendlyName
        if ($sig) { $algs += $sig }
        $isEcc = ($cert.PublicKey.Oid.Value -eq "1.2.840.10045.2.1")
        $isRsa = ($cert.PublicKey.Oid.Value -eq "1.2.840.113549.1.1.1") -or ($oid -match "(?i)RSA")
        # Only label RSA-NNNN for RSA keys — ECC also exposes KeySize and must not be scored as RSA
        if ($keySize -and $isRsa -and -not $isEcc) {
          $algs += "RSA-$keySize"
          $algs += "$keySize-bit"
        } elseif ($keySize -and $isEcc) {
          $algs += "ECC-$keySize"
        }
        # ECC curve hints (avoid matching sha256 / 2048-bit)
        if ($isEcc) {
          $algs += "ECC"
          try {
            $param = $cert.GetKeyAlgorithmParametersString()
            if ($param -match "(?i)06082A8648CE3D030107|1\.2\.840\.10045\.3\.1\.7") { $algs += "P-256" }
            elseif ($param -match "(?i)06052B81040022|1\.3\.132\.0\.34") { $algs += "P-384" }
            elseif ($param -match "(?i)06052B81040023|1\.3\.132\.0\.35") { $algs += "P-521" }
          } catch {}
        }
        $sans = Get-CertSans -Cert $cert
        $ev = @{
          store           = "$storeLocation\$storeName"
          subject         = $cert.Subject
          issuer          = $cert.Issuer
          thumbprint      = $cert.Thumbprint
          not_before      = $cert.NotBefore.ToUniversalTime().ToString("o")
          not_after       = $cert.NotAfter.ToUniversalTime().ToString("o")
          signature_oid   = $cert.SignatureAlgorithm.Value
          key_algorithm   = $(if ($isEcc) { "ECC" } elseif ($isRsa) { "RSA" } else { $oid })
          cert_role       = $role
          anchor_origin   = $(if ($role -ne "trust_anchor") { $null } elseif ($isEnterprise) { "enterprise" } else { "local" })
          is_ca           = $basics.is_ca
          self_signed     = $basics.self_signed
          eku             = $basics.eku
          code_signing    = $basics.code_signing
        }
        if ($sans) { $ev.san = $sans }
        if ($basics.code_signing) { $ev.signing_kind = "code_signing" }
        # Only put key_size in evidence for RSA so scorers do not treat ECC as undersized RSA
        if ($keySize -and $isRsa -and -not $isEcc) { $ev.key_size = $keySize }
        elseif ($keySize -and $isEcc) { $ev.ecc_key_size = $keySize }
        Add-Finding -Surface "cert" -Algorithms $algs -Key "$storeLocation-$storeName-$($cert.Thumbprint)" -Evidence $ev
      }
      $store.Close()
    } catch {
      if ($storeName -in @("TrustedPublisher", "Disallowed")) { continue }
      Add-Finding -Surface "cert" -Algorithms @("store_error") -Evidence @{
        store = "$storeLocation\$storeName"
        error = $_.Exception.Message
      }
    }
  }
}
# NTAuth (AD-published CAs trusted for smart-card / certificate logon) — serialized blobs in the registry
$ntauthKey = "HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\NTAuth\Certificates"
if (Test-Path $ntauthKey) {
  Get-ChildItem $ntauthKey -ErrorAction SilentlyContinue | ForEach-Object {
    try {
      $blob = (Get-ItemProperty $_.PSPath -ErrorAction Stop).Blob
      $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, [byte[]]$blob)
      $b = Get-CertBasics -Cert $c
      $t = Get-KeyToken -Cert $c
      $enterpriseAnchorCount++
      $ntEv = @{
        store = "Enterprise\NTAuth"; subject = $c.Subject; issuer = $c.Issuer; thumbprint = $c.Thumbprint
        not_after = $c.NotAfter.ToUniversalTime().ToString("o"); cert_role = "trust_anchor"; anchor_origin = "enterprise"
        is_ca = $b.is_ca; self_signed = $b.self_signed; signature_oid = $c.SignatureAlgorithm.Value
      }
      if ($t -match "^RSA-(\d+)$") { $ntEv.key_size = [int]$Matches[1]; $ntEv.key_algorithm = "RSA" }
      Add-Finding -Surface "cert" -Algorithms @($t, $c.SignatureAlgorithm.FriendlyName) -Key "NTAuth-$($c.Thumbprint)" -Evidence $ntEv
    } catch {}
  }
}

Add-Finding -Surface "trust_store" -Algorithms @("trust_store_inventory") -Key "trust-store-summary" -Evidence @{
  public_anchor_count      = $publicCount
  custom_anchor_count      = $enterpriseAnchorCount
  public_by_key            = $publicByKey
  note                     = "Microsoft root-program anchors (AuthRoot) are summarized; enterprise-added Root/NTAuth anchors are itemized as trust_anchor."
} -Confidence 0.9

# --- UEFI Secure Boot (PK / KEK / db) ---
function ConvertFrom-EfiSignatureList {
  param([byte[]]$Data)
  $out = @()
  $off = 0
  $x509 = [Guid]"a5c059a1-94e4-4aa7-87b5-ab155c2bf072"
  while ($off + 28 -le $Data.Length) {
    $type = New-Object Guid (, [byte[]]$Data[$off..($off + 15)])
    $listSize = [BitConverter]::ToUInt32($Data, $off + 16)
    $hdrSize = [BitConverter]::ToUInt32($Data, $off + 20)
    $sigSize = [BitConverter]::ToUInt32($Data, $off + 24)
    if ($listSize -lt 28 -or ($off + $listSize) -gt $Data.Length -or $sigSize -lt 16) { break }
    $body = $off + 28 + $hdrSize
    $end = $off + $listSize
    while ($body + $sigSize -le $end) {
      if ($type -eq $x509) {
        $payload = [byte[]]$Data[($body + 16)..($body + $sigSize - 1)]
        try { $out += New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, $payload) } catch {}
      }
      $body += $sigSize
    }
    $off = $end
  }
  return $out
}
try {
  $sbEnabled = $null
  $sbError = $null
  try { $sbEnabled = Confirm-SecureBootUEFI -ErrorAction Stop } catch { $sbError = $_.Exception.Message }
  $anchors = @()
  $tokens = @()
  if ($null -ne $sbEnabled) {
    foreach ($var in @("PK", "KEK", "db")) {
      try {
        $v = Get-SecureBootUEFI -Name $var -ErrorAction Stop
        foreach ($c in (ConvertFrom-EfiSignatureList -Data $v.Bytes)) {
          $t = Get-KeyToken -Cert $c
          $tokens += $t
          $anchors += @{ var = $var; subject = $c.Subject; issuer = $c.Issuer; token = $t
            signature_algorithm = $c.SignatureAlgorithm.FriendlyName; not_after = $c.NotAfter.ToUniversalTime().ToString("o") }
        }
      } catch {}
    }
  }
  $servicing = $null
  try { $servicing = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing" -ErrorAction Stop).UEFICA2023Status } catch {}
  $subjects = ($anchors | ForEach-Object { $_.subject }) -join " | "
  $rotation = if ($subjects -match "(?i)UEFI CA 2023|KEK 2K CA 2023") { "2023_present" } elseif ($subjects -match "(?i)PCA 2011|UEFI CA 2011|KEK CA 2011") { "2011_only" } else { "unknown" }
  if ($null -ne $sbEnabled -or $sbError) {
    $tokArr = @($tokens | Sort-Object -Unique)
    if ($tokArr.Count -eq 0) { $tokArr = @("secure_boot_state") }
    Add-Finding -Surface "secure_boot" -Algorithms $tokArr -Key "secure-boot" -Evidence @{
      cert_role            = "secure_boot"
      secure_boot_enabled  = $sbEnabled
      error                = $sbError
      anchors              = $anchors
      ms_2023_ca_rotation  = $rotation
      uefica2023_status    = $servicing
    } -Confidence $(if ($anchors.Count -gt 0) { 0.9 } else { 0.5 })
  }
} catch {}

# --- TPM endorsement key ---
try {
  if (Get-Command Get-TpmEndorsementKeyInfo -ErrorAction SilentlyContinue) {
    $ek = Get-TpmEndorsementKeyInfo -ErrorAction Stop
    $tpmInfo = $null
    try { $tpmInfo = Get-Tpm -ErrorAction SilentlyContinue } catch {}
    $ekCert = @($ek.ManufacturerCertificates) + @($ek.AdditionalCertificates) | Where-Object { $_ } | Select-Object -First 1
    $ekToken = $null
    if ($ekCert) { $ekToken = Get-KeyToken -Cert $ekCert }
    elseif ($ek.PublicKey) { $ekToken = $ek.PublicKey.Oid.FriendlyName }
    $tpmEv = @{
      cert_role            = "tpm_ek"
      ek_algorithm         = $ekToken
      ek_cert_subject      = $(if ($ekCert) { $ekCert.Subject } else { $null })
      ek_cert_issuer       = $(if ($ekCert) { $ekCert.Issuer } else { $null })
      manufacturer         = $(if ($tpmInfo) { "$($tpmInfo.ManufacturerIdTxt)" } else { $null })
      manufacturer_version = $(if ($tpmInfo) { "$($tpmInfo.ManufacturerVersion)" } else { $null })
    }
    if ($ekToken -match "^RSA-(\d+)$") { $tpmEv.key_size = [int]$Matches[1] }
    Add-Finding -Surface "tpm" -Algorithms @($(if ($ekToken) { $ekToken } else { "tpm_present" })) -Key "tpm-ek" -Evidence $tpmEv
  }
} catch {}

# --- Schannel / TLS registry hints ---
$schannelPaths = @(
  "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols",
  "HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002"
)
foreach ($rp in $schannelPaths) {
  if (Test-Path $rp) {
    try {
      $props = Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue
      Add-Finding -Surface "config" -Algorithms @("Schannel") -Key $rp -Evidence @{
        path = $rp
        note = "Schannel configuration present — review TLS 1.3 / ECC curves via GPO or IIS Crypto"
        properties = ($props.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | ForEach-Object { $_.Name }) -join ","
      }
    } catch {}
  }
}

# Schannel cipher suites / hashes (per-suite Enabled DWORD when readable)
$schannelSuiteRoots = @(
  "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers",
  "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Hashes",
  "HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002"
)
foreach ($suiteRoot in $schannelSuiteRoots) {
  if (-not (Test-Path $suiteRoot)) { continue }
  Get-ChildItem $suiteRoot -ErrorAction SilentlyContinue | ForEach-Object {
    $name = $_.PSChildName
    $enabled = $null
    try {
      $enabled = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Enabled
    } catch {}
    $algs = @("Schannel-cipher-suite", $name)
    if ($null -ne $enabled) {
      if ($enabled -eq 0) { $algs += "disabled" } else { $algs += "enabled" }
    }
    if ($name -match "(?i)DES|RC4|MD5|NULL|EXPORT") { $algs += "weak_cipher_marker" }
    Add-Finding -Surface "config" -Algorithms $algs -Key ("schannel-suite-" + $name) -Evidence @{
      registry_path = $_.PSPath
      suite_name    = $name
      enabled       = $enabled
    } -Confidence 0.9
  }
}

# Enabled TLS protocol keys
$protoRoot = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"
if (Test-Path $protoRoot) {
  Get-ChildItem $protoRoot -ErrorAction SilentlyContinue | ForEach-Object {
    $proto = $_.PSChildName
    foreach ($role in @("Client", "Server")) {
      $p = Join-Path $_.PSPath $role
      if (Test-Path $p) {
        try {
          $enabled = (Get-ItemProperty $p -ErrorAction SilentlyContinue).Enabled
          $algs = @($proto)
          if ($proto -match '(?i)^TLS\s*1\.0$') { $algs += "TLSv1.0" }
          if ($proto -match '(?i)^TLS\s*1\.1$') { $algs += "TLSv1.1" }
          if ($enabled -eq 0) { $algs += "disabled" } else { $algs += "enabled_or_default" }
          Add-Finding -Surface "config" -Algorithms $algs -Key "schannel-$proto-$role" -Evidence @{
            path = "$protoRoot\$proto\$role"
            enabled = $enabled
          }
        } catch {}
      }
    }
  }
}

# --- OpenSSH host/user keys ---
$sshPaths = @(
  "$env:ProgramData\ssh",
  "$env:USERPROFILE\.ssh",
  "$env:ALLUSERSPROFILE\ssh"
)
foreach ($dir in $sshPaths) {
  if (Test-Path $dir) {
    Get-ChildItem $dir -File -ErrorAction SilentlyContinue | Where-Object {
      $_.Name -match "^(ssh_host_.*_key\.pub|id_.*\.pub|.*\.pub)$"
    } | ForEach-Object {
      $content = Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue
      $algs = @()
      $sshEv = @{ path = $_.FullName; preview = ($content -split "`n")[0] }
      if ($content -match "^(\S+)\s+(AAAA[0-9A-Za-z+/=]+)") {
        $algs += $Matches[1]
        $info = Get-SshPubKeyInfo -Type $Matches[1] -Blob $Matches[2]
        if ($info.token -and $info.token -notin $algs) { $algs += $info.token }
        if ($info.key_size) { $sshEv.key_size = $info.key_size }
      } elseif ($content -match "^(\S+)") { $algs += $Matches[1] }
      Add-Finding -Surface "ssh" -Algorithms $algs -Key $_.FullName -Evidence $sshEv
    }
  }
}

# --- IIS HTTPS bindings → certificate map ---
try {
  Import-Module WebAdministration -ErrorAction SilentlyContinue
  if (Get-Command Get-WebBinding -ErrorAction SilentlyContinue) {
    Get-WebBinding -Protocol https -ErrorAction SilentlyContinue | ForEach-Object {
      $b = $_
      $ev = @{
        binding              = $b.bindingInformation
        certificateHash      = $b.certificateHash
        certificateStoreName = $b.certificateStoreName
      }
      $algs = @("IIS-HTTPS")
      if ($b.certificateHash) {
        $tp = ($b.certificateHash | ForEach-Object { $_.ToString("X2") }) -join ""
        if (-not $tp -and $b.certificateHash -is [string]) { $tp = $b.certificateHash }
        $ev.thumbprint = $tp
        try {
          $cert = Get-ChildItem "Cert:\LocalMachine\$($b.certificateStoreName)" -ErrorAction SilentlyContinue |
            Where-Object { $_.Thumbprint -eq $tp } | Select-Object -First 1
          if (-not $cert) {
            $cert = Get-ChildItem "Cert:\LocalMachine\My" -ErrorAction SilentlyContinue |
              Where-Object { $_.Thumbprint -eq $tp } | Select-Object -First 1
          }
          if ($cert) {
            $ev.cert_subject = $cert.Subject
            $ev.cert_not_before = $cert.NotBefore.ToUniversalTime().ToString("o")
            $ev.cert_not_after = $cert.NotAfter.ToUniversalTime().ToString("o")
            $sans = Get-CertSans -Cert $cert
            if ($sans) { $ev.cert_san = $sans }
            if ($cert.SignatureAlgorithm.FriendlyName) { $algs += $cert.SignatureAlgorithm.FriendlyName }
          }
        } catch {}
      }
      Add-Finding -Surface "tls" -Algorithms $algs -Key $b.bindingInformation -Evidence $ev
    }
  }
} catch {
  Add-Finding -Surface "tls" -Algorithms @("iis_unavailable") -Evidence @{ error = $_.Exception.Message }
}

# --- OpenSSH server config / capability ---
$sshdConfig = Join-Path $env:ProgramData "ssh\sshd_config"
if (Test-Path $sshdConfig) {
  try {
    $cfg = Get-Content $sshdConfig -Raw -ErrorAction SilentlyContinue
    $algs = @("OpenSSH-sshd_config")
    foreach ($directive in @("Ciphers", "KexAlgorithms", "MACs", "HostKeyAlgorithms")) {
      if ($cfg -match "(?im)^\s*$directive\s+(.+)$") {
        $val = $Matches[1].Trim()
        $algs += $directive
        Add-Finding -Surface "ssh" -Algorithms (@($directive) + ($val -split "\s*,\s*")) -Key ("sshd-" + $directive) -Evidence @{
          path      = $sshdConfig
          directive = $directive
          value     = $val
        }
      }
    }
    Add-Finding -Surface "ssh" -Algorithms $algs -Key "sshd-config-present" -Evidence @{
      path = $sshdConfig
      note = "sshd_config present — review KEX/ciphers for PQ readiness"
    }
  } catch {}
}
try {
  $sshdCap = Get-WindowsCapability -Online -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match "OpenSSH\.Server" } | Select-Object -First 1
  if ($sshdCap) {
    Add-Finding -Surface "ssh" -Algorithms @("OpenSSH.Server", $sshdCap.State) -Key "openssh-server-capability" -Evidence @{
      name  = $sshdCap.Name
      state = "$($sshdCap.State)"
    }
  }
} catch {}

# --- BitLocker / TPM presence ---
try {
  if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
    Get-BitLockerVolume -ErrorAction SilentlyContinue | ForEach-Object {
      Add-Finding -Surface "config" -Algorithms @("BitLocker", "$($_.VolumeStatus)", "$($_.EncryptionMethod)") -Key ("bitlocker-" + $_.MountPoint) -Evidence @{
        mount_point        = $_.MountPoint
        volume_status      = "$($_.VolumeStatus)"
        encryption_method  = "$($_.EncryptionMethod)"
        protection_status  = "$($_.ProtectionStatus)"
      }
    }
  }
} catch {}
try {
  if (Get-Command Get-Tpm -ErrorAction SilentlyContinue) {
    $tpm = Get-Tpm -ErrorAction SilentlyContinue
    if ($tpm) {
      Add-Finding -Surface "config" -Algorithms @("TPM", ("present=" + $tpm.TpmPresent), ("ready=" + $tpm.TpmReady)) -Key "tpm" -Evidence @{
        tpm_present = "$($tpm.TpmPresent)"
        tpm_ready   = "$($tpm.TpmReady)"
        spec_version = "$($tpm.SpecVersion)"
      }
    }
  }
} catch {}

# Hostname finding for inventory completeness
Add-Finding -Surface "host" -Algorithms @("windows_inventory_complete") -Evidence @{
  os = [System.Environment]::OSVersion.VersionString
  build = [System.Environment]::OSVersion.Version.Build
  ps_version = $PSVersionTable.PSVersion.ToString()
}

$dir = Split-Path -Parent $OutputPath
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
# UTF-8 without BOM for Python jsonl parsers
$dir = Split-Path -Parent $OutputPath
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
$full = [System.IO.Path]::GetFullPath($OutputPath)
$utf8NoBom = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllLines($full, $lines.ToArray(), $utf8NoBom)
Write-Output "Wrote $($lines.Count) findings to $full"
