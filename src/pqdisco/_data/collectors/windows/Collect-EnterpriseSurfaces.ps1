#Requires -Version 5.1
<#
.SYNOPSIS
  Enterprise crypto surfaces: AD CS/PKI, IIS sites, VPN/RRAS, firewalls, Wi-Fi/802.1X, backup apps, OS supportability.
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

$IpsecTokenMap = @{
  dhgroup1 = "dh768"; group1 = "dh768"; pfs1 = "dh768"
  dhgroup2 = "dh1024"; group2 = "dh1024"; pfs2 = "dh1024"
  dhgroup14 = "modp2048"; group14 = "modp2048"; pfs2048 = "modp2048"; pfsmm = "modp2048"
  dhgroup24 = "IKE group 24"; group24 = "IKE group 24"; pfs24 = "IKE group 24"
  ecp256 = "P-256"; ecp384 = "P-384"
  des = "DES"; des3 = "3DES"
  aes128 = "AES-128"; gcmaes128 = "AES-128"; aes192 = "AES-192"; gcmaes192 = "AES-192"
  aes256 = "AES-256"; gcmaes256 = "AES-256"
  md5 = "HMAC-MD5"; md596 = "HMAC-MD5"; sha1 = "HMAC-SHA1-96"; sha196 = "HMAC-SHA1-96"
  sha256 = "SHA-256"; sha256128 = "SHA-256"; sha384 = "SHA-384"
}

function Get-IpsecPolicyTokens {
  # Windows' built-in IKEv2 offer list still includes 3DES / DH group 2 when no custom policy is set.
  param($Policy)
  $fields = @("CipherTransformConstants", "AuthenticationTransformConstants", "DHGroup", "PfsGroup", "EncryptionMethod", "IntegrityCheckMethod")
  if (-not $Policy) {
    return @{ custom = $false; policy = @{}; tokens = @("IKE-default-policy", "dh1024", "3DES") }
  }
  $policyOut = @{}
  $tokens = New-Object System.Collections.Generic.List[string]
  foreach ($f in $fields) {
    $v = "$($Policy.$f)"
    if (-not $v) { continue }
    $policyOut[$f] = $v
    $t = $IpsecTokenMap[($v.ToLower() -replace '[^a-z0-9]', '')]
    if ($t -and -not $tokens.Contains($t)) { $tokens.Add($t) }
  }
  return @{ custom = $true; policy = $policyOut; tokens = @($tokens) }
}

function Add-Finding {
  param(
    [string]$Surface,
    [string[]]$Algorithms,
    [hashtable]$Evidence,
    [string]$Key = "",
    [string]$Collector = "windows.Collect-EnterpriseSurfaces",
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
    collector             = $Collector
    timestamp             = $ts
    collected_at          = $ts
    confidence            = $Confidence
    customer_id           = $CustomerId
    run_id                = $RunId
  }
  $lines.Add(($obj | ConvertTo-Json -Compress -Depth 8))
}

# --- OS / Windows Server supportability ---
try {
  $os = Get-CimInstance Win32_OperatingSystem
  $caption = $os.Caption
  $ver = $os.Version
  $algs = @("windows_os", $caption, "windows_$ver")
  if ($caption -match "2012") { $algs += "windows_server_2012" }
  if ($caption -match "2016") { $algs += "windows_server_2016" }
  if ($caption -match "2019") { $algs += "windows_server_2019" }
  if ($caption -match "2022") { $algs += "windows_server_2022" }
  if ($caption -match "2025") { $algs += "windows_server_2025" }
  Add-Finding -Surface "host" -Algorithms $algs -Key "os" -Evidence @{
    caption = $caption
    version = $ver
    build   = $os.BuildNumber
    arch    = $os.OSArchitecture
  }
} catch {
  Add-Finding -Surface "host" -Algorithms @("os_query_failed") -Evidence @{ error = $_.Exception.Message }
}

# --- IIS sites / SSL flags ---
try {
  Import-Module WebAdministration -ErrorAction SilentlyContinue
  if (Get-Command Get-Website -ErrorAction SilentlyContinue) {
    Get-Website -ErrorAction SilentlyContinue | ForEach-Object {
      $site = $_
      $bindings = @(Get-WebBinding -Name $site.Name -ErrorAction SilentlyContinue)
      foreach ($b in $bindings) {
        $algs = @("IIS", "IIS-$($b.protocol)")
        if ($b.protocol -eq "http") { $algs += "http_cleartext" }
        if ($b.protocol -eq "https") { $algs += "IIS-HTTPS" }
        $ev = @{
          site                 = $site.Name
          state                = "$($site.State)"
          binding              = $b.bindingInformation
          certificateHash      = $b.certificateHash
          certificateStoreName = $b.certificateStoreName
        }
        if ($b.protocol -eq "https" -and $b.certificateHash) {
          $tp = ($b.certificateHash | ForEach-Object { $_.ToString("X2") }) -join ""
          if (-not $tp -and $b.certificateHash -is [string]) { $tp = $b.certificateHash }
          $ev.thumbprint = $tp
          try {
            $cert = Get-ChildItem "Cert:\LocalMachine\$($b.certificateStoreName)" -ErrorAction SilentlyContinue |
              Where-Object { $_.Thumbprint -eq $tp } | Select-Object -First 1
            if ($cert) {
              $ev.cert_subject = $cert.Subject
              $ev.cert_not_before = $cert.NotBefore.ToUniversalTime().ToString("o")
              $ev.cert_not_after = $cert.NotAfter.ToUniversalTime().ToString("o")
              $cs = Get-CertSans -Cert $cert
              if ($cs) { $ev.cert_san = $cs }
            }
          } catch {}
        }
        Add-Finding -Surface "tls" -Algorithms $algs -Key ("iis-" + $site.Name + "-" + $b.bindingInformation) -Evidence $ev
      }
    }
  }
  # TLS registry for IIS/Schannel already partially covered; capture SSLFlags if present
  $sslFlags = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL"
  if (Test-Path $sslFlags) {
    Add-Finding -Surface "config" -Algorithms @("Schannel", "IIS-TLS-stack") -Key "schannel-root" -Evidence @{
      path = $sslFlags
      note = "Review Protocols\\TLS 1.0/1.1 Enabled=0; prefer TLS 1.3 + PQ groups on Server 2025"
    }
  }
} catch {
  Add-Finding -Surface "tls" -Algorithms @("iis_unavailable") -Evidence @{ error = $_.Exception.Message }
}

# --- AD CS / PKI ---
try {
  $caService = Get-Service -Name CertSvc -ErrorAction SilentlyContinue
  if ($caService) {
    Add-Finding -Surface "config" -Algorithms @("ADCS", "CertSvc", $caService.Status) -Key "certsvc" -Evidence @{
      status = "$($caService.Status)"
      start_type = "$($caService.StartType)"
      note = "Certification Authority service present — inventory templates/CSPs"
    }
  }
  if (Get-Command Get-CertificationAuthority -ErrorAction SilentlyContinue) {
    # PSPKI module optional
  }
  if ($caService) {
    # CA signing key: provider (CSP/KSP, HSM detection), CNG hash, hierarchy role, key algorithm/size
    $cspOut = & certutil -getreg CA\CSP 2>$null | Out-String
    $caTypeOut = & certutil -getreg CA\CAType 2>$null | Out-String
    $caNameOut = & certutil -getreg CA\CommonName 2>$null | Out-String
    $provider = if ($cspOut -match "(?im)^\s*Provider\s+REG_SZ\s*=\s*(.+)$") { $Matches[1].Trim() } else { $null }
    $cngHash = if ($cspOut -match "(?im)^\s*CNGHashAlgorithm\s+REG_SZ\s*=\s*(.+)$") { $Matches[1].Trim() } else { $null }
    $caType = if ($caTypeOut -match "(?im)CAType\s+REG_DWORD\s*=\s*(\d+)") { [int]$Matches[1] } else { $null }
    $caName = if ($caNameOut -match "(?im)CommonName\s+REG_SZ\s*=\s*(.+)$") { $Matches[1].Trim() } else { $null }
    $hierarchy = switch ($caType) { 0 { "enterprise_root" } 1 { "enterprise_subordinate" } 3 { "standalone_root" } 4 { "standalone_subordinate" } default { "unknown" } }
    $softwareProviders = "(?i)^Microsoft (Software Key Storage Provider|Strong Cryptographic Provider|Enhanced Cryptographic Provider|Base Cryptographic Provider|Enhanced RSA and AES Cryptographic Provider)"
    $hsm = [bool]($provider -and $provider -notmatch $softwareProviders)
    $legacyCsp = [bool]($provider -and $provider -match "(?i)Cryptographic Provider")
    $caAlgs = @()
    $caEvidence = @{
      cert_role       = "ca"
      ca_name         = $caName
      ca_hierarchy    = $hierarchy
      provider        = $provider
      provider_class  = $(if (-not $provider) { "unknown" } elseif ($provider -match "(?i)Platform Crypto Provider") { "tpm_ksp" } elseif ($hsm) { "hsm_ksp" } elseif ($legacyCsp) { "legacy_csp" } else { "software_ksp" })
      cng_hash        = $cngHash
    }
    if ($legacyCsp) { $caAlgs += "CSP_legacy" }
    if ($cngHash) { $caAlgs += $cngHash.ToUpper() }
    if ($caName) {
      $caCert = Get-ChildItem "Cert:\LocalMachine\My" -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -match ("CN=" + [regex]::Escape($caName) + "(,|$)") -and $_.HasPrivateKey } |
        Sort-Object NotAfter -Descending | Select-Object -First 1
      if ($caCert) {
        $kSize = $null
        try { $kSize = $caCert.PublicKey.Key.KeySize } catch {}
        $kOid = $caCert.PublicKey.Oid.Value
        if ($kOid -eq "1.2.840.113549.1.1.1" -and $kSize) {
          $caAlgs += "RSA-$kSize"; $caEvidence.key_size = $kSize; $caEvidence.key_algorithm = "RSA"
        } elseif ($kOid -eq "1.2.840.10045.2.1") {
          $p = ""
          try { $p = $caCert.GetKeyAlgorithmParametersString() } catch {}
          $caEvidence.key_algorithm = "EC"
          if ($p -match "(?i)06082A8648CE3D030107|1\.2\.840\.10045\.3\.1\.7") { $caAlgs += "P-256" }
          elseif ($p -match "(?i)06052B81040022|1\.3\.132\.0\.34") { $caAlgs += "P-384" }
          elseif ($p -match "(?i)06052B81040023|1\.3\.132\.0\.35") { $caAlgs += "P-521" }
          else { $caAlgs += "ECC" }
        }
        if ($caCert.SignatureAlgorithm.FriendlyName) { $caAlgs += $caCert.SignatureAlgorithm.FriendlyName }
        $caEvidence.subject = $caCert.Subject
        $caEvidence.issuer = $caCert.Issuer
        $caEvidence.thumbprint = $caCert.Thumbprint
        $caEvidence.not_after = $caCert.NotAfter.ToUniversalTime().ToString("o")
        $caEvidence.self_signed = ($caCert.Subject -eq $caCert.Issuer)
      }
    }
    if ($caAlgs.Count -eq 0) { $caAlgs = @("ADCS-CA-key") }
    Add-Finding -Surface "cert" -Algorithms $caAlgs -Key "adcs-ca-key" -Evidence $caEvidence -Confidence 0.9
  }
  # CA config via certutil (built-in)
  $cadump = & certutil -dump 2>$null | Out-String
  if ($cadump -and $cadump.Length -gt 40) {
    $algs = @("ADCS", "certutil")
    # Only flag SHA-1 when it appears as a signature/hash algorithm — dumps mention SHA1 elsewhere often
    if ($cadump -match "(?im)(Signature\s*Algorithm|Hash\s*Algorithm|sigalg)\s*[:=].*(sha1|sha-1)\b") { $algs += "SHA1" }
    if ($cadump -match "(?im)(Signature\s*Algorithm|Hash\s*Algorithm)\s*[:=].*(sha256|sha-256)\b") { $algs += "SHA-256" }
    if ($cadump -match "(?im)(Signature\s*Algorithm|Hash\s*Algorithm)\s*[:=].*(sha384|sha-384)\b") { $algs += "SHA-384" }
    if ($cadump -match "(?im)(Public\s*Key\s*Algorithm|Key\s*Algorithm)\s*[:=].*\bRSA\b") { $algs += "RSA" }
    Add-Finding -Surface "cert" -Algorithms $algs -Key "certutil-dump" -Evidence @{
      excerpt = $cadump.Substring(0, [Math]::Min(1500, $cadump.Length))
    }
  }
  $templates = & certutil -template 2>$null | Out-String
  if ($templates -and $templates.Length -gt 20) {
    $algs = @("ADCS-template")
    if ($templates -match "(?im)(Signature\s*Algorithm|Hash\s*Algorithm|msPKI-.*Hash)\s*[:=].*(sha1|sha-1)\b|(?i)\bsha1RSA\b") { $algs += "SHA1" }
    if ($templates -match "(?i)Legacy.?CSP|Microsoft Base Cryptographic Provider") { $algs += "CSP_legacy" }
    if ($templates -match "(?i)Key Storage Provider|CNG") { $algs += "CNG" }
    $provHints = @()
    if ($templates -match "(?im)Provider\s*Name\s*:\s*(.+)") {
      $provHints += [regex]::Matches($templates, "(?im)Provider\s*Name\s*:\s*(.+)") |
        ForEach-Object { $_.Groups[1].Value.Trim() } | Select-Object -Unique
    }
    if ($templates -match "(?im)msPKI-Template-Schema-Version") {
      if ($templates -match "(?i)CNG") { $provHints += "CNG-template" }
    }
    Add-Finding -Surface "cert" -Algorithms $algs -Key "adcs-templates" -Evidence @{
      excerpt          = $templates.Substring(0, [Math]::Min(2000, $templates.Length))
      provider_hints   = ($provHints -join "; ")
      note             = "Review template hash/CSP for CNSA floors (SHA-384 / RSA-3072 or P-384); plan ML-DSA"
    }
  }
  # Structured AD CS templates from the AD configuration partition (read-only LDAP)
  try {
    $rootDse = [ADSI]"LDAP://RootDSE"
    $configNc = [string]$rootDse.configurationNamingContext
    if ($configNc) {
      $published = @{}
      $caTpl = & certutil -CATemplates 2>$null | Out-String
      foreach ($m in [regex]::Matches($caTpl, "(?m)^([^:\r\n]+):")) { $published[$m.Groups[1].Value.Trim()] = $true }
      $searcher = New-Object System.DirectoryServices.DirectorySearcher
      $searcher.SearchRoot = [ADSI]"LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNc"
      $searcher.Filter = "(objectClass=pKICertificateTemplate)"
      $searcher.PageSize = 200
      foreach ($p in @("cn", "displayName", "msPKI-Minimal-Key-Size", "pKIExtendedKeyUsage", "msPKI-Certificate-Application-Policy",
          "msPKI-Template-Schema-Version", "msPKI-RA-Application-Policies", "pKIDefaultCSPs", "msPKI-Certificate-Name-Flag",
          "msPKI-Enrollment-Flag")) { [void]$searcher.PropertiesToLoad.Add($p) }
      foreach ($res in $searcher.FindAll()) {
        $pr = $res.Properties
        $cn = [string]($pr["cn"] | Select-Object -First 1)
        if ($published.Count -gt 0 -and -not $published.ContainsKey($cn)) { continue }
        $minKey = [int]($pr["mspki-minimal-key-size"] | Select-Object -First 1)
        $schema = [int]($pr["mspki-template-schema-version"] | Select-Object -First 1)
        $ekus = @($pr["pkiextendedkeyusage"]) + @($pr["mspki-certificate-application-policy"]) | Where-Object { $_ } | Select-Object -Unique
        $raPol = [string]($pr["mspki-ra-application-policies"] | Select-Object -First 1)
        $hash = $null; $keyAlg = $null
        if ($raPol -match 'msPKI-Hash-Algorithm`PZPWSTR`(\w+)') { $hash = $Matches[1] }
        if ($raPol -match 'msPKI-Asymmetric-Algorithm`PZPWSTR`(\w+)') { $keyAlg = $Matches[1] }
        $csps = @($pr["pkidefaultcsps"]) | ForEach-Object { ($_ -split ",", 2)[-1] }
        $codeSigning = $ekus -contains "1.3.6.1.5.5.7.3.3"
        $tplAlgs = @("ADCS-template")
        if ($keyAlg -match "^ECDSA_P(256|384|521)$") { $tplAlgs += "P-$($Matches[1])" }
        elseif ($minKey -gt 0) { $tplAlgs += "RSA-$minKey" }
        if ($hash) { $tplAlgs += ($hash.ToUpper() -replace "^SHA(\d)", 'SHA-$1') -replace "^SHA-1$", "SHA1" }
        if ($schema -lt 2) { $tplAlgs += "CSP_legacy" }
        $tplEv = @{
          template         = $cn
          display_name     = [string]($pr["displayname"] | Select-Object -First 1)
          schema_version   = $schema
          min_key_size     = $minKey
          key_algorithm    = $(if ($keyAlg) { $keyAlg } else { "RSA" })
          hash_algorithm   = $hash
          eku              = @($ekus)
          providers        = @($csps)
          code_signing     = $codeSigning
          published        = ($published.Count -gt 0)
          cert_role        = "adcs_template"
        }
        if ($codeSigning) { $tplEv.signing_kind = "code_signing" }
        Add-Finding -Surface "cert" -Algorithms $tplAlgs -Key ("adcs-template-" + $cn) -Evidence $tplEv -Confidence 0.9
      }
    }
  } catch {}
  # Published templates registry hints (provider + hash OID)
  $tplReg = "HKLM:\SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0\CertDllCreateCertificateChainEngine\Config"
  if (Test-Path $tplReg) {
    Add-Finding -Surface "cert" -Algorithms @("ADCS", "template-registry") -Key "adcs-template-registry" -Evidence @{
      path = $tplReg
      note = "PKI template/engine config hive present"
    }
  }
  # Enterprise CAs published in AD (if domain-joined)
  try {
    $enroll = Get-ChildItem "Cert:\LocalMachine\CA" -ErrorAction SilentlyContinue
    foreach ($c in $enroll) {
      $algs = @("ADCS-enrollment-CA")
      if ($c.SignatureAlgorithm) { $algs += $c.SignatureAlgorithm.FriendlyName }
      $caSans = Get-CertSans -Cert $c
      $caEv = @{
        subject    = $c.Subject
        issuer     = $c.Issuer
        thumbprint = $c.Thumbprint
        not_before = $c.NotBefore.ToUniversalTime().ToString("o")
        not_after  = $c.NotAfter.ToUniversalTime().ToString("o")
      }
      if ($caSans) { $caEv.san = $caSans }
      Add-Finding -Surface "cert" -Algorithms $algs -Key ("ca-" + $c.Thumbprint) -Evidence $caEv
    }
  } catch {}
} catch {
  Add-Finding -Surface "cert" -Algorithms @("adcs_probe_error") -Evidence @{ error = $_.Exception.Message }
}

# --- VPN / RRAS ---
try {
  $rras = Get-Service -Name RemoteAccess -ErrorAction SilentlyContinue
  if ($rras) {
    Add-Finding -Surface "config" -Algorithms @("RRAS", "Windows-VPN", "$($rras.Status)") -Key "rras" -Evidence @{
      status = "$($rras.Status)"
      note = "Inventory VPN auth (EAP/IKEv2) and machine certs; prefer TLS 1.2+ / modern IKEv2 groups"
    }
  }
  Get-VpnConnection -ErrorAction SilentlyContinue | ForEach-Object {
    Add-Finding -Surface "config" -Algorithms @("VPN-profile", $_.TunnelType, $_.AuthenticationMethod) -Key ("vpn-" + $_.Name) -Evidence @{
      name = $_.Name
      server = $_.ServerAddress
      tunnel = "$($_.TunnelType)"
      auth = "$($_.AuthenticationMethod)"
      encryption = "$($_.EncryptionLevel)"
      split_tunneling = "$($_.SplitTunneling)"
    }
    if ("$($_.TunnelType)" -match 'Ikev2|Automatic') {
      $ike = Get-IpsecPolicyTokens -Policy $_.IPsecCustomPolicy
      Add-Finding -Surface "ike" -Algorithms (@("IKE", "Windows-VPN-client") + $ike.tokens) -Key ("ike-vpn-" + $_.Name) -Evidence @{
        name = $_.Name
        custom_policy = $ike.custom
        policy = $ike.policy
      }
    }
  }
  if (Get-Command Get-VpnServerConfiguration -ErrorAction SilentlyContinue) {
    try {
      $srv = Get-VpnServerConfiguration -ErrorAction Stop
      $pol = if ($srv.CustomPolicy) { $srv } else { $null }
      $ike = Get-IpsecPolicyTokens -Policy $pol
      Add-Finding -Surface "ike" -Algorithms (@("IKE", "RRAS-IKEv2") + $ike.tokens) -Key "ike-rras-server" -Evidence @{
        custom_policy = $ike.custom
        policy = $ike.policy
      }
    } catch {}
  }
  if (Get-Command Get-RemoteAccessConfiguration -ErrorAction SilentlyContinue) {
  } elseif (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\rasman") {
    Add-Finding -Surface "config" -Algorithms @("RRAS", "rasman-registry") -Key "rras-rasman" -Evidence @{
      path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\rasman"
      note = "RRAS/RAS configuration hive present"
    }
  }
} catch {}

# --- WireGuard for Windows tunnels (configs are DPAPI-encrypted: PSK status unknown, never decrypted) ---
try {
  $wgDir = Join-Path $env:ProgramFiles "WireGuard\Data\Configurations"
  if (Test-Path $wgDir) {
    Get-ChildItem -Path $wgDir -Filter "*.dpapi" -File -ErrorAction SilentlyContinue | Select-Object -First 50 | ForEach-Object {
      Add-Finding -Surface "config" -Algorithms @("WireGuard", "X25519", "PresharedKey_unknown") -Key ("wireguard-" + $_.Name) -Evidence @{
        path       = $_.FullName
        tunnel     = ($_.Name -replace '\.conf\.dpapi$', '')
        encrypted  = "dpapi"
        psk_status = "unknown"
        note       = "WireGuard for Windows stores tunnels DPAPI-encrypted; verify PresharedKey per peer in the WireGuard UI"
      }
    }
  }
} catch {}

# --- Firewall / security products (installed) ---
$productPatterns = @(
  @{ Name = "Cisco AnyConnect|Cisco Secure Client"; Tag = "cisco_vpn_client" },
  @{ Name = "Sophos"; Tag = "sophos" },
  @{ Name = "Acronis"; Tag = "acronis" },
  @{ Name = "Ubiquiti|UniFi"; Tag = "unifi" },
  @{ Name = "Fortinet|FortiClient"; Tag = "fortinet" },
  @{ Name = "Palo Alto|GlobalProtect"; Tag = "palo_alto" },
  @{ Name = "Check Point"; Tag = "checkpoint" },
  @{ Name = "WireGuard"; Tag = "wireguard" },
  @{ Name = "OpenVPN"; Tag = "openvpn" },
  @{ Name = "Windows Defender Firewall|Microsoft Defender"; Tag = "windows_firewall" }
)
try {
  $apps = @()
  $apps += Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorAction SilentlyContinue
  $apps += Get-ItemProperty HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorAction SilentlyContinue
  foreach ($app in $apps) {
    if (-not $app.DisplayName) { continue }
    foreach ($pat in $productPatterns) {
      if ($app.DisplayName -match $pat.Name) {
        $algs = @("installed_security_product", $pat.Tag, $app.DisplayName)
        if ($app.DisplayVersion) { $algs += ("version:" + $app.DisplayVersion) }
        Add-Finding -Surface "vendor" -Algorithms $algs -Key ("app-" + $app.DisplayName) -Evidence @{
          display_name = $app.DisplayName
          version = $app.DisplayVersion
          publisher = $app.Publisher
          vendor = $pat.Tag
        }
      }
    }
  }
} catch {}

# Windows Firewall profiles (presence only)
try {
  if (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue) {
    Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object {
      Add-Finding -Surface "config" -Algorithms @("WindowsFirewall", $_.Name, ("enabled=" + $_.Enabled)) -Key ("wf-" + $_.Name) -Evidence @{
        profile = $_.Name
        enabled = "$($_.Enabled)"
      }
    }
  }
} catch {}

# --- Wi-Fi / 802.1X ---
try {
  $wlan = & netsh wlan show profiles 2>$null | Out-String
  if ($wlan -match "All User Profile|User Profile") {
    $names = @(
      [regex]::Matches($wlan, ":\s*(.+)$", "Multiline") | ForEach-Object { $_.Groups[1].Value.Trim() } | Where-Object { $_ -and $_ -notmatch "profiles on interface" }
    )
    foreach ($n in @($names | Select-Object -Unique)) {
      if ($n -match "profiles|Interface|applied") { continue }
      # Never use key=clear — PSKs must not enter evidence / reports
      $detail = & netsh wlan show profile name="$n" 2>$null | Out-String
      $algs = @("WiFi", "WLAN-profile")
      # Parse Authentication lines only — avoid SSID/profile name false positives
      # Force array so a single match is not enumerated as characters
      $authLines = @(
        [regex]::Matches($detail, "(?im)^\s*Authentication\s*:\s*(.+)$") | ForEach-Object { $_.Groups[1].Value }
      )
      $authBlob = ($authLines -join " ")
      if (-not $authBlob) { $authBlob = "" }
      if ($authBlob -match "(?i)WPA3") { $algs += "WPA3" }
      if ($authBlob -match "(?i)WPA2") { $algs += "WPA2" }
      # Bare WPA / WPA-Personal still enabled (including mixed with WPA2) → weak marker
      $hasBareWpa = $false
      foreach ($a in $authLines) {
        if ($a -match "(?i)\bWPA\b" -and $a -notmatch "(?i)WPA2|WPA3") { $hasBareWpa = $true }
      }
      if ($hasBareWpa) {
        $algs += "wpa1"
        $algs += "wpa-"
      }
      if ($detail -match "(?i)WEP") { $algs += "WEP" }
      if ($detail -match "(?i)TKIP") { $algs += "TKIP" }
      if ($detail -match "(?i)AES|CCMP") { $algs += "AES-CCMP" }
      if ($detail -match "(?i)GCMP") { $algs += "GCMP" }
      $cipherLine = ([regex]::Match($detail, "(?im)^\s*Cipher\s*:\s*(.+)$")).Groups[1].Value.Trim()
      if ($cipherLine) { $algs += ("cipher:" + $cipherLine) }
      $secType = ([regex]::Match($detail, "(?im)^\s*Security\s*:\s*(.+)$")).Groups[1].Value.Trim()
      if ($secType) { $algs += ("security:" + $secType) }
      if ($detail -match "(?i)802\.1[xX]|EAP") { $algs += "802.1X" }
      if ($detail -match "(?i)EAP-TLS") { $algs += "EAP-TLS" }
      if ($detail -match "(?i)PEAP") { $algs += "PEAP" }
      if ($detail -match "(?i)EAP-MD5") { $algs += "EAP-MD5" }
      if ($detail -match "(?i)LEAP") { $algs += "EAP-LEAP" }
      # Redact any accidental key material and keep a short auth-mode summary only
      $safe = [regex]::Replace($detail, "(?im)(Key Content|Key Material|Shared Key)\s*:\s*.+$", '$1 : [REDACTED]')
      $excerpt = ($safe -split "`r?`n" | Where-Object {
          $_ -match "(?i)Authentication|Cipher|Security|802\.1X|EAP|Connection mode|Network type|SSID"
        } | Select-Object -First 20) -join "`n"
      if (-not $excerpt) { $excerpt = $safe.Substring(0, [Math]::Min(400, $safe.Length)) }
      Add-Finding -Surface "config" -Algorithms $algs -Key ("wlan-" + $n) -Evidence @{
        profile = $n
        excerpt = $excerpt
      }
    }
  }
} catch {
  Add-Finding -Surface "config" -Algorithms @("wifi_probe_error") -Evidence @{ error = $_.Exception.Message }
}

# NPS / 802.1X server role + EAP types (registry when readable)
try {
  $nps = Get-Service -Name @("IAS", "NPS") -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($nps) {
    Add-Finding -Surface "config" -Algorithms @("NPS", "802.1X-RADIUS", "$($nps.Status)") -Key "nps" -Evidence @{
      service = $nps.Name
      status = "$($nps.Status)"
      note = "Inventory RADIUS EAP methods (prefer EAP-TLS); align server/client certs to CNSA floors"
    }
    $npsPolicyRoots = @(
      "HKLM:\SYSTEM\CurrentControlSet\Services\IAS\Parameters\RadiusProfiles",
      "HKLM:\SOFTWARE\Microsoft\NPS\Parameters"
    )
    foreach ($np in $npsPolicyRoots) {
      if (-not (Test-Path $np)) { continue }
      $blob = ""
      try {
        $raw = Get-ChildItem $np -Recurse -ErrorAction SilentlyContinue | ForEach-Object { $_.Name } | Out-String
        if ($raw.Length -gt 2500) { $blob = $raw.Substring(0, 2500) } else { $blob = $raw }
      } catch {}
      $eapAlgs = @("NPS", "RADIUS-EAP")
      if ($blob -match "(?i)EAP-TLS") { $eapAlgs += "EAP-TLS" }
      if ($blob -match "(?i)PEAP") { $eapAlgs += "PEAP" }
      if ($blob -match "(?i)EAP-MSCHAP") { $eapAlgs += "EAP-MSCHAPv2" }
      if ($blob -match "(?i)EAP-MD5") { $eapAlgs += "EAP-MD5" }
      if ($blob -match "(?i)EAP-LEAP|LEAP") { $eapAlgs += "EAP-LEAP" }
      Add-Finding -Surface "config" -Algorithms $eapAlgs -Key ("nps-eap-" + ($np -replace "\\|:", "-")) -Evidence @{
        registry_path = $np
        note = "NPS/RADIUS policy subtree — EAP method hints from key names"
      }
    }
  }
} catch {}

# --- Backup products ---
$backupPatterns = @(
  @{ Name = "Acronis"; Tag = "acronis" },
  @{ Name = "Veeam"; Tag = "veeam" },
  @{ Name = "Veritas|Backup Exec|NetBackup"; Tag = "veritas" },
  @{ Name = "Commvault"; Tag = "commvault" },
  @{ Name = "Rubrik"; Tag = "rubrik" },
  @{ Name = "Windows Server Backup"; Tag = "windows_server_backup" }
)
try {
  $apps2 = @()
  $apps2 += Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorAction SilentlyContinue
  $apps2 += Get-ItemProperty HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorAction SilentlyContinue
  foreach ($app in $apps2) {
    if (-not $app.DisplayName) { continue }
    foreach ($pat in $backupPatterns) {
      if ($app.DisplayName -match $pat.Name) {
        $algs = @("backup_product", $pat.Tag, $app.DisplayName)
        if ($app.DisplayVersion) {
          $algs += ("sku_version:" + $app.DisplayVersion)
        }
        if ($pat.Tag -eq "acronis") { $algs += "AES-256_at_rest_check_required" }
        Add-Finding -Surface "vendor" -Algorithms $algs -Key ("backup-" + $app.DisplayName) -Evidence @{
          display_name = $app.DisplayName
          version      = $app.DisplayVersion
          sku          = $pat.Tag
          vendor       = $pat.Tag
          publisher    = $app.Publisher
          note         = "Verify backup encryption (AES-256), transit TLS, and vendor PQC roadmap"
        }
      }
    }
  }
} catch {}

# Schannel cipher suites (enterprise pass mirrors host collector depth)
$schannelSuiteRoots = @(
  "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers",
  "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Hashes"
)
foreach ($suiteRoot in $schannelSuiteRoots) {
  if (-not (Test-Path $suiteRoot)) { continue }
  Get-ChildItem $suiteRoot -ErrorAction SilentlyContinue | ForEach-Object {
    $name = $_.PSChildName
    $enabled = $null
    try { $enabled = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Enabled } catch {}
    $algs = @("Schannel-cipher-suite", $name)
    if ($null -ne $enabled) {
      if ($enabled -eq 0) { $algs += "disabled" } else { $algs += "enabled" }
    }
    Add-Finding -Surface "config" -Algorithms $algs -Key ("ent-schannel-" + $name) -Evidence @{
      registry_path = $_.PSPath
      suite_name    = $name
      enabled       = $enabled
    }
  }
}

# BitLocker / TPM (encryption posture)
try {
  if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
    Get-BitLockerVolume -ErrorAction SilentlyContinue | ForEach-Object {
      Add-Finding -Surface "config" -Algorithms @("BitLocker", "$($_.VolumeStatus)") -Key ("bl-" + $_.MountPoint) -Evidence @{
        mount_point       = $_.MountPoint
        encryption_method = "$($_.EncryptionMethod)"
      }
    }
  }
  if (Get-Command Get-Tpm -ErrorAction SilentlyContinue) {
    $tpm = Get-Tpm -ErrorAction SilentlyContinue
    if ($tpm) {
      Add-Finding -Surface "config" -Algorithms @("TPM") -Key "tpm-enterprise" -Evidence @{
        tpm_present = "$($tpm.TpmPresent)"
        tpm_ready   = "$($tpm.TpmReady)"
      }
    }
  }
} catch {}

# OpenSSH server config
$sshdConfig = Join-Path $env:ProgramData "ssh\sshd_config"
if (Test-Path $sshdConfig) {
  $cfg = Get-Content $sshdConfig -Raw -ErrorAction SilentlyContinue
  foreach ($directive in @("Ciphers", "KexAlgorithms", "MACs", "HostKeyAlgorithms")) {
    if ($cfg -match "(?im)^\s*$directive\s+(.+)$") {
      $val = $Matches[1].Trim()
      Add-Finding -Surface "ssh" -Algorithms (@($directive) + ($val -split "\s*,\s*")) -Key ("ent-sshd-" + $directive) -Evidence @{
        path = $sshdConfig
        directive = $directive
        value = $val
      }
    }
  }
}

# OpenSSH capability (ssh -V writes to stderr — capture as string, not ErrorRecord)
try {
  $sshVer = cmd /c "ssh -V 2>&1" | Out-String
  $sshVer = ($sshVer -replace "\r?\n", " ").Trim()
  # Strip PowerShell error-record noise if present
  if ($sshVer -match "OpenSSH_[^\s,]+") { $sshVer = $Matches[0] }
  if ($sshVer -and $sshVer -notmatch "ErrorRecord|NativeCommandError") {
    $algs = @("OpenSSH")
    if ($sshVer -match "OpenSSH_([0-9]+)\.([0-9]+)") {
      $algs += $Matches[0]
      $maj = [int]$Matches[1]
      if ($maj -ge 10) { $algs += "openssh_10_plus_pq_kex_possible" }
      else { $algs += "openssh_pre_10"; $algs += "upgrade_for_pq_kex" }
    } else {
      $algs += "openssh_version_unknown"
    }
    Add-Finding -Surface "ssh" -Algorithms $algs -Key "ssh-client-version" -Evidence @{ version_string = $sshVer }
  }
} catch {}

$dir = Split-Path -Parent $OutputPath
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
$full = [System.IO.Path]::GetFullPath($OutputPath)
$utf8NoBom = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllLines($full, $lines.ToArray(), $utf8NoBom)
Write-Output "Wrote $($lines.Count) findings to $full"
