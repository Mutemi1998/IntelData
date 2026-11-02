{% autoescape off %}# IntelData - Wazuh agent installer for Windows, tenant group "{{ group }}".
# Single-use: this command stops working after one enrollment or after 1 hour.
& {
$ErrorActionPreference = 'Stop'
$Manager     = '{{ manager }}'
$Version     = '{{ version }}'
$RegisterUrl = '{{ register_url }}'
$Token       = '{{ token }}'
$PlatformHost = '{{ platform_host }}'
$CertSha256  = '{{ cert_sha256 }}'
$Name = if ($env:WAZUH_AGENT_NAME) { $env:WAZUH_AGENT_NAME } else { $env:COMPUTERNAME }

function Say($m) { Write-Host "[IntelData] $m" -ForegroundColor Green }
function Die($m) { throw "[IntelData] $m" }

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Die 'Run this in PowerShell opened as Administrator.'
}

# TLS 1.2. Our server is checked against its pinned certificate; every other
# site (packages.wazuh.com) must pass normal certificate validation.
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
[Net.ServicePointManager]::ServerCertificateValidationCallback = {
  param($s, $c, $ch, $e)
  if ($CertSha256 -and $s -is [Net.HttpWebRequest] -and $s.RequestUri.Host -eq $PlatformHost) {
    $h = [Security.Cryptography.SHA256]::Create().ComputeHash($c.GetRawCertData())
    return ((-join ($h | ForEach-Object { $_.ToString('x2') })) -eq $CertSha256)
  }
  return ($e -eq [Net.Security.SslPolicyErrors]::None)
}.GetNewClosure()

$Dir = if (${env:ProgramFiles(x86)}) { "${env:ProgramFiles(x86)}\ossec-agent" } else { "$env:ProgramFiles\ossec-agent" }

if (Get-Service WazuhSvc -ErrorAction SilentlyContinue) {
  Say 'An existing Wazuh agent was found; its key will be replaced.'
  Stop-Service WazuhSvc -Force -ErrorAction SilentlyContinue
}

# A different agent version keeps an ossec.conf the new one may not accept,
# and the MSI refuses downgrades, so uninstall it first.
$old = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                       'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
       Where-Object { $_.DisplayName -like 'Wazuh Agent*' } | Select-Object -First 1
if ($old -and $old.DisplayVersion -notlike "$Version*") {
  Say "Replacing existing Wazuh agent $($old.DisplayVersion) with $Version..."
  Stop-Service WazuhSvc -Force -ErrorAction SilentlyContinue
  $u = Start-Process msiexec.exe -ArgumentList "/x $($old.PSChildName) /q" -Wait -PassThru
  if ($u.ExitCode -ne 0 -and $u.ExitCode -ne 3010) { Die "Could not remove the old agent (exit code $($u.ExitCode))." }
  Remove-Item $Dir -Recurse -Force -ErrorAction SilentlyContinue
}

Say "Downloading Wazuh agent $Version..."
$msi = Join-Path $env:TEMP "wazuh-agent-$Version-1.msi"
(New-Object Net.WebClient).DownloadFile("https://packages.wazuh.com/4.x/windows/wazuh-agent-$Version-1.msi", $msi)
$sig = Get-AuthenticodeSignature $msi
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Wazuh') {
  Remove-Item $msi -Force -ErrorAction SilentlyContinue
  Die 'The downloaded installer is not signed by Wazuh; aborting.'
}

Say "Installing (manager $Manager)..."
$p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=$Manager" -Wait -PassThru
Remove-Item $msi -Force -ErrorAction SilentlyContinue
if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { Die "Installer failed with exit code $($p.ExitCode)." }

# Point at the manager and turn off self-enrollment: the key comes from IntelData.
$conf = Join-Path $Dir 'ossec.conf'
$xml = [IO.File]::ReadAllText($conf)
$xml = [regex]::Replace($xml, '<address>.*?</address>', "<address>$Manager</address>")
$xml = [regex]::Replace($xml, '(?s)(<enrollment>.*?<enabled>)[^<]*(</enabled>)', '${1}no${2}')
[IO.File]::WriteAllText($conf, $xml)

Say "Registering '$Name' with IntelData..."
$w = New-Object Net.WebClient
$w.Headers['X-Enroll-Token'] = $Token
$form = New-Object Collections.Specialized.NameValueCollection
$form.Add('name', $Name)
try {
  $key = [Text.Encoding]::ASCII.GetString($w.UploadValues($RegisterUrl, 'POST', $form)).Trim()
} catch [Net.WebException] {
  $msg = 'The command may be used or expired; generate a new one.'
  if ($_.Exception.Response) {
    $msg = (New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())).ReadToEnd()
  }
  Die "Registration failed. $msg"
}

try { $bytes = [Convert]::FromBase64String($key) } catch { Die 'The platform returned an invalid key.' }
[IO.File]::WriteAllBytes((Join-Path $Dir 'client.keys'), $bytes)

Set-Service WazuhSvc -StartupType Automatic
Restart-Service WazuhSvc -Force
$agent = ([Text.Encoding]::ASCII.GetString($bytes) -split ' ')[1]
Say "Done. Agent '$agent' should show as Active in IntelData within a minute."
}
{% endautoescape %}
