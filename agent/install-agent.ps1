<#
  mc-web Windows agent installer (Run as Administrator).
  Uses only built-in .NET Framework csc.exe + PowerShell. No downloads, no inbound ports.

  Example:
    powershell -ExecutionPolicy Bypass -File .\install-agent.ps1 `
      -ServerUrl wss://cons.docentnecod.ru:9443/agent/ws `
      -AgentId pc -CertPfx C:\Temp\agent-win.p12 -CertPass 'secret'

  Uninstall:
    sc.exe stop mc-web-agent; sc.exe delete mc-web-agent
#>
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory=$true)][string]$ServerUrl,
    [string]$AgentId = "",
    [Parameter(Mandatory=$true)][string]$CertPfx,
    [Parameter(Mandatory=$true)][string]$CertPass,
    [string]$Dir = "C:\ProgramData\mc-web"
)

$ErrorActionPreference = 'Stop'
if (-not $AgentId) { $AgentId = $env:COMPUTERNAME.ToLowerInvariant() }
$src = Split-Path -Parent $MyInvocation.MyCommand.Path

New-Item -ItemType Directory -Force -Path $Dir | Out-Null
$conf = Join-Path $Dir 'agent.conf'
$exe  = Join-Path $Dir 'McWebAgent.exe'
$log  = Join-Path $Dir 'agent.log'

# 1) Import agent client certificate into LocalMachine\My
$pfx = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
    (Resolve-Path $CertPfx).Path, $CertPass,
    [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::MachineKeySet -bor
    [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet
)
if ($pfx.Subject -notlike '*mc-web-agent*') {
    throw "Certificate subject must contain 'mc-web-agent', got: $($pfx.Subject)"
}
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My','LocalMachine')
$store.Open('ReadWrite')
$store.Add($pfx)
$store.Close()
$thumb = $pfx.Thumbprint.ToUpperInvariant()
Write-Host "Certificate installed: $($pfx.Subject) / $thumb"

# 2) Write config
@"
url=$ServerUrl
agent_id=$AgentId
thumbprint=$thumb
log=$log
"@ | Set-Content -Path $conf -Encoding ASCII

# 3) Compile agent with built-in .NET csc.exe
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
if (-not (Test-Path $csc)) { throw "csc.exe not found (.NET Framework 4.5+ required)" }
$webExt = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\System.Web.Extensions.dll'
if (-not (Test-Path $webExt)) { $webExt = 'System.Web.Extensions.dll' }
& $csc /nologo /optimize+ /target:exe /out:"$exe" /r:"$webExt" (Join-Path $src 'McWebAgent.cs')
if ($LASTEXITCODE -ne 0) { throw "Compilation failed" }
Write-Host "Compiled: $exe"

# 4) Install as Windows Service with auto-restart
$existing = Get-Service -Name 'mc-web-agent' -ErrorAction SilentlyContinue
if ($existing) {
    sc.exe stop mc-web-agent | Out-Null
    sc.exe delete mc-web-agent | Out-Null
    Start-Sleep -Seconds 2
}
sc.exe create mc-web-agent binPath= "`"$exe`" `"$conf`"" start= auto DisplayName= "mc-web reverse console agent" | Out-Null
sc.exe description mc-web-agent "Outbound mTLS WSS console agent for mc-web"
sc.exe failure mc-web-agent reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null

Start-Service mc-web-agent
Start-Sleep -Seconds 2
Get-Service mc-web-agent | Format-Table Name,Status,StartType -AutoSize
Write-Host "Log: $log"
Write-Host "Done. The agent reconnects automatically when internet returns."
