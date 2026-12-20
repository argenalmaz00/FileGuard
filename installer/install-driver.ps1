# FileGuardFilter MiniFilter driver installation / removal.
#
# Usage (elevated):
#   install-driver.ps1 -SysPath <FileGuardFilter.sys> [-CertPath <FileGuardFilter.cer>] [-Startup demand|system]
#   install-driver.ps1 -Uninstall [-RemoveCert -CertPath <FileGuardFilter.cer>]
#
# The driver is registered with the same registry layout as FileGuardFilter.inf:
#   HKLM\SYSTEM\CurrentControlSet\Services\FileGuardFilter
#     Group = "FSFilter Activity Monitor", Type = 2 (file system driver)
#     Instances\FileGuard Instance : Altitude = 370030, Flags = 0
#     Instances : DefaultInstance = "FileGuard Instance"
param(
    [string]$SysPath,
    [string]$CertPath,
    [ValidateSet('demand', 'system')]
    [string]$Startup = 'demand',
    [switch]$Uninstall,
    [switch]$RemoveCert
)

$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'install-driver.ps1 requires administrator rights.'
}

$svcName = 'FileGuardFilter'
$altitude = '370030'
$instance = 'FileGuard Instance'
$targetDir = Join-Path $env:SystemRoot 'System32\drivers'
$targetSys = Join-Path $targetDir 'FileGuardFilter.sys'
$regBase = "HKLM:\SYSTEM\CurrentControlSet\Services\$svcName"

function Remove-FgCert([string]$cer) {
    if (-not $cer -or -not (Test-Path -LiteralPath $cer)) { return }
    foreach ($store in 'TrustedPublisher', 'Root') {
        & certutil.exe -delstore $store (Split-Path $cer -Leaf) 2>$null | Out-Null
        # certutil -delstore accepts a thumbprint or CN as well; use the thumbprint for certainty.
        try {
            $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($cer)
            & certutil.exe -delstore $store $c.Thumbprint 2>$null | Out-Null
        } catch { }
    }
}

function Add-FgCert([string]$cer) {
    if (-not $cer) { return }
    if (-not (Test-Path -LiteralPath $cer)) { throw "Certificate file not found: $cer" }
    foreach ($store in 'TrustedPublisher', 'Root') {
        & certutil.exe -addstore -f $store $cer | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "certutil -addstore $store failed with exit code $LASTEXITCODE" }
    }
}

if ($Uninstall) {
    & sc.exe stop $svcName 2>$null | Out-Null
    & fltmc.exe unload $svcName 2>$null | Out-Null
    Start-Sleep -Milliseconds 1200
    & sc.exe delete $svcName 2>$null | Out-Null
    Start-Sleep -Milliseconds 500
    if (Test-Path -LiteralPath $targetSys) {
        Remove-Item -LiteralPath $targetSys -Force -ErrorAction SilentlyContinue
    }
    if ($RemoveCert -and $CertPath) { Remove-FgCert $CertPath }
    Write-Output 'FileGuardFilter driver removed.'
    exit 0
}

if (-not $SysPath) { throw '-SysPath is required.' }
if (-not (Test-Path -LiteralPath $SysPath)) { throw "Driver binary not found: $SysPath" }

$sig = Get-AuthenticodeSignature -LiteralPath $SysPath
if ($sig.SignerCertificate) {
    Write-Output ("Driver signer: " + $sig.SignerCertificate.Subject + " (" + $sig.SignerCertificate.Thumbprint + ")")
}

# Stop any previous instance (service first is handled by the caller in the MSI/Inno script).
& sc.exe stop $svcName 2>$null | Out-Null
& fltmc.exe unload $svcName 2>$null | Out-Null
Start-Sleep -Milliseconds 1000
& sc.exe delete $svcName 2>$null | Out-Null
Start-Sleep -Milliseconds 500

if ($CertPath) { Add-FgCert $CertPath }

New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
Copy-Item -LiteralPath $SysPath -Destination $targetSys -Force

$binPath = "\??\$targetSys"
& sc.exe create $svcName type= filesys start= $Startup error= normal group= 'FSFilter Activity Monitor' binPath= $binPath DisplayName= 'FileGuard Filter Driver' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc create $svcName failed ($LASTEXITCODE)" }

New-Item -Path "$regBase\Instances\$instance" -Force | Out-Null
Set-ItemProperty -Path $regBase -Name 'Group' -Value 'FSFilter Activity Monitor'
Set-ItemProperty -Path "$regBase\Instances" -Name 'DefaultInstance' -Value $instance
Set-ItemProperty -Path "$regBase\Instances\$instance" -Name 'Altitude' -Value $altitude
Set-ItemProperty -Path "$regBase\Instances\$instance" -Name 'Flags' -Value 0 -Type DWord

& sc.exe start $svcName | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc start $svcName failed ($LASTEXITCODE)" }
Start-Sleep -Milliseconds 1200
$q = (& sc.exe query $svcName | Out-String)
if ($q -notmatch 'RUNNING') { throw "Driver service is not RUNNING:`n$q" }
Write-Output 'FileGuardFilter driver installed and running.'
