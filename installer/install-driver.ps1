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
#
# Maintenance marker: %ProgramData%\FileGuard\maintenance.flag pauses the
# service watchdog while the driver service is replaced. If this script
# creates the marker itself (no installer prepare running), it removes it
# again on success so the watchdog resumes. In the normal installer flow the
# marker already exists (created by install-service.ps1 -Action prepare) and
# is left for the newly started service to clear.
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
$dataDir = Join-Path $env:ProgramData 'FileGuard'
$markerPath = Join-Path $dataDir 'maintenance.flag'
$permissiveSddl = 'D:(A;;GA;;;SY)(A;;GA;;;BA)'
$hardenedSddl = 'D:(A;;GA;;;SY)(A;;CCLCSWRPLOCRRCWD;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)'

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

function Test-FgDriverServiceExists {
    $q = & sc.exe query $svcName 2>$null | Out-String
    return ($LASTEXITCODE -eq 0)
}

function Test-FgDriverLoaded {
    $q = & fltmc.exe filters 2>$null | Out-String
    if ($LASTEXITCODE -ne 0) { return $false }
    return ($q -match '(?im)^\s*FileGuardFilter\b')
}

function Write-FgMaintenanceMarker {
    if (-not (Test-Path -LiteralPath $dataDir)) {
        New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($markerPath, (Get-Date).ToString('o'), (New-Object System.Text.UTF8Encoding($false)))
}

# Resets the hardened driver service DACL to SYSTEM+Administrators full,
# stops/unloads the filter, deletes the service and waits until it is
# unregistered and no longer loaded.
function Remove-FgDriverService {
    if (Test-FgDriverServiceExists) {
        # Administrators keep only WRITE_DAC in the hardened DACL, which is
        # sufficient for sc sdset to restore full access before delete.
        & sc.exe sdset $svcName $permissiveSddl 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1060 -and $LASTEXITCODE -ne 1072) {
            throw "sc sdset $svcName failed ($LASTEXITCODE)"
        }
        & sc.exe stop $svcName 2>$null | Out-Null
    }
    & fltmc.exe unload $svcName 2>$null | Out-Null
    Start-Sleep -Milliseconds 1200
    if (Test-FgDriverServiceExists) {
        & sc.exe delete $svcName 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1060 -and $LASTEXITCODE -ne 1072) {
            throw "sc delete $svcName failed ($LASTEXITCODE)"
        }
    }
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        $exists = Test-FgDriverServiceExists
        $loaded = Test-FgDriverLoaded
        if (-not $exists -and -not $loaded) { break }
        if ($exists) {
            & sc.exe stop $svcName 2>$null | Out-Null
            & sc.exe delete $svcName 2>$null | Out-Null
        }
        if ($loaded) {
            & fltmc.exe unload $svcName 2>$null | Out-Null
        }
        Start-Sleep -Milliseconds 300
    }
    if (Test-FgDriverLoaded) {
        throw "FileGuardFilter is still loaded; retry after the driver is released."
    }
    Start-Sleep -Milliseconds 300
}

if ($Uninstall) {
    $markerExisted = Test-Path -LiteralPath $markerPath
    if (-not $markerExisted) { Write-FgMaintenanceMarker }
    Remove-FgDriverService
    if (Test-Path -LiteralPath $targetSys) {
        Remove-Item -LiteralPath $targetSys -Force -ErrorAction SilentlyContinue
    }
    if ($RemoveCert -and $CertPath) { Remove-FgCert $CertPath }
    if (-not $markerExisted -and (Test-Path -LiteralPath $markerPath)) {
        Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
    }
    Write-Output 'FileGuardFilter driver removed.'
    exit 0
}

if (-not $SysPath) { throw '-SysPath is required.' }
if (-not (Test-Path -LiteralPath $SysPath)) { throw "Driver binary not found: $SysPath" }

$sig = Get-AuthenticodeSignature -LiteralPath $SysPath
if ($sig.SignerCertificate) {
    Write-Output ("Driver signer: " + $sig.SignerCertificate.Subject + " (" + $sig.SignerCertificate.Thumbprint + ")")
}

$markerExisted = Test-Path -LiteralPath $markerPath
if (-not $markerExisted) { Write-FgMaintenanceMarker }

# Stop any previous instance (the service watchdog is paused by the marker;
# service prepare already stopped FileGuardService before calling us).
Remove-FgDriverService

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

# Harden the driver service object BEFORE starting it. Administrators keep
# query/start/interrogate/WRITE_DAC, so the service can always re-harden it
# and maintenance can restore the DACL via sc sdset.
& sc.exe sdset $svcName $hardenedSddl 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc sdset $svcName failed ($LASTEXITCODE)" }

& sc.exe start $svcName | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc start $svcName failed ($LASTEXITCODE)" }
$deadline = (Get-Date).AddSeconds(10)
$running = $false
while ((Get-Date) -lt $deadline) {
    $q = (& sc.exe query $svcName | Out-String)
    if ($q -match 'RUNNING') { $running = $true; break }
    Start-Sleep -Milliseconds 250
}
if (-not $running) {
    $q = (& sc.exe query $svcName | Out-String)
    throw "Driver service is not RUNNING:`n$q"
}
if (-not $markerExisted -and (Test-Path -LiteralPath $markerPath)) {
    Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
}
Write-Output 'FileGuardFilter driver installed and running.'
