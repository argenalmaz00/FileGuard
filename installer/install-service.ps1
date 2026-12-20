# FileGuardService registration (Windows service, LocalSystem, auto-start).
#
# Usage (elevated):
#   install-service.ps1 -Action prepare                 (stop console instance + old service)
#   install-service.ps1 -Action install -ServiceExe <fileguard-service.exe>
#   install-service.ps1 -Action uninstall
param(
    [ValidateSet('prepare', 'install', 'uninstall')]
    [string]$Action = 'install',
    [string]$ServiceExe
)

$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'install-service.ps1 requires administrator rights.'
}

$svcName = 'FileGuardService'

if ($Action -eq 'uninstall') {
    & sc.exe stop $svcName 2>$null | Out-Null
    Start-Sleep -Milliseconds 1500
    & sc.exe delete $svcName 2>$null | Out-Null
    Start-Sleep -Milliseconds 500
    Write-Output 'FileGuardService removed.'
    exit 0
}

if ($Action -eq 'prepare') {
    # Stop a console-mode instance and a previous FileGuardService. A running
    # service locks fileguard-service.exe, so setup calls this before it
    # replaces the binaries (also on upgrade).
    Get-Process fileguard-service -ErrorAction SilentlyContinue | ForEach-Object {
        try { $_.Kill() } catch { }
    }
    Start-Sleep -Milliseconds 400
    & sc.exe stop $svcName 2>$null | Out-Null
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        $q = (& sc.exe query $svcName 2>$null | Out-String)
        if ($q -notmatch 'STOP_PENDING|RUNNING') { break }
        Start-Sleep -Milliseconds 300
    }
    # Make sure the binary is unlocked even if the service ignored the stop.
    Get-Process fileguard-service -ErrorAction SilentlyContinue | ForEach-Object {
        try { $_.Kill() } catch { }
    }
    Start-Sleep -Milliseconds 500
    & sc.exe delete $svcName 2>$null | Out-Null
    Start-Sleep -Milliseconds 500
    Write-Output 'Previous FileGuard service stopped.'
    exit 0
}

if (-not $ServiceExe) { throw '-ServiceExe is required.' }
if (-not (Test-Path -LiteralPath $ServiceExe)) { throw "Service binary not found: $ServiceExe" }

# Stop a console-mode instance (dev mode) that could hold the driver port.
Get-Process fileguard-service -ErrorAction SilentlyContinue | ForEach-Object {
    try { $_.Kill() } catch { }
}
Start-Sleep -Milliseconds 800

& sc.exe stop $svcName 2>$null | Out-Null
Start-Sleep -Milliseconds 800
& sc.exe delete $svcName 2>$null | Out-Null
Start-Sleep -Milliseconds 500

$bin = '"' + (Resolve-Path -LiteralPath $ServiceExe).Path + '"'
& sc.exe create $svcName binPath= $bin start= auto obj= LocalSystem DisplayName= 'FileGuard Service' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc create $svcName failed ($LASTEXITCODE)" }
& sc.exe description $svcName 'FileGuard: контроль доступа к файлам и журнал событий (MiniFilter + SQLite).' | Out-Null
& sc.exe failure $svcName reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null

# Data directory: the service hardens its ACL on start; create it now with a protected DACL.
$dataDir = Join-Path $env:ProgramData 'FileGuard'
New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
& icacls.exe $dataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

& sc.exe start $svcName | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc start $svcName failed ($LASTEXITCODE)" }
Start-Sleep -Milliseconds 1500
$q = (& sc.exe query $svcName | Out-String)
if ($q -notmatch 'RUNNING') { throw "Service is not RUNNING:`n$q" }
Write-Output 'FileGuardService installed and running.'
