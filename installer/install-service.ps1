# FileGuardService registration (Windows service, LocalSystem, auto-start).
#
# Usage (elevated):
#   install-service.ps1 -Action prepare                 (stop console instance + old service)
#   install-service.ps1 -Action install -ServiceExe <fileguard-service.exe>
#   install-service.ps1 -Action uninstall
#
# The installed service hardens its own DACL (SYSTEM full, Administrators
# may query/start/change DACL only, no stop/delete/config). Maintenance
# therefore goes through a marker file %ProgramData%\FileGuard\maintenance.flag
# which pauses the service watchdog, followed by resetting the service DACL
# back to SYSTEM+Administrators full before deleting/killing it.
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
$dataDir = Join-Path $env:ProgramData 'FileGuard'
$markerPath = Join-Path $dataDir 'maintenance.flag'
$permissiveSddl = 'D:(A;;GA;;;SY)(A;;GA;;;BA)'
$hardenedSddl = 'D:(A;;GA;;;SY)(A;;CCLCSWRPLOCRRCWD;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)'

function Test-FgServiceExists {
    $q = & sc.exe query $svcName 2>$null | Out-String
    return ($LASTEXITCODE -eq 0)
}

function Get-FgServiceProcesses {
    return @(Get-Process -Name 'fileguard-service' -ErrorAction SilentlyContinue)
}

function Stop-FgServiceProcesses {
    Get-Process -Name 'fileguard-service' -ErrorAction SilentlyContinue | ForEach-Object {
        try { $_.Kill() } catch { }
    }
}

function Write-FgMaintenanceMarker {
    if (-not (Test-Path -LiteralPath $dataDir)) {
        New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($markerPath, (Get-Date).ToString('o'), (New-Object System.Text.UTF8Encoding($false)))
}

# Pauses the service watchdog via the maintenance marker, resets the hardened
# service DACL to SYSTEM+Administrators full, deletes the service and kills
# any remaining fileguard-service process (SCM or console mode). Leaves the
# marker in place for the following install/driver step or for the caller.
function Invoke-FgServiceMaintenance {
    Write-FgMaintenanceMarker
    # Give the running service's 2 s watchdog time to observe the marker and
    # stop re-applying protection/restarting the driver before we touch it.
    if ((Test-FgServiceExists) -or (@(Get-FgServiceProcesses).Count -gt 0)) {
        Start-Sleep -Milliseconds 2500
    }
    if (Test-FgServiceExists) {
        # Administrators keep only WRITE_DAC in the hardened DACL, which is
        # enough for sc sdset to restore full access before delete/kill.
        & sc.exe sdset $svcName $permissiveSddl 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1060 -and $LASTEXITCODE -ne 1072) {
            throw "sc sdset $svcName failed ($LASTEXITCODE)"
        }
        & sc.exe delete $svcName 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1060 -and $LASTEXITCODE -ne 1072) {
            throw "sc delete $svcName failed ($LASTEXITCODE)"
        }
    }
    # The service does not accept STOP; killing the remaining process is the
    # expected way to release the binary and finish a pending deletion.
    Stop-FgServiceProcesses
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $deadline) {
        $exists = Test-FgServiceExists
        $procs = @(Get-FgServiceProcesses)
        if (-not $exists -and $procs.Count -eq 0) { break }
        if ($procs.Count -gt 0) { Stop-FgServiceProcesses }
        Start-Sleep -Milliseconds 300
    }
    if (Test-FgServiceExists) {
        throw "FileGuardService is still registered after delete; close services.msc and retry."
    }
    $left = @(Get-FgServiceProcesses)
    if ($left.Count -gt 0) {
        throw "fileguard-service process is still running (PID $($left[0].Id))."
    }
}

if ($Action -eq 'prepare') {
    # Stop a console-mode instance and a previous FileGuardService. A running
    # service locks fileguard-service.exe, so setup calls this before it
    # replaces the binaries (also on upgrade). The marker stays in place;
    # the new service clears it on start.
    Invoke-FgServiceMaintenance
    Write-Output 'Previous FileGuard service stopped.'
    exit 0
}

if ($Action -eq 'uninstall') {
    Invoke-FgServiceMaintenance
    if (Test-Path -LiteralPath $markerPath) {
        Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
    }
    Write-Output 'FileGuardService removed.'
    exit 0
}

if (-not $ServiceExe) { throw '-ServiceExe is required.' }
if (-not (Test-Path -LiteralPath $ServiceExe)) { throw "Service binary not found: $ServiceExe" }

Invoke-FgServiceMaintenance

$bin = '"' + (Resolve-Path -LiteralPath $ServiceExe).Path + '"'
& sc.exe create $svcName binPath= $bin start= auto obj= LocalSystem DisplayName= 'FileGuard Service' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc create $svcName failed ($LASTEXITCODE)" }
& sc.exe description $svcName 'FileGuard: контроль доступа к файлам и журнал событий (MiniFilter + SQLite).' | Out-Null
# Recovery actions: after the service process is killed the SCM restarts it
# (also for non-crash terminations via failureflag). Keep this list in sync
# with RESTART_DELAYS_MS in crates\fileguard-service\src\protect.rs.
$failureActions = 'restart/5000/restart/15000' + ('/restart/60000' * 10)
& sc.exe failure $svcName reset= 86400 actions= $failureActions | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc failure $svcName failed ($LASTEXITCODE)" }
& sc.exe failureflag $svcName 1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc failureflag $svcName failed ($LASTEXITCODE)" }

# Harden the service object BEFORE the first start; the running service
# re-applies the same SDDL and configuration from its watchdog.
& sc.exe sdset $svcName $hardenedSddl 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc sdset $svcName failed ($LASTEXITCODE)" }

# Data directory: the service hardens its ACL on start; create it now with a protected DACL.
New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
& icacls.exe $dataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls $dataDir failed ($LASTEXITCODE)" }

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
    throw "Service is not RUNNING:`n$q"
}
# The service clears the maintenance marker itself on startup and applies
# self-protection; verify it stays RUNNING after that window.
Start-Sleep -Milliseconds 2000
$q = (& sc.exe query $svcName | Out-String)
if ($q -notmatch 'RUNNING') { throw "Service is not RUNNING:`n$q" }
# The service clears the maintenance marker itself on startup; if it is
# still present, remove the stale marker so the watchdog resumes enforcing
# self-protection.
if (Test-Path -LiteralPath $markerPath) {
    Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
}
Write-Output 'FileGuardService installed and running.'
