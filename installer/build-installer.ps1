# Builds the release binaries, collects payload and compiles the Inno Setup installer.
#
# Usage (non-elevated is fine):
#   powershell -ExecutionPolicy Bypass -File installer\build-installer.ps1
#
# Output: installer\output\FileGuard-Setup-<version>.exe
param(
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

# Single source of the application version: [workspace.package] version in Cargo.toml.
$inWorkspacePackage = $false
$appVersion = $null
foreach ($line in (Get-Content (Join-Path $root 'Cargo.toml') -Encoding UTF8)) {
    $trim = $line.Trim()
    if ($trim -match '^\[(.+)\]$') { $inWorkspacePackage = ($Matches[1] -eq 'workspace.package'); continue }
    if ($inWorkspacePackage -and $trim -match '^version\s*=\s*"([^"]+)"') { $appVersion = $Matches[1]; break }
}
if (-not $appVersion -or $appVersion -notmatch '^\d+\.\d+\.\d+$') {
    throw "Не удалось определить версию приложения из Cargo.toml ([workspace.package] version)"
}
Write-Host "== FileGuard $appVersion"

if (-not $SkipBuild) {
    Write-Host '== cargo build --release (service, gui)'
    & cargo build --release -p fileguard-service -p fileguard-gui
    if ($LASTEXITCODE -ne 0) { throw 'cargo build --release failed' }
}

$payload = Join-Path $PSScriptRoot 'payload'
New-Item -ItemType Directory -Path $payload -Force | Out-Null

$files = @{
    'target\release\fileguard-service.exe'                     = 'fileguard-service.exe'
    'target\release\fileguard-gui.exe'                         = 'fileguard-gui.exe'
    'driver\FileGuardFilter\build\Debug\FileGuardFilter.sys'   = 'FileGuardFilter.sys'
    'driver\FileGuardFilter\build\Debug\FileGuardFilter.cer'   = 'FileGuardFilter.cer'
    'installer\install-driver.ps1'                             = 'install-driver.ps1'
    'installer\install-service.ps1'                            = 'install-service.ps1'
    # Application emblem for the installer/uninstaller icon (SetupIconFile);
    # the same logo is embedded into fileguard-gui.exe as resource id 1.
    'crates\fileguard-gui\assets\fileguard.ico'                = 'fileguard.ico'
}
foreach ($src in $files.Keys) {
    $full = Join-Path $root $src
    if (-not (Test-Path -LiteralPath $full)) { throw "Missing payload source: $full" }
    Copy-Item -LiteralPath $full -Destination (Join-Path $payload $files[$src]) -Force
}

# The driver must be embedded-signed by the test certificate shipped in the payload.
$cer = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2((Join-Path $payload 'FileGuardFilter.cer'))
$sig = Get-AuthenticodeSignature -LiteralPath (Join-Path $payload 'FileGuardFilter.sys')
if (-not $sig.SignerCertificate -or $sig.SignerCertificate.Thumbprint -ne $cer.Thumbprint) {
    throw "FileGuardFilter.sys is not signed by FileGuardFilter.cer (signer=$($sig.SignerCertificate.Thumbprint), cer=$($cer.Thumbprint))"
}
Write-Host "Driver signer: $($cer.Subject) [$($cer.Thumbprint)]"

$iscc = 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
if (-not (Test-Path -LiteralPath $iscc)) { throw "ISCC.exe not found at $iscc" }
& $iscc "/DAppVersion=$appVersion" (Join-Path $PSScriptRoot 'FileGuard.iss')
if ($LASTEXITCODE -ne 0) { throw "ISCC failed with exit code $LASTEXITCODE" }

Get-ChildItem (Join-Path $PSScriptRoot 'output') -Filter 'FileGuard-Setup-*.exe' |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1 |
    ForEach-Object { Write-Host "Installer: $($_.FullName) ($([math]::Round($_.Length / 1MB, 2)) MB)" }
