<#
.SYNOPSIS
    Поднимает версию приложения FileGuard во всех местах, где она хранится.

.DESCRIPTION
    Единственный источник версии — [workspace.package] version в Cargo.toml.
    Скрипт обновляет:
      - Cargo.toml ([workspace.package] version);
      - installer\FileGuard.iss (запасное значение #define AppVersion);
      - Cargo.lock (cargo update --workspace --offline).
    Установщик получает версию из Cargo.toml при сборке (build-installer.ps1
    передаёт ISCC /DAppVersion=...), а GUI и служба — из CARGO_PKG_VERSION.

    Не забудьте добавить запись о новой версии в CHANGELOG.md и пересобрать
    установщик: installer\build-installer.ps1.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\bump-version.ps1 -Bump patch
    powershell -ExecutionPolicy Bypass -File tools\bump-version.ps1 -Bump minor
    powershell -ExecutionPolicy Bypass -File tools\bump-version.ps1 -Version 1.0.0
#>
param(
    [string]$Version,
    [ValidateSet('patch', 'minor', 'major')]
    [string]$Bump,
    [switch]$NoLock
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$cargoToml = Join-Path $root 'Cargo.toml'
$issPath = Join-Path $root 'installer\FileGuard.iss'
$changelog = Join-Path $root 'CHANGELOG.md'

if (-not $Version -and -not $Bump) {
    throw 'Укажите -Bump patch|minor|major или -Version X.Y.Z'
}
if ($Version -and $Bump) {
    throw 'Используйте что-то одно: -Bump или -Version'
}

function Read-Utf8([string]$path) {
    return [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8)
}
function Test-Bom([string]$path) {
    $b = [IO.File]::ReadAllBytes($path)
    return ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF)
}
function Write-Utf8([string]$path, [string]$text, [bool]$bom) {
    [IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($bom)))
}

# --- Cargo.toml: [workspace.package] version ---
$hadBom = Test-Bom $cargoToml
$text = Read-Utf8 $cargoToml
$nl = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }
$lines = $text -split "`r?`n"
$inSection = $false
$verLine = -1
$old = $null
for ($i = 0; $i -lt $lines.Count; $i++) {
    $trim = $lines[$i].Trim()
    if ($trim -match '^\[(.+)\]$') {
        $inSection = ($Matches[1] -eq 'workspace.package')
        continue
    }
    if ($inSection -and $trim -match '^version\s*=\s*"([^"]+)"') {
        $verLine = $i
        $old = $Matches[1]
        break
    }
}
if ($verLine -lt 0) { throw "В Cargo.toml не найдена секция [workspace.package] с version" }
if ($old -notmatch '^(\d+)\.(\d+)\.(\d+)$') { throw "Текущая версия '$old' не в формате X.Y.Z" }
$maj = [int]$Matches[1]; $min = [int]$Matches[2]; $pat = [int]$Matches[3]

if ($Bump) {
    switch ($Bump) {
        'major' { $maj++; $min = 0; $pat = 0 }
        'minor' { $min++; $pat = 0 }
        'patch' { $pat++ }
    }
    $new = "$maj.$min.$pat"
} else {
    if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Версия '$Version' не в формате X.Y.Z" }
    $new = $Version
}
if ($new -eq $old) { throw "Версия уже равна $old" }

$lines[$verLine] = $lines[$verLine] -replace '"[^"]+"', "`"$new`""
Write-Utf8 $cargoToml ($lines -join $nl) $hadBom

# --- installer\FileGuard.iss: #define AppVersion ---
$hadBom = Test-Bom $issPath
$issText = Read-Utf8 $issPath
$issNew = [regex]::Replace($issText, '(#define\s+AppVersion\s+")\d+\.\d+\.\d+(")', "`${1}$new`${2}")
if ($issNew -eq $issText) { throw 'В installer\FileGuard.iss не найден #define AppVersion "X.Y.Z"' }
Write-Utf8 $issPath $issNew $hadBom

# --- Cargo.lock: версии пакетов рабочего пространства ---
if (-not $NoLock) {
    Push-Location $root
    try {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & cmd.exe /c 'cargo update --workspace --offline 2>&1'
        $cargoCode = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        if ($cargoCode -ne 0) { throw "cargo update --workspace --offline завершился с кодом $cargoCode" }
    } finally {
        Pop-Location
    }
}

Write-Host "Версия FileGuard: $old -> $new"
Write-Host "  Cargo.toml"
Write-Host "  installer\FileGuard.iss"
if (-not $NoLock) { Write-Host "  Cargo.lock" }

if (Test-Path -LiteralPath $changelog) {
    $cl = Read-Utf8 $changelog
    if ($cl -notmatch ('(?m)^##\s+' + [regex]::Escape($new) + '\b')) {
        Write-Warning "Добавьте запись '## $new' в CHANGELOG.md и пересоберите установщик: installer\build-installer.ps1"
    }
}
