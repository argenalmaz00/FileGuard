# Creates a small NTFS VHD (64 MB) and mounts it as drive E: for the
# "whole disk" protection test. Must run elevated.
param([string]$Letter = 'E')
$ErrorActionPreference = 'Stop'
$out = 'C:\Users\user\AppData\Local\Temp\opencode\fg-vhd-out.txt'
try {
    $vhdDir = 'C:\FGTestVhd'
    if (-not (Test-Path $vhdDir)) { New-Item -ItemType Directory -Path $vhdDir -Force | Out-Null }
    $vhd = Join-Path $vhdDir 'fgtest.vhdx'
    if (Get-PSDrive -Name $Letter -ErrorAction SilentlyContinue) {
        "drive $Letter`: already exists" | Set-Content $out -Encoding UTF8
        exit 0
    }
    if (-not (Test-Path $vhd)) {
        $dp = @"
create vdisk file="$vhd" maximum=64 type=expandable
select vdisk file="$vhd"
attach vdisk
create partition primary
format fs=ntfs quick label=FGVOL
assign letter=$Letter
"@
        $dpFile = Join-Path $env:TEMP 'fg-diskpart.txt'
        Set-Content -Path $dpFile -Value $dp -Encoding ASCII
        $res = & diskpart.exe /s $dpFile 2>&1 | Out-String
        $code = $LASTEXITCODE
        "diskpart exit=$code`n$res" | Set-Content $out -Encoding UTF8
        Start-Sleep -Seconds 2
    } else {
        $dp = @"
select vdisk file="$vhd"
attach vdisk
"@
        $dpFile = Join-Path $env:TEMP 'fg-diskpart.txt'
        Set-Content -Path $dpFile -Value $dp -Encoding ASCII
        & diskpart.exe /s $dpFile 2>&1 | Out-Null
        Start-Sleep -Seconds 2
    }
    $drv = Get-PSDrive -Name $Letter -ErrorAction SilentlyContinue
    if (-not $drv) { throw "drive $Letter`: was not mounted" }
    [System.IO.File]::WriteAllText("${Letter}:\diskfile.txt", 'DISK DATA ON VHD')
    [System.IO.File]::WriteAllText("${Letter}:\disk2.txt", 'SECOND FILE')
    New-Item -ItemType Directory -Path "${Letter}:\Sub" -Force | Out-Null
    [System.IO.File]::WriteAllText("${Letter}:\Sub\inner.txt", 'INNER DISK FILE')
    "vhd ready on ${Letter}: files: " + ((Get-ChildItem "${Letter}:\" -File | ForEach-Object Name) -join ',') | Set-Content $out -Encoding UTF8
} catch {
    "ERR: $($_.Exception.Message)" | Set-Content $out -Encoding UTF8
    exit 1
}
