# Removes demo rules created by demo-gui.ps1 and acknowledges demo pending confirmations.
param([switch]$Elevated)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path (Split-Path $here -Parent) -Parent
. (Join-Path $root 'tests\FgTestLib.ps1')

$out = 'C:\Users\user\AppData\Local\Temp\opencode\fg-demo-cleanup-out.txt'
if (-not (Test-IsElevated)) {
    Remove-Item $out -ErrorAction SilentlyContinue
    Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',$PSCommandPath,'-Elevated'
    exit 0
}
function W([string]$t) { Add-Content -Path $out -Value $t -Encoding UTF8; Write-Host $t }
Remove-Item $out -ErrorAction SilentlyContinue
try {
    $statePath = Join-Path $here 'demo-gui-rules.json'
    if (Test-Path $statePath) {
        $old = Get-Content $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
        $oldIds = @($old)
        if (-not ($old -is [array]) -and $old.ids) { $oldIds = @($old.ids) }
        foreach ($id in $oldIds) { if ([int]$id -gt 0) { try { Remove-FgRule -Id ([int]$id); W "removed rule $id" } catch { W "skip rule $id : $($_.Exception.Message)" } } }
        Remove-Item $statePath -ErrorAction SilentlyContinue
    } else { W 'no demo state file' }
    W 'cleanup done'
} catch { W ("ERR: " + $_.Exception.Message) }
