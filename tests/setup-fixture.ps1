# Rebuilds the C:\FGTest fixture tree and starts from a clean rule set.
# Must run elevated (service mutations require an elevated caller).
param([switch]$NoRule)
$ErrorActionPreference = 'Stop'
trap {
    ($_ | Out-String) + "`n" + $_.ScriptStackTrace | Set-Content 'C:\Users\user\AppData\Local\Temp\opencode\fg-fixture-err.txt' -Encoding UTF8
    exit 1
}
. "$PSScriptRoot\FgTestLib.ps1"

if (-not (Test-IsElevated)) { throw 'setup-fixture.ps1 must run elevated' }

$root = 'C:\FGTest'

# 1. Remove all rules so nothing blocks fixture maintenance.
Clear-FgRules

# 2. Remove old tree (links first, then real folders).
foreach ($l in @("$root\LinkToSecret", "$root\SymToSecret", "$root\SymFile.txt")) {
    if (Test-Path -LiteralPath $l) {
        & cmd.exe /c "rmdir `"$l`" 2>nul" | Out-Null
        if (Test-Path -LiteralPath $l) { & cmd.exe /c "del /f /q `"$l`" 2>nul" | Out-Null }
    }
}
if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }

# 3. Build the tree.
$dirs = @(
    "$root\Secret\sub",
    "$root\Secret\Long Folder Name",
    "$root\Public",
    "$root\Outside",
    "$root\Tree\Open",
    "$root\NoRec",
    "$root\Mode\sub",
    "$root\FileOnly",
    "$root\Big",
    "$root\Empty"
)
foreach ($d in $dirs) { New-Item -ItemType Directory -Path $d -Force | Out-Null }

function PutText([string]$Path, [string]$Text) {
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

PutText "$root\Secret\secret.txt" 'TOP SECRET DATA 123'
Set-Content -LiteralPath "$root\Secret\secret.txt:hid" -Value 'HIDDEN ADS SECRET' -NoNewline -Encoding ASCII
PutText "$root\Secret\sub\deep.txt" 'DEEP SECRET 456'
PutText "$root\Secret\Long Folder Name\data.txt" 'LONG FOLDER SECRET'
PutText "$root\Secret\empty.txt" ''
PutText "$root\Public\public.txt" 'PUBLIC DATA'
PutText "$root\Public\movein.txt" 'MOVE IN'
PutText "$root\Public\src.txt" 'PUBLIC SRC'
PutText "$root\Outside\outside.txt" 'OUTSIDE'
PutText "$root\Tree\root.txt" 'TREE ROOT'
PutText "$root\Tree\Open\child.txt" 'TREE CHILD'
PutText "$root\NoRec\top.txt" 'NOREC TOP'
PutText "$root\NoRec\inner.txt" 'NOREC INNER'
PutText "$root\Mode\m.txt" 'MODE DATA'
PutText "$root\Mode\w.txt" 'MODE WRITE TARGET'
PutText "$root\Mode\sub\s.txt" 'MODE SUB'
PutText "$root\FileOnly\target.txt" 'FILE TARGET'
PutText "$root\FileOnly\other.txt" 'FILE OTHER'
$big = New-Object byte[] (2 * 1024 * 1024)
for ($i = 0; $i -lt $big.Length; $i += 4096) { $big[$i] = [byte](($i / 4096) % 251) }
[System.IO.File]::WriteAllBytes("$root\Big\data.bin", $big)

# 4. Reparse points / links.
& cmd.exe /c "mklink /J `"$root\LinkToSecret`" `"$root\Secret`"" | Out-Null
& cmd.exe /c "mklink /D `"$root\SymToSecret`" `"$root\Secret`"" | Out-Null
& cmd.exe /c "mklink `"$root\SymFile.txt`" `"$root\Secret\secret.txt`"" | Out-Null

# 5. Short (8.3) name of the long folder, persisted in a file for the tests.
$short = (& cmd.exe /c "for %I in (`"$root\Secret\Long Folder Name\data.txt`") do @echo %~sI" | Select-Object -First 1).Trim()
PutText "$root\shortpath.txt" $short

# 6. Rule under test by default: deny everything inside C:\FGTest\Secret.
if (-not $NoRule) {
    $r = Add-FgRule -Name 'Секретная папка' -Mode 1 -AccessMask 127 -Paths @("$root\Secret") -Kind 'folder'
    $ov = Invoke-Fg -Method 'get_overview'
    Write-Host "fixture ready: rule #$($r.id) «$($r.name)», driver rules=$($ov.driver.rule_count), short=[$short]"
} else {
    Write-Host "fixture ready (no rule), short=[$short]"
}
