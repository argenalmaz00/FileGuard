# FileGuard demo data for GUI visual verification.
# Creates a fixture tree under C:\FGTest\Demo, adds demo rules of every kind and
# triggers allowed / blocked / ask events. Rules are left in place so the GUI
# can be inspected; run demo-cleanup.ps1 to remove them.
#
# Usage (self-elevating): powershell -ExecutionPolicy Bypass -File tests\scenarios\demo-gui.ps1
param([switch]$Elevated)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path (Split-Path $here -Parent) -Parent
. (Join-Path $root 'tests\FgTestLib.ps1')

$out = 'C:\Users\user\AppData\Local\Temp\opencode\fg-demo-gui-out.txt'
if (-not (Test-IsElevated)) {
    Remove-Item $out -ErrorAction SilentlyContinue
    Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',$PSCommandPath,'-Elevated'
    exit 0
}

function W([string]$t) { Add-Content -Path $out -Value $t -Encoding UTF8; Write-Host $t }
Remove-Item $out -ErrorAction SilentlyContinue

$demo = 'C:\FGTest\Demo'
$paths = @{
    Chrome = Join-Path $demo 'ChromeData'
    Docs   = Join-Path $demo 'Docs'
    Ask    = Join-Path $demo 'Downloads'
    Own    = Join-Path $demo 'Own'
    Public = Join-Path $demo 'Public'
}
$py = 'C:\Program Files\Python315\python.exe'
$node = 'C:\Program Files\nodejs\node.exe'

try {
    Wait-FgDriver -TimeoutSec 10 -RequireConnected | Out-Null
    # Cleanup any previous demo rules recorded in the state file.
    $statePath = Join-Path $here 'demo-gui-rules.json'
    if (Test-Path $statePath) {
        $old = Get-Content $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
        $oldIds = @($old)
        if (-not ($old -is [array]) -and $old.ids) { $oldIds = @($old.ids) }
        foreach ($id in $oldIds) { if ([int]$id -gt 0) { try { Remove-FgRule -Id ([int]$id) } catch { } } }
        Remove-Item $statePath -ErrorAction SilentlyContinue
    }

    # ---- fixture
    foreach ($d in $paths.Values) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    New-Item -ItemType Directory -Path (Join-Path $paths.Chrome 'Default') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $paths.Docs 'sub') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $paths.Ask 'logs') -Force | Out-Null
    Set-Content -Path (Join-Path $paths.Chrome 'Default\Cookies') -Value 'DEMO-COOKIE-DATA' -Encoding UTF8
    Set-Content -Path (Join-Path $paths.Chrome 'Default\Bookmarks') -Value '{"roots":{}}' -Encoding UTF8
    Set-Content -Path (Join-Path $paths.Chrome 'Local State') -Value '{"profile":{}}' -Encoding UTF8
    Set-Content -Path (Join-Path $paths.Docs 'report.docx') -Value 'DEMO-REPORT-CONFIDENTIAL' -Encoding UTF8
    Set-Content -Path (Join-Path $paths.Docs 'sub\plan.txt') -Value 'DEMO-PLAN' -Encoding UTF8
    Set-Content -Path (Join-Path $paths.Ask 'dump.log') -Value 'DEMO-DUMP-LOG-LINE' -Encoding UTF8
    Set-Content -Path (Join-Path $paths.Ask 'logs\app.log') -Value 'DEMO-APP-LOG' -Encoding UTF8
    Set-Content -Path (Join-Path $paths.Own 'own.txt') -Value 'DEMO-OWN' -Encoding UTF8
    Set-Content -Path (Join-Path $paths.Own 'notes.md') -Value '# DEMO' -Encoding UTF8
    Set-Content -Path (Join-Path $paths.Public 'readme.txt') -Value 'DEMO-PUBLIC' -Encoding UTF8
    $probe = Join-Path $paths.Own 'probe.py'
    Set-Content -Path $probe -Value "print('DEMO-PYTHON-OWN')" -Encoding UTF8

    # ---- rules (every mode)
    $ids = @()
    $r1 = Add-FgRule -Name 'Данные Chrome' -Mode 2 -AccessMask 127 -Paths @($paths.Chrome) -Kind 'folder' -Processes @('C:\Program Files\Google\Chrome\Application\chrome.exe')
    $ids += [int]$r1.id
    $r2 = Add-FgRule -Name 'Документы отдела' -Mode 1 -AccessMask 127 -Paths @($paths.Docs) -Kind 'folder'
    $ids += [int]$r2.id
    $r3 = Add-FgRule -Name 'Загрузки' -Mode 4 -AccessMask 127 -Paths @($paths.Ask) -Kind 'folder' -Processes @('C:\Program Files\Python315\python.exe')
    $ids += [int]$r3.id
    $r4 = Add-FgRule -Name 'Личные файлы Python' -Mode 5 -AccessMask 127 -Paths @($paths.Own) -Kind 'folder' -Processes @($py)
    $ids += [int]$r4.id
    $r5 = Add-FgRule -Name 'Публичные файлы' -Mode 3 -AccessMask 127 -Paths @($paths.Public) -Kind 'folder' -Processes @('notepad.exe')
    $ids += [int]$r5.id
    $ids | ConvertTo-Json | Set-Content -Path $statePath -Encoding UTF8
    W ("rules: " + ($ids -join ', '))

    Start-Sleep -Milliseconds 700

    # ---- events
    # Chrome profile: allowed for python (ASK mode allows listed) + external chrome headless allowed
    $ud = $paths.Chrome
    $chrome = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
    $p = Start-Process -FilePath $chrome -ArgumentList '--headless=new','--disable-gpu','--no-first-run',"--user-data-dir=$ud",'--dump-dom','data:text/html,<h1>demo</h1>' -PassThru -RedirectStandardOutput (Join-Path $env:TEMP 'opencode\fg-demo-chrome.txt') -RedirectStandardError (Join-Path $env:TEMP 'opencode\fg-demo-chrome-err.txt') -WindowStyle Hidden
    if (-not $p.WaitForExit(30000)) { try { $p.Kill() } catch { } }
    foreach ($c in @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like "*$ud*" })) { try { Stop-Process -Id $c.ProcessId -Force -ErrorAction SilentlyContinue } catch { } }

    # denied reads on Docs (mode 1) from powershell, python, node
    foreach ($cmd in @(
        "powershell -NoProfile -Command `"try { Get-Content -LiteralPath '$($paths.Docs)\report.docx' -ErrorAction Stop } catch { }`"",
        "`"$py`" -c `"import sys;`ntry:`n open(r'$($paths.Docs)\sub\plan.txt','rb').read()`nexcept OSError: pass`"",
        "`"$node`" -e `"try{require('fs').readFileSync('$($paths.Docs)\report.docx')}catch(e){}`""
    )) {
        cmd.exe /c "$cmd >nul 2>nul"
    }
    # denied reads on Chrome profile by outsiders (mode 2)
    cmd.exe /c "powershell -NoProfile -Command `"try { Get-Content -LiteralPath '$($paths.Chrome)\Default\Cookies' -ErrorAction Stop } catch { }`" >nul 2>nul"
    cmd.exe /c "`"$node`" -e `"try{require('fs').readFileSync('$($paths.Chrome)\Default\Bookmarks')}catch(e){}`" >nul 2>nul"
    cmd.exe /c "`"$py`" -c `"try:`n open(r'$($paths.Chrome)\Default\Cookies','rb').read()`nexcept OSError: pass`" >nul 2>nul"
    # allowed own files for python (mode 5)
    cmd.exe /c "`"$py`" `"$probe`" >nul 2>nul"
    cmd.exe /c "`"$py`" -c `"open(r'$($paths.Own)\notes.md','rb').read()`" >nul 2>nul"
    # denied python on public (mode 3, Python not listed -> allowed) and notepad denied is not triggered (GUI)
    cmd.exe /c "`"$py`" -c `"open(r'$($paths.Public)\readme.txt','rb').read()`" >nul 2>nul"
    cmd.exe /c "`"$node`" -e `"try{require('fs').readFileSync('$($paths.Public)\readme.txt')}catch(e){}`" >nul 2>nul"
    # ask mode: python listed -> allowed on dump.log; powershell & node not listed -> denied with pending confirmation
    cmd.exe /c "`"$py`" -c `"open(r'$($paths.Ask)\dump.log','rb').read()`" >nul 2>nul"
    cmd.exe /c "powershell -NoProfile -Command `"try { Get-Content -LiteralPath '$($paths.Ask)\dump.log' -ErrorAction Stop } catch { }`" >nul 2>nul"
    cmd.exe /c "`"$node`" -e `"try{require('fs').readFileSync('$($paths.Ask)\logs\app.log')}catch(e){}`" >nul 2>nul"
    # few repeated denied reads by node for statistics
    1..3 | ForEach-Object { cmd.exe /c "`"$node`" -e `"try{require('fs').readFileSync('$($paths.Docs)\sub\plan.txt')}catch(e){}`" >nul 2>nul" }
    1..2 | ForEach-Object { cmd.exe /c "powershell -NoProfile -Command `"try { Get-Content -LiteralPath '$($paths.Docs)\report.docx' -ErrorAction Stop } catch { }`" >nul 2>nul" }

    Start-Sleep -Seconds 2
    $ev = Invoke-Fg -Method 'list_events' -Params @{ limit = 5 }
    W ("latest events: " + $ev.total + " total")
    $pend = @(Invoke-Fg -Method 'get_pending_confirmations')
    W ("pending confirmations: " + $pend.Count)
    W 'demo ready'
} catch {
    W ("ERR: " + $_.Exception.Message)
    exit 1
}
