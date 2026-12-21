# FileGuard end-to-end test suite.
#
# Prerequisites:
#   * Windows test-signing enabled, FileGuardFilter.sys loaded (sc start FileGuardFilter)
#   * FileGuardService running (service or --console)
#   * Run from an elevated PowerShell: the script self-elevates (UAC prompt)
#     when started without administrator rights.
#
# The suite rebuilds C:\FGTest (and uses a 64 MB VHD mounted as E: for the
# "whole disk" test), manipulates real rules through the service IPC and
# verifies real file operations against the live minifilter. Nothing is
# mocked: every "denied" assertion expects the operating system call to fail.
param(
    [switch]$Elevated,
    [switch]$SkipFixture,
    [switch]$SkipVhd,
    [string]$Only = ''
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\FgTestLib.ps1"

$root = 'C:\FGTest'
$logFile = Join-Path $PSScriptRoot 'last-run.log'
$jsonFile = Join-Path $PSScriptRoot 'last-run.json'
$summaryFile = Join-Path $PSScriptRoot 'last-run.summary.txt'

# ---- self-elevation ---------------------------------------------------------
if (-not (Test-IsElevated)) {
    Remove-Item $logFile, $jsonFile, $summaryFile -ErrorAction SilentlyContinue
    $args = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-Elevated')
    if ($SkipFixture) { $args += '-SkipFixture' }
    if ($SkipVhd) { $args += '-SkipVhd' }
    if ($Only) { $args += @('-Only', $Only) }
    $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -ArgumentList $args
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    if (Test-Path $logFile) { Get-Content $logFile -Encoding UTF8 | ForEach-Object { Write-Host $_ } }
    exit $p.ExitCode
}

$script:LogLines = New-Object System.Collections.ArrayList
function Write-Line([string]$Text) {
    [void]$script:LogLines.Add($Text)
    Write-Host $Text
    [System.IO.File]::WriteAllText($logFile, ($script:LogLines -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
}
function Section([string]$Title) {
    Write-Line ''
    Write-Line ("=== " + $Title + " ===")
}
# Add-Result / Assert-* from the library print via Write-Host; capture them too.
function Add-Result {
    param([string]$Name, [bool]$Pass, [string]$Details = '')
    [void]$script:FgResults.Add([pscustomobject]@{ test = $Name; pass = $Pass; details = $Details })
    Write-Line ("[{0}] {1}{2}" -f $(if ($Pass) { 'PASS' } else { 'FAIL' }), $Name, $(if ($Details) { " :: $Details" } else { '' }))
}
function Assert-Allowed {
    param([string]$Name, [scriptblock]$Block)
    $r = Invoke-Captured $Block
    if ($r.Ok) { Add-Result $Name $true ("value=" + [string]$r.Value) }
    else { Add-Result $Name $false ("ожидалось разрешение, получено: " + $r.Error + " HR=0x" + ('{0:X8}' -f $r.HResult)) }
    return $r
}
function Assert-Denied {
    param([string]$Name, [scriptblock]$Block)
    $r = Invoke-Captured $Block
    if (-not $r.Ok) { Add-Result $Name $true ("отказ: HR=0x" + ('{0:X8}' -f $r.HResult) + " " + $r.Error) }
    else { Add-Result $Name $false ("ожидался отказ, но операция выполнена: " + [string]$r.Value) }
    return $r
}
function Assert-True {
    param([string]$Name, $Condition, [string]$Details = '')
    Add-Result $Name ([bool]$Condition) $Details
}

# Runs a native program, returns exit code and combined output without
# letting stderr turn into a terminating error.
function Invoke-Native {
    param([string]$Exe, [string[]]$ArgList)
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @ArgList 2>&1 | Out-String
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $old
    }
    return @{ Exit = $code; Out = ($out -as [string]).Trim() }
}

# Reads a file with cmd.exe `type` as a separate child process and returns
# whether the read failed without producing any bytes.
function Test-ChildRead {
    param([string]$FilePath, [string]$Shell = 'cmd.exe')
    $tmp = Join-Path $env:TEMP ("fg_out_" + [guid]::NewGuid().ToString('N') + ".txt")
    $r = Invoke-Native 'cmd.exe' @('/c', "type `"$FilePath`" > `"$tmp`" 2>nul")
    $len = if (Test-Path -LiteralPath $tmp) { (Get-Item -LiteralPath $tmp).Length } else { 0 }
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    return @{ Denied = ($r.Exit -ne 0 -and $len -eq 0); Exit = $r.Exit; Bytes = $len }
}

function Get-Events {
    param([hashtable]$Filter)
    return (Invoke-Fg -Method 'list_events' -Params $Filter)
}

function Wait-EventWhere {
    param([hashtable]$Filter, [scriptblock]$Predicate, [int]$TimeoutMs = 3000)
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
    while ($true) {
        $res = Invoke-Fg -Method 'list_events' -Params $Filter
        $found = @($res.events | Where-Object $Predicate) | Select-Object -First 1
        if ($found) { return $found }
        if ((Get-Date) -ge $deadline) { return $null }
        Start-Sleep -Milliseconds 100
    }
}

function Wait-DriverRuleCount([int]$Count, [int]$TimeoutMs = 4000) {
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
    while ((Get-Date) -lt $deadline) {
        $ov = Invoke-Fg -Method 'get_overview'
        if ($ov.driver.rule_count -eq $Count) { return $ov }
        Start-Sleep -Milliseconds 100
    }
    return (Invoke-Fg -Method 'get_overview')
}

function Get-Rule([int]$Id) {
    $rules = Invoke-Fg -Method 'list_rules'
    return @($rules | Where-Object { $_.id -eq $Id }) | Select-Object -First 1
}

function Update-FgRule($Rule) {
    return Invoke-Fg -Method 'update_rule' -Params $Rule
}

function Skip([string]$Name) { if (-not $Only) { return $false } ; return ($Name -notlike "*$Only*") }

$originalSettings = $null
$exitCode = 0

try {
    # ------------------------------------------------------------------ setup
    if (-not (Test-IsElevated)) { throw 'Требуются права администратора' }
    $ov = Wait-FgDriver -TimeoutSec 8 -RequireConnected
    $step = { param($n) Write-Line ''; Write-Line ('>>> ' + $n) }

    if (-not $SkipFixture) {
        & "$PSScriptRoot\setup-fixture.ps1" -NoRule | ForEach-Object { Write-Line ([string]$_) }
    } else {
        Clear-FgRules
    }
    if (-not $SkipVhd -and -not (Test-Path 'E:\diskfile.txt')) {
        & "$PSScriptRoot\setup-vhd.ps1" | Out-Null
        Start-Sleep -Milliseconds 500
    }
    $originalSettings = Invoke-Fg -Method 'get_settings'
    if (-not $originalSettings.protection_enabled) {
        Invoke-Fg -Method 'set_protection_enabled' -Params @{ enabled = $true } | Out-Null
    }

    # ================================================================ 0. API
    if (-not (Skip 'API')) {
        Section '0. Служба, драйвер и IPC API'
        $ping = Invoke-Fg -Method 'ping'
        Assert-True 'ping: служба отвечает' ($ping.pong -eq $true -and $ping.version) ("version=$($ping.version)")
        $info = Invoke-Fg -Method 'get_service_info'
        Assert-True 'get_service_info: пути и версия' ($info.version -and $info.db_path -like '*fileguard.db' -and $info.data_dir -like '*FileGuard') ("db=$($info.db_path)")
        $ov = Invoke-Fg -Method 'get_overview'
        Assert-True 'get_overview: драйвер подключён (ABI v5)' ($ov.driver.connected -eq $true -and $ov.driver.abi_version -eq 5) ("rules=$($ov.driver.rule_count) enabled=$($ov.driver.enabled) abi=$($ov.driver.abi_version)")
        Assert-True 'get_overview: счётчики соответствуют драйверу' ($ov.driver.rule_count -eq 0 -and $ov.total_rules -eq 0 -and $ov.protection_enabled -eq $true)
        $st = Invoke-Fg -Method 'get_stats' -Params @{}
        Assert-True 'get_stats: согласованность total = allowed + blocked' ($st.total -eq ($st.allowed + $st.blocked)) ("total=$($st.total) allowed=$($st.allowed) blocked=$($st.blocked)")
    }

    # ========================================================= 1. deny-all
    if (-not (Skip 'DenyAll')) {
        Section '1. Режим 1 (запретить всё): базовая блокировка'
        Clear-FgRules | Out-Null
        $r1 = Add-FgRule -Name 'Секретная папка' -Mode 1 -AccessMask 127 -Paths @("$root\Secret")
        $ov = Wait-DriverRuleCount 1
        Assert-True 'правило добавлено и применено в драйвере' ($ov.driver.rule_count -eq 1 -and $r1.id -gt 0) ("rule_id=$($r1.id) driver_rules=$($ov.driver.rule_count)")

        Assert-Denied 'чтение файла (File.ReadAllText)' { [System.IO.File]::ReadAllText("$root\Secret\secret.txt") }
        Assert-Denied 'чтение вложенного файла (File.OpenRead)' { $fs = [System.IO.File]::OpenRead("$root\Secret\sub\deep.txt"); $fs.Close(); 'opened' }
        Assert-Denied 'Get-Content защищённого файла' { Get-Content "$root\Secret\secret.txt" -Raw }
        Assert-Denied 'запись существующего файла' { [System.IO.File]::WriteAllText("$root\Secret\secret.txt", 'HACKED') }
        Assert-Denied 'дозапись в файл' { [System.IO.File]::AppendAllText("$root\Secret\secret.txt", 'X') }
        Assert-Denied 'создание файла' { [System.IO.File]::WriteAllText("$root\Secret\new.txt", 'NEW') }
        Assert-Denied 'создание каталога' { $null = New-Item -ItemType Directory "$root\Secret\newdir" }
        Assert-Denied 'удаление файла (File.Delete)' { [System.IO.File]::Delete("$root\Secret\secret.txt"); 'deleted' }
        Assert-Denied 'изменение атрибутов (SetAttributes)' { [System.IO.File]::SetAttributes("$root\Secret\secret.txt", [System.IO.FileAttributes]::ReadOnly); 'set' }
        Assert-Denied 'листинг защищённой папки' { (Get-ChildItem "$root\Secret").Count }
        Assert-Denied 'листинг вложенной папки' { (Get-ChildItem "$root\Secret\sub").Count }
        Assert-Denied 'переименование файла внутри папки' { Move-Item "$root\Secret\secret.txt" "$root\Secret\secret2.txt" }
        Assert-Denied 'переименование файла наружу' { Move-Item "$root\Secret\secret.txt" "$root\Public\stolen.txt" }
        Assert-Denied 'переименование чужого файла внутрь папки (проверка назначения)' { Move-Item "$root\Public\movein.txt" "$root\Secret\escaped.txt" }
        Assert-Denied 'переименование самой защищённой папки' { Rename-Item "$root\Secret" 'SecretRenamed' }
        Assert-Denied 'чтение ADS защищённого файла (secret.txt:hid)' { Get-Content -LiteralPath "$root\Secret\secret.txt:hid" -Raw }
        Assert-Denied 'запись ADS защищённого файла (cmd echo)' { $r = Invoke-Native 'cmd.exe' @('/c', "echo x> `"$root\Secret\secret.txt:evil`" 2>nul"); if ($r.Exit -eq 0) { 'written exit=0' } else { throw "cmd rc=$($r.Exit)" } }
        Assert-Denied 'чтение через cmd.exe (type)' { $o = cmd.exe /c 'type C:\FGTest\Secret\secret.txt' 2>&1 | Out-String; $o }
        $hl = Invoke-Native 'fsutil.exe' @('hardlink', 'create', "$root\Public\hl.txt", "$root\Secret\secret.txt")
        Assert-True 'создание жёсткой ссылки на защищённый файл запрещено' ($hl.Exit -ne 0 -and -not [System.IO.File]::Exists("$root\Public\hl.txt")) ("exit=$($hl.Exit) out=$($hl.Out)")
        $hl2 = Invoke-Native 'fsutil.exe' @('hardlink', 'create', "$root\Secret\hl.txt", "$root\Public\src.txt")
        Assert-True 'создание жёсткой ссылки внутри защищённой папки запрещено' ($hl2.Exit -ne 0 -and -not (Test-Path "$root\Secret\hl.txt")) ("exit=$($hl2.Exit) out=$($hl2.Out)")
        $hl3 = Invoke-Native 'cmd.exe' @('/c', "mklink /H `"$root\Public\hl3.txt`" `"$root\Secret\secret.txt`"")
        Assert-True 'создание жёсткой ссылки (mklink /H) запрещено' ($hl3.Exit -ne 0 -and -not [System.IO.File]::Exists("$root\Public\hl3.txt")) ("exit=$($hl3.Exit)")

        Add-Result 'контроль: чтение C:\FGTest\Public\public.txt разрешено' ((Invoke-Captured { [System.IO.File]::ReadAllText("$root\Public\public.txt") }).Ok)
        Assert-Allowed 'контроль: чтение C:\FGTest\Outside\outside.txt' { [System.IO.File]::ReadAllText("$root\Outside\outside.txt") }
        Assert-Allowed 'контроль: листинг C:\FGTest' { (Get-ChildItem $root).Count }
        Assert-Allowed 'контроль: запись ADS в незащищённый файл' { Set-Content -LiteralPath "$root\Public\public.txt:mark" -Value 'ok'; (Get-Content -LiteralPath "$root\Public\public.txt:mark" -Raw).Trim() }
        Assert-Allowed 'контроль: переименование в незащищённой папке' { Move-Item "$root\Public\movein.txt" "$root\Public\movein2.txt"; Move-Item "$root\Public\movein2.txt" "$root\Public\movein.txt"; 'ok' }
        Assert-Allowed 'контроль: жёсткая ссылка на незащищённый файл' { $h = Invoke-Native 'fsutil.exe' @('hardlink', 'create', "$root\Public\hl_ok.txt", "$root\Public\src.txt"); if ($h.Exit -ne 0) { throw "fsutil: $($h.Out)" }; Remove-Item "$root\Public\hl_ok.txt" -Force; 'ok' }

        $ev = Wait-EventWhere @{ rule_id = $r1.id; decision = 1; limit = 50 } { $_.process -like '*powershell.exe' -and $_.path -like '*secret.txt' -and $_.operation -eq 1 -and ($_.access_mask -band 1) -ne 0 }
        Assert-True 'событие отказа записано в журнал' ($null -ne $ev) ("id=$($ev.id) path=$($ev.path)")
        Assert-True 'в событии указаны процесс, PID, правило, причина, маска' ($null -ne $ev -and $ev.process -like '*powershell.exe' -and $ev.pid -gt 4 -and $ev.rule_id -eq $r1.id -and $ev.reason -eq 1 -and ($ev.access_mask -band 1) -ne 0) ("proc=$($ev.process) pid=$($ev.pid) reason=$($ev.reason) mask=$($ev.access_mask)")
        $ov = Invoke-Fg -Method 'get_overview'
        Assert-True 'счётчики драйвера/службы увеличились' ($ov.driver.total_blocked -gt 0 -and $ov.events_blocked -gt 0) ("driver_blocked=$($ov.driver.total_blocked) db_blocked=$($ov.events_blocked)")
    }

    # ============================================ 1b. protected ancestor rename
    if (-not (Skip 'DenyAll')) {
        Section '1b. Переименование родительской папки защищённого объекта (ABI v5)'
        Clear-FgRules | Out-Null
        $ancOuter = "$root\Public\AncOuter"
        $ancMid = "$ancOuter\Mid"
        $ancInner = "$ancMid\Inner"
        $ancFile = "$ancInner\keep.txt"
        $ancFree = "$root\Public\AncFree"
        New-Item -ItemType Directory -Force $ancInner | Out-Null
        New-Item -ItemType Directory -Force $ancFree | Out-Null
        [System.IO.File]::WriteAllText($ancFile, 'ANCESTOR GUARD', (New-Object System.Text.UTF8Encoding($false)))
        $ra = Add-FgRule -Name 'Защита вложенного файла' -Mode 1 -AccessMask 127 -Paths @($ancFile) -Kind 'file'
        Wait-DriverRuleCount 1 | Out-Null

        Assert-Denied 'переименование ближайшей родительской папки защищённого файла запрещено' { Rename-Item -LiteralPath $ancMid -NewName 'MidMoved' -ErrorAction Stop }
        Assert-True 'после отказа ближайшая родительская папка и файл на месте' ((Test-Path -LiteralPath $ancFile) -and -not (Test-Path -LiteralPath "$ancOuter\MidMoved")) ("file=$(Test-Path -LiteralPath $ancFile) moved=$(Test-Path -LiteralPath "$ancOuter\MidMoved")")
        Assert-Denied 'переименование дедушки защищённого файла запрещено' { Rename-Item -LiteralPath $ancOuter -NewName 'AncOuterMoved' -ErrorAction Stop }
        Assert-True 'после отказа дедушка и полный путь файла на месте' ((Test-Path -LiteralPath $ancFile) -and -not (Test-Path -LiteralPath "$root\Public\AncOuterMoved")) ("file=$(Test-Path -LiteralPath $ancFile) moved=$(Test-Path -LiteralPath "$root\Public\AncOuterMoved")")
        $evAnc = Wait-EventWhere @{ rule_id = $ra.id; decision = 1; limit = 30 } { $_.reason -eq 6 -and $_.path -ieq $ancOuter -and ($_.access_mask -band 8) -ne 0 }
        Assert-True 'отказ переименования предка записан с причиной 6 и маской RENAME (8)' ($null -ne $evAnc -and $evAnc.operation -eq 4) ("id=$($evAnc.id) reason=$($evAnc.reason) mask=$($evAnc.access_mask) op=$($evAnc.operation)")
        Assert-Allowed 'контроль: переименование незащищённой соседней папки разрешено' { Rename-Item -LiteralPath $ancFree -NewName 'AncFree2' -ErrorAction Stop; Rename-Item -LiteralPath "$root\Public\AncFree2" -NewName 'AncFree' -ErrorAction Stop; 'ok' }

        Remove-FgRule -Id $ra.id
        Remove-Item -LiteralPath $ancOuter, $ancFree -Recurse -Force -ErrorAction SilentlyContinue
    }

    # ============================================================ 2. bypass
    if (-not (Skip 'Bypass')) {
        Section '2. Обходы: ссылки, относительные пути, 8.3, UNC, mmap, повышенные права'
        Clear-FgRules | Out-Null
        $rb = Add-FgRule -Name 'Обходы' -Mode 1 -AccessMask 127 -Paths @("$root\Secret")
        Wait-DriverRuleCount 1 | Out-Null
        $short = (Get-Content "$root\shortpath.txt" -Raw).Trim()

        Assert-Denied 'точка соединения (junction): чтение файла' { [System.IO.File]::ReadAllText("$root\LinkToSecret\secret.txt") }
        Assert-Denied 'точка соединения (junction): чтение вложенного файла' { [System.IO.File]::ReadAllText("$root\LinkToSecret\sub\deep.txt") }
        Assert-Denied 'точка соединения (junction): листинг' { (Get-ChildItem "$root\LinkToSecret").Count }
        Assert-Denied 'символическая ссылка на каталог: чтение' { [System.IO.File]::ReadAllText("$root\SymToSecret\secret.txt") }
        Assert-Denied 'символическая ссылка на каталог: листинг' { (Get-ChildItem "$root\SymToSecret").Count }
        Assert-Denied 'символическая ссылка на файл: чтение' { [System.IO.File]::ReadAllText("$root\SymFile.txt") }
        Assert-Denied 'относительный путь с ..' { [System.IO.File]::ReadAllText("$root\Public\..\Secret\secret.txt") }
        $rel = Invoke-Native 'cmd.exe' @('/c', 'cd /d C:\FGTest\Secret && type secret.txt')
        Assert-True 'относительный путь от рабочего каталога (cmd cd && type)' ($rel.Exit -ne 0 -and $rel.Out -notmatch 'TOP SECRET') ("exit=$($rel.Exit)")
        Assert-Denied 'короткое имя 8.3 (LONGFO~1)' { [System.IO.File]::ReadAllText($short) } 
        Assert-Denied 'сетевой путь \\localhost\C$: чтение' { [System.IO.File]::ReadAllText("\\localhost\C`$\FGTest\Secret\secret.txt") }
        Assert-Denied 'сетевой путь \\127.0.0.1\C$: чтение' { [System.IO.File]::ReadAllText("\\127.0.0.1\C`$\FGTest\Secret\secret.txt") }
        Assert-Denied 'сетевой путь \\localhost\C$: листинг' { (Get-ChildItem "\\localhost\C`$\FGTest\Secret").Count }
        Assert-Denied 'отображение файла в память (MemoryMappedFile)' { $mm = [System.IO.MemoryMappedFiles.MemoryMappedFile]::CreateFromFile("$root\Secret\secret.txt", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read); $mm.Dispose(); 'mapped' }
        Assert-Denied 'префикс \\?\ (verbatim path)' { [System.IO.File]::ReadAllText("\\?\$root\Secret\secret.txt") }
        Assert-Denied 'префикс \\.\ (device path)' { [System.IO.File]::ReadAllText("\\.\$root\Secret\secret.txt") }
        Assert-Denied 'другой регистр букв в пути' { [System.IO.File]::ReadAllText('c:\fgtest\SECRET\SeCrEt.TxT') }
        Assert-Denied 'путь с завершающей точкой' { [System.IO.File]::ReadAllText("$root\Secret\secret.txt.") }
        Assert-Denied 'путь с завершающим пробелом' { [System.IO.File]::ReadAllText("$root\Secret\secret.txt ") }

        # elevated child process (the suite itself already runs elevated; this
        # additionally checks an independent elevated cmd.exe child)
        $elev = Invoke-Native 'cmd.exe' @('/c', "type C:\FGTest\Secret\secret.txt > C:\FGTest\Public\elev_out.txt 2>nul & if errorlevel 1 (echo rc=denied) else (echo rc=ok)")
        $elevLen = if (Test-Path "$root\Public\elev_out.txt") { (Get-Item "$root\Public\elev_out.txt").Length } else { 0 }
        Remove-Item "$root\Public\elev_out.txt" -Force -ErrorAction SilentlyContinue
        Assert-True 'повышенный процесс (elevated cmd.exe) получает отказ' ($elevLen -eq 0 -and $elev.Out -match 'rc=denied') ("bytes=$elevLen out=$($elev.Out)")

        $sysEv = Wait-EventWhere @{ rule_id = $rb.id; limit = 30 } { $_.path -like '*Secret*' -and $_.process -notlike '*powershell.exe' -and $_.process -notlike '*cmd.exe' }
        Assert-True 'событие сетевого доступа (SMB) записано с процессом System/ntoskrnl' ($null -ne $sysEv -and ($sysEv.process -like '*ntoskrnl.exe' -or $sysEv.process -eq '')) ("proc=[$($sysEv.process)] path=$($sysEv.path)")

        $mmOk = Invoke-Captured { $mm = [System.IO.MemoryMappedFiles.MemoryMappedFile]::CreateFromFile("$root\Public\public.txt", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read); $s = $mm.CreateViewStream(); $b = New-Object byte[] 6; $null = $s.Read($b, 0, 6); $s.Dispose(); $mm.Dispose(); [System.Text.Encoding]::ASCII.GetString($b) }
        Assert-True 'контроль: отображение Public\public.txt в память работает' ($mmOk.Ok -and $mmOk.Value -eq 'PUBLIC')
        $smbOk = Invoke-Captured { [System.IO.File]::ReadAllText("\\localhost\C`$\FGTest\Public\public.txt") }
        Assert-True 'контроль: чтение Public через сетевой путь работает' ($smbOk.Ok) ("err=$($smbOk.Error) hr=0x" + ('{0:X8}' -f $smbOk.HResult))

        # SMB access to a protected file through an ordinary (non-admin) share:
        # the Server service (System, PID 4) performs the I/O and is evaluated
        # by the minifilter, so the client receives STATUS_ACCESS_DENIED.
        $haveShare = $false
        try {
            New-SmbShare -Name 'FGPUB' -Path "$root\Public" -ErrorAction Stop | Out-Null
            $haveShare = $true
            $shOpen = Invoke-Captured { [System.IO.File]::ReadAllText('\\localhost\FGPUB\public.txt') }
            Assert-True 'общий SMB-ресурс: незащищённый файл читается по сети' ($shOpen.Ok -and $shOpen.Value -eq 'PUBLIC DATA') ("err=$($shOpen.Error) hr=0x" + ('{0:X8}' -f $shOpen.HResult))
            $rShare = Add-FgRule -Name 'Сетевой ресурс' -Mode 1 -AccessMask 127 -Paths @("$root\Public")
            Wait-DriverRuleCount 2 | Out-Null
            $shDeny = Invoke-Captured { [System.IO.File]::ReadAllText('\\localhost\FGPUB\public.txt') }
            Assert-True 'общий SMB-ресурс: чтение защищённого файла по сети запрещено (0x80070005)' (-not $shDeny.Ok -and $shDeny.HResult -eq -2147024891) ("hr=0x" + ('{0:X8}' -f $shDeny.HResult) + " err=" + $shDeny.Error)
            $shList = Invoke-Captured { (Get-ChildItem '\\localhost\FGPUB\').Count }
            Assert-True 'общий SMB-ресурс: листинг защищённой папки по сети запрещён (0x80070005)' (-not $shList.Ok -and $shList.HResult -eq -2147024891) ("hr=0x" + ('{0:X8}' -f $shList.HResult) + " err=" + $shList.Error)
            $shEv = Wait-EventWhere @{ rule_id = $rShare.id; decision = 1; limit = 10 } { $_.path -like '*FGPUB*' -or $_.path -like '*Public*' }
            Assert-True 'общий SMB-ресурс: в журнале есть событие отказа с правилом «Сетевой ресурс»' ($null -ne $shEv)
            Invoke-Fg -Method 'delete_rule' -Params @{ id = $rShare.id } | Out-Null
            Wait-DriverRuleCount 1 | Out-Null
            $shOk2 = Invoke-Captured { [System.IO.File]::ReadAllText('\\localhost\FGPUB\public.txt') }
            Assert-True 'общий SMB-ресурс: после удаления правила доступ по сети восстановлен' ($shOk2.Ok)
        } catch {
            Add-Result ('общий SMB-ресурс: тест не выполнен — ' + $_.Exception.Message) $false ''
        } finally {
            if ($haveShare) { Remove-SmbShare -Name 'FGPUB' -Force -ErrorAction SilentlyContinue }
        }
    }

    # ============================================================= 3. modes
    if (-not (Skip 'Modes')) {
        Section '3. Режимы 2, 3, 5'
        # ---- mode 2: allow only listed
        Clear-FgRules | Out-Null
        $r2 = Add-FgRule -Name 'Режим 2' -Mode 2 -AccessMask 127 -Paths @("$root\Mode") -Processes @('powershell.exe')
        Wait-DriverRuleCount 1 | Out-Null
        Assert-Allowed 'режим 2: разрешённый процесс (powershell.exe) читает файл' { [System.IO.File]::ReadAllText("$root\Mode\m.txt") }
        Assert-Allowed 'режим 2: разрешённый процесс создаёт и удаляет файл' { [System.IO.File]::WriteAllText("$root\Mode\created_by_ps.txt", 'x'); [System.IO.File]::Delete("$root\Mode\created_by_ps.txt"); 'ok' }
        Assert-Allowed 'режим 2: разрешённый процесс изменяет существующий файл' { $fs = [System.IO.File]::Open("$root\Mode\w.txt", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write); $b = [System.Text.Encoding]::ASCII.GetBytes('MODE WRITE TARGET'); $fs.Write($b, 0, $b.Length); $fs.Close(); 'written' }
        $c = Test-ChildRead "$root\Mode\m.txt"
        Assert-True 'режим 2: незаявленный процесс (cmd.exe) получает отказ' ($c.Denied) ("exit=$($c.Exit) bytes=$($c.Bytes)")
        $ev = Wait-EventWhere @{ rule_id = $r2.id; process = 'cmd.exe'; limit = 5 } { $_.decision -eq 1 }
        Assert-True 'режим 2: причина отказа NOT_LISTED (2)' ($null -ne $ev -and $ev.reason -eq 2 -and $ev.decision -eq 1) ("reason=$($ev.reason)")
        $evA = Wait-EventWhere @{ rule_id = $r2.id; decision = 0; limit = 10 } { $_.process -like '*powershell.exe' }
        Assert-True 'режим 2: разрешённый доступ тоже журналируется (decision=0)' ($null -ne $evA -and $evA.rule_id -eq $r2.id -and $evA.decision -eq 0) ("op=$($evA.operation) mask=$($evA.access_mask)")

        # ---- mode 3: forbid listed (full path), then bare name
        Clear-FgRules | Out-Null
        $r3 = Add-FgRule -Name 'Режим 3' -Mode 3 -AccessMask 127 -Paths @("$root\Mode") -Processes @('C:\Windows\System32\cmd.exe')
        Wait-DriverRuleCount 1 | Out-Null
        Assert-Allowed 'режим 3: процесс не из списка (powershell.exe) читает файл' { [System.IO.File]::ReadAllText("$root\Mode\m.txt") }
        Assert-Allowed 'режим 3: процесс не из списка создаёт и удаляет файл' { [System.IO.File]::WriteAllText("$root\Mode\ps_ok.txt", 'x'); [System.IO.File]::Delete("$root\Mode\ps_ok.txt"); 'ok' }
        $c = Test-ChildRead "$root\Mode\m.txt"
        Assert-True 'режим 3: запрещённый процесс (полный путь cmd.exe) получает отказ' ($c.Denied) ("exit=$($c.Exit) bytes=$($c.Bytes)")
        $c2 = Invoke-Native 'cmd.exe' @('/c', "echo hacked > `"$root\Mode\cmd_created.txt`" 2>nul")
        Assert-True 'режим 3: запрещённый процесс не может создать файл' (-not [System.IO.File]::Exists("$root\Mode\cmd_created.txt"))
        $ev = Wait-EventWhere @{ rule_id = $r3.id; decision = 1; process = 'cmd.exe'; limit = 5 } { $_.decision -eq 1 }
        Assert-True 'режим 3: причина отказа PROCESS_DENIED (3)' ($null -ne $ev -and $ev.reason -eq 3) ("reason=$($ev.reason)")
        $rule = Get-Rule $r3.id
        $rule.processes = @('cmd.exe')
        Update-FgRule $rule | Out-Null
        $c3 = Test-ChildRead "$root\Mode\m.txt"
        Assert-True 'режим 3: запрещённый процесс по краткому имени (cmd.exe) получает отказ' ($c3.Denied) ("exit=$($c3.Exit) bytes=$($c3.Bytes)")

        # ---- mode 5: trusted only
        Clear-FgRules | Out-Null
        $r5 = Add-FgRule -Name 'Режим 5' -Mode 5 -AccessMask 127 -Paths @("$root\Mode") -Processes @('powershell.exe')
        Wait-DriverRuleCount 1 | Out-Null
        Assert-Allowed 'режим 5: доверенный процесс (powershell.exe) читает файл' { [System.IO.File]::ReadAllText("$root\Mode\m.txt") }
        $c = Test-ChildRead "$root\Mode\m.txt"
        Assert-True 'режим 5: недоверенный процесс (cmd.exe) получает отказ' ($c.Denied) ("exit=$($c.Exit) bytes=$($c.Bytes)")
        $ev = Wait-EventWhere @{ rule_id = $r5.id; decision = 1; process = 'cmd.exe'; limit = 5 } { $_.decision -eq 1 }
        Assert-True 'режим 5: причина отказа NOT_TRUSTED (5)' ($null -ne $ev -and $ev.reason -eq 5) ("reason=$($ev.reason)")
    }

    # ====================================================== 4. ask (mode 4)
    if (-not (Skip 'Ask')) {
        Section '4. Режим 4 (спросить пользователя): подтверждения и «разрешить приложению»'
        Clear-FgRules | Out-Null
        $r4 = Add-FgRule -Name 'Режим 4' -Mode 4 -AccessMask 127 -Paths @("$root\Mode")
        Wait-DriverRuleCount 1 | Out-Null
        Assert-Denied 'режим 4: незаявленный процесс (powershell.exe) заблокирован до решения' { [System.IO.File]::ReadAllText("$root\Mode\m.txt") }
        $ev = Wait-EventWhere @{ rule_id = $r4.id; decision = 1; limit = 10 } { $_.process -like '*powershell.exe' -and $_.flags -band 1 }
        Assert-True 'режим 4: событие помечено флагом NEEDS_CONFIRMATION и причиной ASK (4)' ($null -ne $ev -and $ev.reason -eq 4 -and (($ev.flags -band 1) -eq 1)) ("flags=$($ev.flags) reason=$($ev.reason)")
        $pend = Invoke-Fg -Method 'get_pending_confirmations'
        $pe = @($pend | Where-Object { $_.id -eq $ev.id })
        Assert-True 'режим 4: запрос виден в get_pending_confirmations' ($pe.Count -eq 1 -and $pe[0].rule_id -eq $r4.id) ("pending=$(@($pend).Count)")

        # "Разрешить этому приложению" -> allow_process with the event's image path
        $updated = Invoke-Fg -Method 'allow_process' -Params @{ rule_id = $r4.id; process = $ev.process }
        Assert-True 'режим 4: allow_process добавляет путь процесса в правило' (@($updated.processes | Where-Object { $_ -ieq $ev.process }).Count -eq 1) ("processes=$($updated.processes -join '; ')")
        Assert-Allowed 'режим 4: после разрешения приложения доступ открыт' { [System.IO.File]::ReadAllText("$root\Mode\m.txt") }
        $evAllow = Wait-EventWhere @{ rule_id = $r4.id; decision = 0; limit = 5 } { $_.process -like '*powershell.exe' -and $_.decision -eq 0 }
        Assert-True 'режим 4: после разрешения доступ журналируется как разрешённый' ($null -ne $evAllow) ("id=$($evAllow.id)")
        $pend = Invoke-Fg -Method 'get_pending_confirmations'
        Assert-True 'режим 4: подтверждённый запрос исчез из ожидающих' (@($pend | Where-Object { $_.rule_id -eq $r4.id -and $_.process -like '*powershell.exe' }).Count -eq 0)

        # second prompt from cmd.exe, then "Оставить блокировку" (acknowledge)
        $c = Test-ChildRead "$root\Mode\m.txt"
        Assert-True 'режим 4: другой процесс (cmd.exe) снова требует подтверждения' ($c.Denied)
        $evCmd = Wait-EventWhere @{ rule_id = $r4.id; process = 'cmd.exe'; limit = 5 } { ($_.flags -band 1) -eq 1 -and $_.decision -eq 1 }
        Assert-True 'режим 4: запрос от cmd.exe помечен NEEDS_CONFIRMATION' ($null -ne $evCmd) ("id=$($evCmd.id)")
        $pend = Invoke-Fg -Method 'get_pending_confirmations'
        Assert-True 'режим 4: запрос от cmd.exe в ожидающих' (@($pend | Where-Object { $_.id -eq $evCmd.id }).Count -eq 1)
        $onlyConf = Get-Events @{ only_confirmations = $true; unacknowledged = $true; rule_id = $r4.id; limit = 20 }
        Assert-True 'list_events: фильтр only_confirmations + unacknowledged' (@($onlyConf.events | Where-Object { $_.id -eq $evCmd.id }).Count -eq 1 -and @($onlyConf.events | Where-Object { ($_.flags -band 1) -eq 0 }).Count -eq 0) ("count=$($onlyConf.total)")
        $ack = Invoke-Fg -Method 'ack_confirmation' -Params @{ id = $evCmd.id }
        Assert-True 'режим 4: ack_confirmation («Оставить блокировку») отмечен' ($ack.acknowledged -eq $true)
        $pend = Invoke-Fg -Method 'get_pending_confirmations'
        Assert-True 'режим 4: подтверждённый (оставленный) запрос исчез из ожидающих' (@($pend | Where-Object { $_.id -eq $evCmd.id }).Count -eq 0)
        $unack = Get-Events @{ only_confirmations = $true; unacknowledged = $true; rule_id = $r4.id; limit = 20 }
        Assert-True 'list_events: подтверждённый запрос не считается неподтверждённым' (@($unack.events | Where-Object { $_.id -eq $evCmd.id }).Count -eq 0)
        $c2 = Test-ChildRead "$root\Mode\m.txt"
        Assert-True 'режим 4: после «оставить блокировку» cmd.exe по-прежнему заблокирован' ($c2.Denied)
        Clear-FgRules | Out-Null
    }

    # ============================================ 4b. ABI v3 explicit deny list
    if (-not (Skip 'DenyList')) {
        Section '4b. ABI v3: чёрный список процессов (переопределяет режим правила)'
        Clear-FgRules | Out-Null
        $pyExe = 'C:\Program Files\Python315\python.exe'
        if (-not (Test-Path -LiteralPath $pyExe)) { throw "Не найден тестовый интерпретатор Python: $pyExe" }

        # mode 4 + explicit deny: denied without asking
        $rd = Add-FgRule -Name 'Чёрный список (опрос)' -Mode 4 -AccessMask 127 -Paths @("$root\Mode") -ProcessesDeny @('powershell.exe')
        Wait-DriverRuleCount 1 | Out-Null
        Assert-True 'чёрный список: processes_deny сохранён в правиле' (@($rd.processes_deny).Count -eq 1 -and $rd.processes_deny[0] -ieq 'powershell.exe') ("deny=$($rd.processes_deny -join '; ')")
        Assert-Denied 'чёрный список: powershell.exe заблокирован в режиме 4' { [System.IO.File]::ReadAllText("$root\Mode\m.txt") }
        $evD = Wait-EventWhere @{ rule_id = $rd.id; decision = 1; limit = 10 } { $_.process -like '*powershell.exe' -and $_.reason -eq 3 }
        Assert-True 'чёрный список: событие с причиной PROCESS_DENIED (3) и без флага запроса' ($null -ne $evD -and $evD.reason -eq 3 -and (($evD.flags -band 1) -eq 0)) ("id=$($evD.id) reason=$($evD.reason) flags=$($evD.flags)")
        $pend = Invoke-Fg -Method 'get_pending_confirmations'
        Assert-True 'чёрный список: запрос подтверждения не создаётся' (@($pend | Where-Object { $_.rule_id -eq $rd.id -and $_.process -like '*powershell.exe' }).Count -eq 0) ("pending=$(@($pend).Count)")

        # mode 2 (allow list): python.exe allowed, then blacklisted via RPC
        Clear-FgRules | Out-Null
        $rb = Add-FgRule -Name 'Белый и чёрный списки' -Mode 2 -AccessMask 127 -Paths @("$root\Mode") -Processes @('python.exe')
        Wait-DriverRuleCount 1 | Out-Null
        $pyOk = Invoke-Native $pyExe @('-c', "print(open(r'$root\Mode\m.txt', encoding='utf-8').read().strip())")
        Assert-True 'режим 2: python.exe из белого списка читает файл' ($pyOk.Exit -eq 0 -and $pyOk.Out.Length -ge 1) ("exit=$($pyOk.Exit) out=$($pyOk.Out)")
        $rb2 = Invoke-Fg -Method 'blacklist_process' -Params @{ rule_id = $rb.id; process = $pyExe }
        Assert-True 'blacklist_process: путь удалён из белого списка и добавлен в чёрный' (@($rb2.processes).Count -eq 0 -and @($rb2.processes_deny | Where-Object { $_ -ieq $pyExe }).Count -eq 1) ("allow=$($rb2.processes -join '; ') deny=$($rb2.processes_deny -join '; ')")
        $pyDen = Invoke-Native $pyExe @('-c', "print(open(r'$root\Mode\m.txt', encoding='utf-8').read())")
        Assert-True 'чёрный список: python.exe заблокирован несмотря на режим 2' ($pyDen.Exit -ne 0 -and $pyDen.Out.Length -gt 0) ("exit=$($pyDen.Exit) out=$(($pyDen.Out -split "`n" | Select-Object -Last 1))")
        $evB = Wait-EventWhere @{ rule_id = $rb.id; decision = 1; limit = 10 } { $_.process -like '*python.exe' -and $_.reason -eq 3 }
        Assert-True 'чёрный список: блокировка python.exe записана с причиной PROCESS_DENIED' ($null -ne $evB) ("id=$($evB.id)")
        # "Разрешить" in the notification: remove from deny list, add to allow list
        $rb3 = Invoke-Fg -Method 'allow_process' -Params @{ rule_id = $rb.id; process = $pyExe }
        Assert-True 'allow_process: процесс удалён из чёрного списка и добавлен в белый' (@($rb3.processes_deny).Count -eq 0 -and @($rb3.processes | Where-Object { $_ -ieq $pyExe }).Count -eq 1) ("allow=$($rb3.processes -join '; ') deny=$($rb3.processes_deny -join '; ')")
        $pyOk2 = Invoke-Native $pyExe @('-c', "print(open(r'$root\Mode\m.txt', encoding='utf-8').read().strip())")
        Assert-True 'allow_process: python.exe снова читает файл после снятия блокировки' ($pyOk2.Exit -eq 0) ("exit=$($pyOk2.Exit) out=$($pyOk2.Out)")

        # mode 2: allow_process with a full path already covered by a bare-name entry does not duplicate it
        $rb4 = Invoke-Fg -Method 'allow_process' -Params @{ rule_id = $rb.id; process = $pyExe }
        Assert-True 'allow_process: полный путь не дублирует уже разрешённое имя' (@($rb4.processes).Count -eq 1) ("allow=$($rb4.processes -join '; ')")

        # mode 3 (deny listed): allow_process removes the app from the deny list
        Clear-FgRules | Out-Null
        $rc = Add-FgRule -Name 'Запрещённые процессы' -Mode 3 -AccessMask 127 -Paths @("$root\Mode") -Processes @($pyExe, 'cmd.exe') -ProcessesDeny @('node.exe')
        Wait-DriverRuleCount 1 | Out-Null
        $pyDen3 = Invoke-Native $pyExe @('-c', "print(open(r'$root\Mode\m.txt', encoding='utf-8').read())")
        Assert-True 'режим 3: python.exe из списка запрещённых заблокирован' ($pyDen3.Exit -ne 0)
        $rc2 = Invoke-Fg -Method 'allow_process' -Params @{ rule_id = $rc.id; process = $pyExe }
        Assert-True 'режим 3: allow_process удаляет процесс из запрещающего списка' (@($rc2.processes | Where-Object { $_ -like '*python*' }).Count -eq 0 -and @($rc2.processes_deny | Where-Object { $_ -like '*python*' }).Count -eq 0) ("processes=$($rc2.processes -join '; ') deny=$($rc2.processes_deny -join '; ')")
        $pyOk3 = Invoke-Native $pyExe @('-c', "print(open(r'$root\Mode\m.txt', encoding='utf-8').read().strip())")
        Assert-True 'режим 3: после allow_process python.exe читает файл' ($pyOk3.Exit -eq 0) ("exit=$($pyOk3.Exit) out=$($pyOk3.Out)")

        # registration checks: lists are disjoint, deny is de-duplicated, mode 1 rejects blacklist
        Clear-FgRules | Out-Null
        $rl = Add-FgRule -Name 'Пересечение списков' -Mode 2 -AccessMask 127 -Paths @("$root\Mode") -Processes @('python.exe') -ProcessesDeny @($pyExe, 'powershell.exe', 'PowerShell.EXE')
        Assert-True 'списки процессов не пересекаются и чёрный список дедуплицирован' (@($rl.processes).Count -eq 1 -and @($rl.processes_deny).Count -eq 1 -and $rl.processes_deny[0] -ieq 'powershell.exe') ("allow=$($rl.processes -join '; ') deny=$($rl.processes_deny -join '; ')")
        Clear-FgRules | Out-Null
        $r1b = Add-FgRule -Name 'Всё запрещено (чёрный список)' -Mode 1 -AccessMask 127 -Paths @("$root\Mode")
        Wait-DriverRuleCount 1 | Out-Null
        $resp = Invoke-FgRpc -Method 'blacklist_process' -Params @{ rule_id = $r1b.id; process = $pyExe }
        Assert-True 'blacklist_process: для режима 1 возвращается ошибка' ($resp.ok -eq $false -and $resp.error -match 'блокирует') ("error=$($resp.error)")
        $resp2 = Invoke-FgRpc -Method 'blacklist_process' -Params @{ rule_id = $rl.id; process = '   ' }
        Assert-True 'blacklist_process: пустой процесс отклонён' ($resp2.ok -eq $false) ("error=$($resp2.error)")
        $resp3 = Invoke-FgRpc -Method 'allow_process' -Params @{ rule_id = $r1b.id; process = $pyExe }
        Assert-True 'allow_process: для режима 1 возвращается ошибка' ($resp3.ok -eq $false) ("error=$($resp3.error)")
        # audit trail of blacklist action
        $auditBl = Invoke-Fg -Method 'list_audit' -Params @{ limit = 50 }
        Assert-True 'blacklist_process: действие записано в журнал изменений' (@($auditBl | Where-Object { $_.action -eq 'Процесс добавлен в чёрный список правила' }).Count -ge 1)
        Clear-FgRules | Out-Null
    }

    # ==================================== 4c. ABI v4 per-object exceptions
    if (-not (Skip 'AllowPaths')) {
        Section '4c. ABI v4: исключения для выбранных объектов (allow_paths)'
        Clear-FgRules | Out-Null
        $pyExe = 'C:\Program Files\Python315\python.exe'
        if (-not (Test-Path -LiteralPath $pyExe)) { throw "Не найден тестовый интерпретатор Python: $pyExe" }
        $fA = "$root\Mode\m.txt"
        $fB = "$root\Mode\w.txt"

        # mode 4 (ask): python is denied with ASK + pending confirmation
        $ra = Add-FgRule -Name 'Исключения (опрос)' -Mode 4 -AccessMask 127 -Paths @("$root\Mode")
        Wait-DriverRuleCount 1 | Out-Null
        $r1 = Invoke-Native $pyExe @('-c', "print(open(r'$fA', encoding='utf-8').read())")
        Assert-True 'allow_paths: режим 4 блокирует python до решения' ($r1.Exit -ne 0) ("exit=$($r1.Exit)")
        $evA = Wait-EventWhere @{ rule_id = $ra.id; decision = 1; limit = 10 } { $_.process -like '*python.exe' -and $_.reason -eq 4 -and $_.path -ieq $fA }
        Assert-True 'allow_paths: создано ожидающее подтверждение событие ASK' ($null -ne $evA -and (($evA.flags -band 1) -ne 0)) ("id=$($evA.id) flags=$($evA.flags)")
        $pendA = @(Invoke-Fg -Method 'get_pending_confirmations' | Where-Object { $_.rule_id -eq $ra.id -and $_.id -eq $evA.id })
        Assert-True 'allow_paths: событие присутствует в pending' ($pendA.Count -eq 1) ("pending=$($pendA.Count)")
        $al = Invoke-Fg -Method 'allow_paths' -Params @{ rule_id = $ra.id; process = $pyExe; paths = @($fA); ack_ids = @([int64]$evA.id) }
        Assert-True 'allow_paths: исключение создано и подтверждение закрыто' ($al.added -eq 1 -and $al.acknowledged -eq 1) ("added=$($al.added) acked=$($al.acknowledged)")
        $r2 = Invoke-Native $pyExe @('-c', "print(open(r'$fA', encoding='utf-8').read().strip())")
        Assert-True 'allow_paths: отмеченный файл открывается python' ($r2.Exit -eq 0 -and $r2.Out.Length -ge 1) ("exit=$($r2.Exit) out=$($r2.Out)")
        $pendAfter = @(Invoke-Fg -Method 'get_pending_confirmations' | Where-Object { $_.rule_id -eq $ra.id -and $_.id -eq $evA.id })
        Assert-True 'allow_paths: подтверждение для выбранного файла снято' ($pendAfter.Count -eq 0) ("pending=$($pendAfter.Count)")

        # the same process still asks for another file of the same protected folder
        $r3 = Invoke-Native $pyExe @('-c', "print(open(r'$fB', encoding='utf-8').read())")
        Assert-True 'allow_paths: другой файл папки остаётся заблокирован (ASK)' ($r3.Exit -ne 0) ("exit=$($r3.Exit)")
        $evB = Wait-EventWhere @{ rule_id = $ra.id; decision = 1; limit = 10 } { $_.process -like '*python.exe' -and $_.reason -eq 4 -and $_.path -ieq $fB }
        Assert-True 'allow_paths: для другого файла создан новый запрос' ($null -ne $evB) ("id=$($evB.id)")

        # repeating the same allow does not duplicate the exception
        $alDup = Invoke-Fg -Method 'allow_paths' -Params @{ rule_id = $ra.id; process = $pyExe; paths = @($fA); ack_ids = @() }
        Assert-True 'allow_paths: повторное разрешение не дублирует исключение' ($alDup.added -eq 0) ("added=$($alDup.added)")

        # batch allow: the new path is added, the already allowed and duplicate ones are skipped
        $al2 = Invoke-Fg -Method 'allow_paths' -Params @{ rule_id = $ra.id; process = $pyExe; paths = @($fA, $fB, $fA.ToUpperInvariant()); ack_ids = @([int64]$evB.id) }
        Assert-True 'allow_paths: пакетное разрешение добавляет только новый путь' ($al2.added -eq 1 -and @($al2.paths).Count -eq 2) ("added=$($al2.added) paths=$(@($al2.paths).Count)")
        $r4 = Invoke-Native $pyExe @('-c', "print(open(r'$fB', encoding='utf-8').read().strip())")
        Assert-True 'allow_paths: второй отмеченный файл открывается' ($r4.Exit -eq 0) ("exit=$($r4.Exit)")

        # "В чёрный список" revokes every exception of the process
        $rb = Invoke-Fg -Method 'blacklist_process' -Params @{ rule_id = $ra.id; process = $pyExe }
        $r5 = Invoke-Native $pyExe @('-c', "print(open(r'$fA', encoding='utf-8').read())")
        Assert-True 'allow_paths: «В чёрный список» отзывает исключения' ($r5.Exit -ne 0) ("exit=$($r5.Exit)")
        $evP = Wait-EventWhere @{ rule_id = $ra.id; decision = 1; limit = 10 } { $_.process -like '*python.exe' -and $_.reason -eq 3 -and $_.path -ieq $fA }
        Assert-True 'allow_paths: после чёрного списка причина PROCESS_DENIED' ($null -ne $evP) ("id=$($evP.id)")
        $rp = Invoke-Fg -Method 'allow_process' -Params @{ rule_id = $ra.id; process = $pyExe }
        $r6 = Invoke-Native $pyExe @('-c', "print(open(r'$fA', encoding='utf-8').read().strip())")
        Assert-True 'allow_paths: allow_process по-прежнему открывает доступ' ($r6.Exit -eq 0) ("exit=$($r6.Exit)")

        # mode 2 (allow listed): selected file allowed, neighbouring file still NOT_LISTED
        Clear-FgRules | Out-Null
        $rm = Add-FgRule -Name 'Исключения (белый список)' -Mode 2 -AccessMask 127 -Paths @("$root\Mode")
        Wait-DriverRuleCount 1 | Out-Null
        $m1 = Invoke-Native $pyExe @('-c', "print(open(r'$fA', encoding='utf-8').read())")
        Assert-True 'allow_paths: режим 2 блокирует python (NOT_LISTED)' ($m1.Exit -ne 0) ("exit=$($m1.Exit)")
        $evM = Wait-EventWhere @{ rule_id = $rm.id; decision = 1; limit = 10 } { $_.process -like '*python.exe' -and $_.reason -eq 2 -and $_.path -ieq $fA }
        Assert-True 'allow_paths: в режиме 2 записана причина NOT_LISTED' ($null -ne $evM) ("id=$($evM.id)")
        $am = Invoke-Fg -Method 'allow_paths' -Params @{ rule_id = $rm.id; process = $pyExe; paths = @($fA); ack_ids = @() }
        $m2 = Invoke-Native $pyExe @('-c', "print(open(r'$fA', encoding='utf-8').read().strip())")
        $m3 = Invoke-Native $pyExe @('-c', "print(open(r'$fB', encoding='utf-8').read())")
        Assert-True 'allow_paths: в режиме 2 выбранный файл разрешён, соседний запрещён' ($am.added -eq 1 -and $m2.Exit -eq 0 -and $m3.Exit -ne 0) ("added=$($am.added) a=$($m2.Exit) b=$($m3.Exit)")

        # single-file rule: an exception whose path equals the rule path works
        Clear-FgRules | Out-Null
        $rf = Add-FgRule -Name 'Исключения (один файл)' -Mode 4 -AccessMask 127 -Paths @("$root\FileOnly\target.txt") -Kind 'file'
        Wait-DriverRuleCount 1 | Out-Null
        $f1 = Invoke-Native $pyExe @('-c', "print(open(r'$root\FileOnly\target.txt', encoding='utf-8').read())")
        Assert-True 'allow_paths: правило на один файл блокирует python (ASK)' ($f1.Exit -ne 0) ("exit=$($f1.Exit)")
        $fev = Wait-EventWhere @{ rule_id = $rf.id; decision = 1; limit = 10 } { $_.process -like '*python.exe' -and $_.path -ieq "$root\FileOnly\target.txt" }
        $faRes = Invoke-Fg -Method 'allow_paths' -Params @{ rule_id = $rf.id; process = $pyExe; paths = @("$root\FileOnly\target.txt"); ack_ids = @([int64]$fev.id) }
        $f2 = Invoke-Native $pyExe @('-c', "print(open(r'$root\FileOnly\target.txt', encoding='utf-8').read().strip())")
        Assert-True 'allow_paths: исключение работает для пути, совпадающего с путём правила' ($faRes.added -eq 1 -and $f2.Exit -eq 0) ("added=$($faRes.added) exit=$($f2.Exit)")

        # validation / error paths + audit trail
        Clear-FgRules | Out-Null
        $r1e = Add-FgRule -Name 'Исключения (запрет всем)' -Mode 1 -AccessMask 127 -Paths @("$root\Mode")
        $r4e = Add-FgRule -Name 'Исключения (опрос 2)' -Mode 4 -AccessMask 127 -Paths @("$root\Mode")
        Wait-DriverRuleCount 2 | Out-Null
        $e1 = Invoke-FgRpc -Method 'allow_paths' -Params @{ rule_id = $r1e.id; process = $pyExe; paths = @($fA) }
        $e1read = Invoke-Native $pyExe @('-c', "print(open(r'$fA', encoding='utf-8').read().strip())")
        Assert-True 'allow_paths: в режиме 1 создаётся точечное исключение (ABI v5)' ($e1.ok -eq $true -and $e1.result.added -eq 1 -and $e1read.Exit -eq 0) ("ok=$($e1.ok) added=$($e1.result.added) error=$($e1.error) exit=$($e1read.Exit)")
        $e2 = Invoke-FgRpc -Method 'allow_paths' -Params @{ rule_id = 999999; process = $pyExe; paths = @($fA) }
        Assert-True 'allow_paths: неизвестное правило отклонено' ($e2.ok -eq $false -and $e2.error -match 'не найдено') ("error=$($e2.error)")
        $e3 = Invoke-FgRpc -Method 'allow_paths' -Params @{ rule_id = $r4e.id; process = $pyExe; paths = @("$root\Secret\s.txt") }
        Assert-True 'allow_paths: путь вне правила отклонён' ($e3.ok -eq $false -and $e3.error -match 'не входит') ("error=$($e3.error)")
        $e4 = Invoke-FgRpc -Method 'allow_paths' -Params @{ rule_id = $r4e.id; process = $pyExe; paths = @('') }
        Assert-True 'allow_paths: пустой список путей отклонён' ($e4.ok -eq $false) ("error=$($e4.error)")
        $e5 = Invoke-FgRpc -Method 'allow_paths' -Params @{ rule_id = $r4e.id; process = '   '; paths = @($fA) }
        Assert-True 'allow_paths: пустой процесс отклонён' ($e5.ok -eq $false) ("error=$($e5.error)")
        $auditAp = Invoke-Fg -Method 'list_audit' -Params @{ limit = 100 }
        Assert-True 'allow_paths: действие записано в журнал изменений' (@($auditAp | Where-Object { $_.action -eq 'Разрешён доступ к выбранным объектам' }).Count -ge 1)
        Clear-FgRules | Out-Null
    }

    # ==================================== 4d. preconfigured access profiles
    if (-not (Skip 'Profiles')) {
        Section '4d. Профили доступа, заранее заданные в правиле (ABI v5)'
        Clear-FgRules | Out-Null
        $profDir = "$root\Public\ProfileDir"
        $profA = "$profDir\a.txt"
        $profB = "$profDir\b.txt"
        $profC = "$profDir\c.txt"
        New-Item -ItemType Directory -Force $profDir | Out-Null
        foreach ($fp in @($profA, $profB, $profC)) {
            [System.IO.File]::WriteAllText($fp, "PROFILE DATA $([IO.Path]::GetFileName($fp))", (New-Object System.Text.UTF8Encoding($false)))
        }
        $profPy = 'C:\Program Files\Python315\python.exe'
        $prof = Add-FgRule -Name 'Профили доступа' -Mode 2 -AccessMask 127 -Paths @($profDir) -Exceptions @(
            @{ process = $profPy; path = $profA },
            @{ process = $profPy; path = $profB },
            @{ process = 'cmd.exe'; path = $profA }
        )
        Wait-DriverRuleCount 1 | Out-Null
        Assert-True 'профили: правило сохранило три исключения (2 приложения, 2 объекта)' (@($prof.exceptions).Count -eq 3 -and @($prof.exceptions | Where-Object { $_.process -ieq $profPy }).Count -eq 2 -and @($prof.exceptions | Where-Object { $_.process -ieq 'cmd.exe' }).Count -eq 1) ("exceptions=$(@($prof.exceptions).Count)")

        $pa1 = Invoke-Native $profPy @('-c', "print(open(r'$profA', encoding='utf-8').read().strip())")
        $pb1 = Invoke-Native $profPy @('-c', "print(open(r'$profB', encoding='utf-8').read().strip())")
        $pc1 = Invoke-Native $profPy @('-c', "print(open(r'$profC', encoding='utf-8').read().strip())")
        Assert-True 'профиль python: отмеченные файлы A и B открываются, неотмеченный C запрещён' ($pa1.Exit -eq 0 -and $pa1.Out -match 'PROFILE DATA a.txt' -and $pb1.Exit -eq 0 -and $pb1.Out -match 'PROFILE DATA b.txt' -and $pc1.Exit -ne 0) ("a=$($pa1.Exit) b=$($pb1.Exit) c=$($pc1.Exit)")
        $evProf = Wait-EventWhere @{ rule_id = $prof.id; decision = 1; limit = 20 } { $_.process -like '*python.exe' -and $_.path -ieq $profC -and $_.reason -eq 2 }
        Assert-True 'профиль python: доступ к неотмеченному файлу C запрещён с причиной NOT_LISTED' ($null -ne $evProf) ("id=$($evProf.id) reason=$($evProf.reason)")

        $ca1 = Invoke-Native 'cmd.exe' @('/c', "more < `"$profA`"")
        $cb1 = Invoke-Native 'cmd.exe' @('/c', "more < `"$profB`"")
        Assert-True 'профиль cmd: файл A разрешён, файл B (другому приложению не выдан) запрещён' ($ca1.Exit -eq 0 -and $ca1.Out -match 'PROFILE DATA a.txt' -and $cb1.Exit -ne 0) ("a=$($ca1.Exit) b=$($cb1.Exit) outA=$($ca1.Out) errB=$($cb1.Out)")
        $psProf = Invoke-Captured { [System.IO.File]::ReadAllText($profA) }
        Assert-True 'профиль: приложение вне профиля (powershell) получает отказ' (-not $psProf.Ok) ("error=$($psProf.Error)")

        # Removing the exceptions returns the rule to its plain mode-2 behaviour.
        $profNow = Get-Rule $prof.id
        $profNow.exceptions = @()
        $profUpd = Update-FgRule $profNow
        $pa2 = Invoke-Native $profPy @('-c', "print(open(r'$profA', encoding='utf-8').read().strip())")
        Assert-True 'профили: после очистки исключений приложение снова блокируется (NOT_LISTED)' (@($profUpd.exceptions).Count -eq 0 -and $pa2.Exit -ne 0) ("exceptions=$(@($profUpd.exceptions).Count) exit=$($pa2.Exit)")

        # Exceptions must stay inside the protected paths of their rule.
        $badProf = Invoke-FgRpc -Method 'add_rule' -Params @{
            name = 'Плохой профиль'; mode = 2; access_mask = 127; recursive = $true; enabled = $true
            paths = @(@{ path = $profDir; kind = 'folder' })
            processes = @(); processes_deny = @()
            exceptions = @(@{ process = $profPy; path = "$root\Secret\secret.txt" })
        }
        Assert-True 'профили: исключение вне защищаемых путей правила отклонено' ($badProf.ok -eq $false -and $badProf.error -match 'вне защищаемых') ("error=$($badProf.error)")

        # A process from the explicit deny list cannot also have an exception.
        $profNow = Get-Rule $prof.id
        $profNow.exceptions = @(@{ process = $profPy; path = $profA })
        $profNow.processes_deny = @($profPy)
        $badDenyProf = Invoke-FgRpc -Method 'update_rule' -Params $profNow
        Assert-True 'профили: исключение для приложения из чёрного списка отклонено' ($badDenyProf.ok -eq $false -and $badDenyProf.error -match 'чёрный список') ("error=$($badDenyProf.error)")

        # Deny-all keeps preconfigured exceptions (ABI v5); each opens only its own object.
        Clear-FgRules | Out-Null
        $denProf = Add-FgRule -Name 'Профиль в запрете всем' -Mode 1 -AccessMask 127 -Paths @($profDir) -Exceptions @(@{ process = $profPy; path = $profA })
        Wait-DriverRuleCount 1 | Out-Null
        $denRead = Invoke-Native $profPy @('-c', "print(open(r'$profA', encoding='utf-8').read().strip())")
        $denOther = Invoke-Native $profPy @('-c', "print(open(r'$profC', encoding='utf-8').read().strip())")
        Assert-True 'профили: в режиме «Запретить всем» исключение сохраняется и открывает только свой объект' (@($denProf.exceptions).Count -eq 1 -and $denRead.Exit -eq 0 -and $denRead.Out -match 'PROFILE DATA a.txt' -and $denOther.Exit -ne 0) ("exceptions=$(@($denProf.exceptions).Count) read=$($denRead.Exit) other=$($denOther.Exit)")

        Clear-FgRules | Out-Null
        Remove-Item -LiteralPath $profDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    # ============================================== 5. masks / scope / paths
    if (-not (Skip 'Masks')) {
        Section '5. Маски операций (чтение, запись, удаление, переименование, создание, атрибуты, листинг)'
        $m = "$root\Mode"
        # READ only
        Clear-FgRules | Out-Null
        $rm = Add-FgRule -Name 'Только чтение' -Mode 1 -AccessMask 1 -Paths @($m); Wait-DriverRuleCount 1 | Out-Null
        Assert-Denied 'маска READ: чтение файла запрещено' { [System.IO.File]::ReadAllText("$m\m.txt") }
        Assert-Denied 'маска READ: листинг каталога запрещён (READ включает LIST_DIR)' { (Get-ChildItem $m).Count }
        Assert-Allowed 'маска READ: запись в файл разрешена' { $fs = [System.IO.File]::Open("$m\w.txt", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write); $b = [System.Text.Encoding]::ASCII.GetBytes('0123456789ABCDEF'); $fs.Write($b, 0, 16); $fs.Close(); 'ok' }
        [System.IO.File]::WriteAllText("$m\w.txt", 'MODE WRITE TARGET')
        Assert-Allowed 'маска READ: создание и удаление файла разрешены' { [System.IO.File]::WriteAllText("$m\new_ok.txt", 'x'); [System.IO.File]::Delete("$m\new_ok.txt"); 'ok' }
        Assert-Allowed 'маска READ: переименование разрешено' { Rename-Item "$m\w.txt" 'w_tmp.txt'; Rename-Item "$m\w_tmp.txt" 'w.txt'; 'ok' }
        Assert-Allowed 'маска READ: изменение атрибутов разрешено' { [System.IO.File]::SetAttributes("$m\w.txt", [System.IO.FileAttributes]::Normal); 'ok' }

        # WRITE only
        Clear-FgRules | Out-Null
        $rm = Add-FgRule -Name 'Только запись' -Mode 1 -AccessMask 2 -Paths @($m); Wait-DriverRuleCount 1 | Out-Null
        Assert-Allowed 'маска WRITE: чтение файла разрешено' { [System.IO.File]::ReadAllText("$m\m.txt") }
        Assert-Denied 'маска WRITE: запись в существующий файл запрещена' { $fs = [System.IO.File]::Open("$m\w.txt", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write); $fs.Close(); 'opened' }
        Assert-Denied 'маска WRITE: перезапись файла (FileMode.Create) запрещена' { [System.IO.File]::WriteAllText("$m\w.txt", 'X') }

        # DELETE only
        Clear-FgRules | Out-Null
        $rm = Add-FgRule -Name 'Только удаление' -Mode 1 -AccessMask 4 -Paths @($m); Wait-DriverRuleCount 1 | Out-Null
        Assert-Allowed 'маска DELETE: чтение файла разрешено' { [System.IO.File]::ReadAllText("$m\m.txt") }
        Assert-Denied 'маска DELETE: удаление файла запрещено' { [System.IO.File]::Delete("$m\w.txt"); 'deleted' }
        Assert-Allowed 'маска DELETE: запись в файл разрешена' { $fs = [System.IO.File]::Open("$m\w.txt", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write); $fs.Close(); 'ok' }

        # RENAME only
        Clear-FgRules | Out-Null
        $rm = Add-FgRule -Name 'Только переименование' -Mode 1 -AccessMask 8 -Paths @($m); Wait-DriverRuleCount 1 | Out-Null
        Assert-Allowed 'маска RENAME: чтение файла разрешено' { [System.IO.File]::ReadAllText("$m\m.txt") }
        Assert-Denied 'маска RENAME: переименование запрещено' { Rename-Item "$m\w.txt" 'w_ren.txt' }
        Assert-Denied 'маска RENAME: переименование извне внутрь запрещено' { Move-Item "$root\Public\movein.txt" "$m\moved_in.txt" }
        Assert-Allowed 'маска RENAME: запись в файл разрешена' { $fs = [System.IO.File]::Open("$m\w.txt", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write); $fs.Close(); 'ok' }
        Assert-Allowed 'маска RENAME: удаление разрешено (не входит в маску)' { [System.IO.File]::WriteAllText("$m\del_ok.txt", 'x'); [System.IO.File]::Delete("$m\del_ok.txt"); 'ok' }

        # CREATE only
        Clear-FgRules | Out-Null
        $rm = Add-FgRule -Name 'Только создание' -Mode 1 -AccessMask 16 -Paths @($m); Wait-DriverRuleCount 1 | Out-Null
        Assert-Allowed 'маска CREATE: чтение файла разрешено' { [System.IO.File]::ReadAllText("$m\m.txt") }
        Assert-Denied 'маска CREATE: создание нового файла запрещено' { [System.IO.File]::WriteAllText("$m\new_denied.txt", 'x') }
        Assert-Allowed 'маска CREATE: запись в существующий файл разрешена' { $fs = [System.IO.File]::Open("$m\w.txt", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write); $fs.Close(); 'ok' }
        Assert-Allowed 'маска CREATE: удаление существующего файла разрешено' { [System.IO.File]::Delete("$m\sub\s.txt"); if (Test-Path "$m\sub\s.txt") { throw 'still exists' }; 'deleted' }

        # SET_ATTR only
        Clear-FgRules | Out-Null
        $rm = Add-FgRule -Name 'Только атрибуты' -Mode 1 -AccessMask 32 -Paths @($m); Wait-DriverRuleCount 1 | Out-Null
        Assert-Allowed 'маска SET_ATTR: чтение файла разрешено' { [System.IO.File]::ReadAllText("$m\m.txt") }
        Assert-Denied 'маска SET_ATTR: изменение атрибутов запрещено' { [System.IO.File]::SetAttributes("$m\w.txt", [System.IO.FileAttributes]::ReadOnly); 'set' }
        Assert-Allowed 'маска SET_ATTR: запись в файл разрешена' { $fs = [System.IO.File]::Open("$m\w.txt", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write); $fs.Close(); 'ok' }

        # LIST_DIR only
        Clear-FgRules | Out-Null
        $rm = Add-FgRule -Name 'Только листинг' -Mode 1 -AccessMask 64 -Paths @($m); Wait-DriverRuleCount 1 | Out-Null
        Assert-Denied 'маска LIST_DIR: листинг каталога запрещён' { (Get-ChildItem $m).Count }
        Assert-Allowed 'маска LIST_DIR: чтение файла разрешено' { [System.IO.File]::ReadAllText("$m\m.txt") }
        Assert-Allowed 'маска LIST_DIR: запись в файл разрешена' { $fs = [System.IO.File]::Open("$m\w.txt", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write); $fs.Close(); 'ok' }
        Clear-FgRules | Out-Null
        [System.IO.File]::WriteAllText("$m\w.txt", 'MODE WRITE TARGET')

        # non-recursive
        $nr = Add-FgRule -Name 'Без рекурсии' -Mode 1 -AccessMask 127 -Paths @("$root\NoRec") -NoRecursive; Wait-DriverRuleCount 1 | Out-Null
        Assert-Denied 'без рекурсии: листинг самой папки запрещён' { (Get-ChildItem "$root\NoRec").Count }
        Assert-Denied 'без рекурсии: переименование самой папки запрещено' { Rename-Item "$root\NoRec" 'NoRec2' }
        Assert-Allowed 'без рекурсии: файл внутри папки доступен' { [System.IO.File]::ReadAllText("$root\NoRec\inner.txt") }
        Assert-Allowed 'без рекурсии: запись файла внутри папки разрешена' { [System.IO.File]::WriteAllText("$root\NoRec\inner.txt", 'NOREC INNER'); 'ok' }

        # single file rule
        Clear-FgRules | Out-Null
        $rf = Add-FgRule -Name 'Один файл' -Mode 1 -AccessMask 127 -Paths @("$root\FileOnly\target.txt") -Kind 'file'; Wait-DriverRuleCount 1 | Out-Null
        Assert-Denied 'правило на файл: чтение защищённого файла запрещено' { [System.IO.File]::ReadAllText("$root\FileOnly\target.txt") }
        Assert-Denied 'правило на файл: запись защищённого файла запрещена' { [System.IO.File]::WriteAllText("$root\FileOnly\target.txt", 'x') }
        Assert-Denied 'правило на файл: ADS защищённого файла запрещён' { $r = Invoke-Native 'cmd.exe' @('/c', "echo x> `"$root\FileOnly\target.txt:ads`" 2>nul"); if ($r.Exit -eq 0) { 'written exit=0' } else { throw "cmd rc=$($r.Exit)" } }
        Assert-Allowed 'правило на файл: соседний файл доступен' { [System.IO.File]::ReadAllText("$root\FileOnly\other.txt") }
        Assert-Allowed 'правило на файл: листинг папки разрешён' { (Get-ChildItem "$root\FileOnly").Count }
        $stored = Get-Rule $rf.id
        Assert-True 'правило хранит вид пути «file»' ($stored.paths[0].kind -eq 'file' -and $stored.paths[0].path -eq "$root\FileOnly\target.txt")
    }

    # ============================================== 6. precedence / update
    if (-not (Skip 'Precedence')) {
        Section '6. Приоритет правил (самый длинный путь), несколько путей, изменение и отключение правил'
        Clear-FgRules | Out-Null
        $rp = Add-FgRule -Name 'Родительская папка' -Mode 1 -AccessMask 127 -Paths @("$root\Tree")
        $rc = Add-FgRule -Name 'Разрешённая подпапка' -Mode 2 -AccessMask 127 -Paths @("$root\Tree\Open") -Processes @('powershell.exe')
        Wait-DriverRuleCount 2 | Out-Null
        Assert-Denied 'длинный путь: файл в родительской папке запрещён' { [System.IO.File]::ReadAllText("$root\Tree\root.txt") }
        Assert-Allowed 'длинный путь: файл в дочерней папке разрешён по дочернему правилу' { [System.IO.File]::ReadAllText("$root\Tree\Open\child.txt") }
        $c = Test-ChildRead "$root\Tree\Open\child.txt"
        Assert-True 'длинный путь: для cmd.exe в дочерней папке действует дочернее правило (NOT_LISTED)' ($c.Denied)
        $ev = Wait-EventWhere @{ rule_id = $rc.id; decision = 1; process = 'cmd'; limit = 5 } { $_.decision -eq 1 }
        Assert-True 'длинный путь: событие отказа ссылается на дочернее правило и причину NOT_LISTED (2)' ($null -ne $ev -and $ev.rule_id -eq $rc.id -and $ev.reason -eq 2) ("rule=$($ev.rule_id) reason=$($ev.reason)")
        Assert-Allowed 'длинный путь: powershell создаёт и удаляет файл в дочерней папке' { [System.IO.File]::WriteAllText("$root\Tree\Open\ps_new.txt", 'x'); [System.IO.File]::Delete("$root\Tree\Open\ps_new.txt"); 'ok' }
        $evA = Wait-EventWhere @{ rule_id = $rc.id; decision = 0; limit = 5 } { $_.decision -eq 0 -and $_.path -like '*child.txt' }
        Assert-True 'длинный путь: разрешённое чтение привязано к дочернему правилу' ($null -ne $evA -and $evA.rule_id -eq $rc.id)

        Clear-FgRules | Out-Null
        $ra = Add-FgRule -Name 'Разрешить подпапку (маска ALL)' -Mode 2 -AccessMask 127 -Paths @("$root\Tree\Open") -Processes @('powershell.exe')
        $rb2 = Add-FgRule -Name 'Запретить запись в файл (маска WRITE)' -Mode 1 -AccessMask 2 -Paths @("$root\Tree\Open\child.txt") -Kind 'file'
        Wait-DriverRuleCount 2 | Out-Null
        Assert-Allowed 'специфичность с маской: чтение файла разрешено (дочернее правило не покрывает чтение)' { [System.IO.File]::ReadAllText("$root\Tree\Open\child.txt") }
        Assert-Denied 'специфичность с маской: запись в файл запрещена дочерним правилом' { $fs = [System.IO.File]::Open("$root\Tree\Open\child.txt", [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write); $fs.Close(); 'opened' }
        $c = Test-ChildRead "$root\Tree\Open\child.txt"
        Assert-True 'специфичность с маской: cmd.exe по-прежнему заблокирован правилом на папку' ($c.Denied)

        # multi-path rule
        Clear-FgRules | Out-Null
        $rmulti = Add-FgRule -Name 'Два файла' -Mode 1 -AccessMask 127 -Kind 'file' -Paths @("$root\Tree\root.txt", "$root\Outside\outside.txt")
        Wait-DriverRuleCount 1 | Out-Null
        Assert-True 'правило с двумя путями сохранено' (@($rmulti.paths).Count -eq 2 -and $rmulti.paths[0].kind -eq 'file')
        Assert-Denied 'несколько путей: первый файл запрещён' { [System.IO.File]::ReadAllText("$root\Tree\root.txt") }
        Assert-Denied 'несколько путей: второй файл запрещён' { [System.IO.File]::ReadAllText("$root\Outside\outside.txt") }
        Assert-Allowed 'несколько путей: посторонний файл доступен' { [System.IO.File]::ReadAllText("$root\Public\public.txt") }

        # disabled rule + enable/disable
        Clear-FgRules | Out-Null
        $rd = Add-FgRule -Name 'Отключённое правило' -Mode 1 -AccessMask 127 -Kind 'file' -Paths @("$root\Outside\outside.txt") -Disabled
        $ov = Wait-DriverRuleCount 1
        Assert-Allowed 'отключённое правило не действует' { [System.IO.File]::ReadAllText("$root\Outside\outside.txt") }
        Assert-True 'отключённое правило: enabled_rules=0, драйвер знает правило' ($ov.enabled_rules -eq 0 -and $ov.total_rules -eq 1 -and $ov.driver.rule_count -eq 1)
        $en = Invoke-Fg -Method 'set_rule_enabled' -Params @{ id = $rd.id; enabled = $true }
        Assert-True 'set_rule_enabled(true) включает правило' ($en.enabled -eq $true)
        Assert-Denied 'включённое правило блокирует доступ' { [System.IO.File]::ReadAllText("$root\Outside\outside.txt") }
        $dis = Invoke-Fg -Method 'set_rule_enabled' -Params @{ id = $rd.id; enabled = $false }
        Assert-Allowed 'set_rule_enabled(false) снова отключает правило' { [System.IO.File]::ReadAllText("$root\Outside\outside.txt") }

        # update rule
        Clear-FgRules | Out-Null
        $ru = Add-FgRule -Name 'Обновляемое правило' -Mode 1 -AccessMask 1 -Kind 'file' -Paths @("$root\Outside\outside.txt")
        Wait-DriverRuleCount 1 | Out-Null
        Assert-Denied 'до изменения: чтение запрещено' { [System.IO.File]::ReadAllText("$root\Outside\outside.txt") }
        $ru2 = Get-Rule $ru.id
        $ru2.name = 'Обновляемое правило (изменено)'
        $ru2.access_mask = 127
        $ru2.paths = @(@{ path = "$root\Public\public.txt"; kind = 'file' })
        $saved = Update-FgRule $ru2
        Assert-True 'update_rule сохраняет новый путь, маску и имя' ($saved.name -eq 'Обновляемое правило (изменено)' -and $saved.access_mask -eq 127 -and $saved.paths[0].path -eq "$root\Public\public.txt" -and $saved.id -eq $ru.id)
        Assert-Allowed 'после изменения: старый путь больше не защищён' { [System.IO.File]::ReadAllText("$root\Outside\outside.txt") }
        Assert-Denied 'после изменения: новый путь защищён' { [System.IO.File]::ReadAllText("$root\Public\public.txt") }
        Invoke-Fg -Method 'delete_rule' -Params @{ id = $ru.id } | Out-Null
        Assert-Allowed 'после удаления правила доступ восстановлен' { [System.IO.File]::ReadAllText("$root\Public\public.txt") }
    }

    # =============================================== 7. whole disk (VHD E:)
    if (-not (Skip 'Disk')) {
        Section '7. Защита целого диска (VHD, том E:)'
        if (Test-Path 'E:\diskfile.txt') {
            Clear-FgRules | Out-Null
            $haveShare = $false
            try {
            $rd = Add-FgRule -Name 'Диск E' -Mode 1 -AccessMask 127 -Kind 'disk' -Paths @('E:\')
            Wait-DriverRuleCount 1 | Out-Null
            Assert-True 'правило диска: путь E:\ и вид disk сохранены' ($rd.paths[0].path -eq 'E:\' -and $rd.paths[0].kind -eq 'disk') ("path=$($rd.paths[0].path) kind=$($rd.paths[0].kind)")
            Assert-Denied 'диск E:\: чтение файла запрещено' { [System.IO.File]::ReadAllText('E:\diskfile.txt') }
            Assert-Denied 'диск E:\: чтение файла во вложенной папке запрещено' { [System.IO.File]::ReadAllText('E:\Sub\inner.txt') }
            Assert-Denied 'диск E:\: листинг корня диска запрещён' { (Get-ChildItem 'E:\').Count }
            Assert-Denied 'диск E:\: запись файла запрещена' { [System.IO.File]::WriteAllText('E:\new.txt', 'x') }
            Assert-Denied 'диск E:\: удаление файла запрещено' { [System.IO.File]::Delete('E:\disk2.txt'); 'deleted' }
            $uncAllow = Invoke-Captured { [System.IO.File]::ReadAllText("\\localhost\C`$\FGTest\Public\public.txt") }
            Assert-True 'диск E:\: сетевой доступ к C:\FGTest\Public по-прежнему работает' ($uncAllow.Ok) ("err=$($uncAllow.Error)")
            Assert-Allowed 'диск E:\: файлы на C:\ вне правила доступны' { [System.IO.File]::ReadAllText("$root\Public\public.txt") }
            Invoke-Fg -Method 'delete_rule' -Params @{ id = $rd.id } | Out-Null
            Wait-DriverRuleCount 0 | Out-Null
            Assert-Allowed 'после удаления правила диска E:\ снова доступен' { [System.IO.File]::ReadAllText('E:\diskfile.txt') }
            } finally {
                if ($haveShare) { Remove-SmbShare -Name 'FGVOL' -Force -ErrorAction SilentlyContinue }
            }
        } else {
            Add-Result 'диск E:\: VHD не смонтирован, тест пропущен' $false 'запустите tests\setup-vhd.ps1 от администратора'
        }
    }

    # ============================================ 8. settings & protection
    if (-not (Skip 'Settings')) {
        Section '8. Глобальные настройки и переключатель защиты'
        Clear-FgRules | Out-Null
        $rs = Add-FgRule -Name 'Настройки' -Mode 1 -AccessMask 127 -Paths @("$root\Secret")
        Wait-DriverRuleCount 1 | Out-Null
        Assert-Denied 'до переключения: чтение Secret запрещено' { [System.IO.File]::ReadAllText("$root\Secret\secret.txt") }

        $st = Invoke-Fg -Method 'set_protection_enabled' -Params @{ enabled = $false }
        Assert-True 'set_protection_enabled(false): драйвер выключен' ($st.connected -eq $true -and $st.enabled -eq $false)
        Assert-Allowed 'при выключенной защите доступ разрешён' { [System.IO.File]::ReadAllText("$root\Secret\secret.txt") }
        $ov = Invoke-Fg -Method 'get_overview'
        Assert-True 'get_overview отражает выключенную защиту' ($ov.protection_enabled -eq $false -and $ov.driver.enabled -eq $false)
        $st = Invoke-Fg -Method 'set_protection_enabled' -Params @{ enabled = $true }
        Assert-True 'set_protection_enabled(true): драйвер включён' ($st.enabled -eq $true)
        Assert-Denied 'после включения защиты чтение снова запрещено' { [System.IO.File]::ReadAllText("$root\Secret\secret.txt") }

        $s2 = Invoke-Fg -Method 'update_settings' -Params @{ protection_enabled = $false; retention_days = 7 }
        Assert-True 'update_settings сохраняет срок хранения и защиту' ($s2.retention_days -eq 7 -and $s2.protection_enabled -eq $false)
        Assert-Allowed 'update_settings(false): доступ разрешён' { [System.IO.File]::ReadAllText("$root\Secret\secret.txt") }
        $gs = Invoke-Fg -Method 'get_settings'
        Assert-True 'get_settings возвращает сохранённые значения' ($gs.retention_days -eq 7 -and $gs.protection_enabled -eq $false)
        $back = Invoke-Fg -Method 'update_settings' -Params @{ protection_enabled = $true; retention_days = $originalSettings.retention_days }
        Assert-True 'настройки восстановлены' ($back.retention_days -eq $originalSettings.retention_days -and $back.protection_enabled -eq $true)
        Assert-Denied 'после восстановления настроек чтение запрещено' { [System.IO.File]::ReadAllText("$root\Secret\secret.txt") }
    }

    # =============================================== 9. events / stats / audit
    if (-not (Skip 'Journal')) {
        Section '9. Журнал мониторинга, статистика, история изменений'
        Clear-FgRules | Out-Null
        $rj = Add-FgRule -Name 'Журнал' -Mode 4 -AccessMask 127 -Paths @("$root\Mode")
        Wait-DriverRuleCount 1 | Out-Null
        # pending event from cmd.exe, a second one from powershell, then allow powershell
        $c = Test-ChildRead "$root\Mode\m.txt"
        $evCmd = Wait-EventWhere @{ rule_id = $rj.id; process = 'cmd.exe'; limit = 5 } { ($_.flags -band 1) -eq 1 }
        Assert-Denied 'журнал: чтение из powershell заблокировано (режим 4)' { [System.IO.File]::ReadAllText("$root\Mode\m.txt") }
        $evPs = Wait-EventWhere @{ rule_id = $rj.id; process = 'powershell.exe'; limit = 5 } { ($_.flags -band 1) -eq 1 }
        Invoke-Fg -Method 'allow_process' -Params @{ rule_id = $rj.id; process = $evPs.process } | Out-Null
        Assert-Allowed 'журнал: после разрешения powershell читает файл' { [System.IO.File]::ReadAllText("$root\Mode\m.txt") }

        $all = Get-Events @{ limit = 5; offset = 0 }
        Assert-True 'list_events: limit соблюдается, total >= возвращённых' (@($all.events).Count -le 5 -and $all.total -ge @($all.events).Count -and $all.total -gt 0) ("returned=$(@($all.events).Count) total=$($all.total)")
        $p1 = Get-Events @{ limit = 3; offset = 0 }
        $p2 = Get-Events @{ limit = 3; offset = 3 }
        $ids1 = @($p1.events | ForEach-Object id); $ids2 = @($p2.events | ForEach-Object id)
        Assert-True 'list_events: постраничная выдача (offset) без пересечений' ($ids1.Count -eq 3 -and $ids2.Count -eq 3 -and @($ids1 | Where-Object { $ids2 -contains $_ }).Count -eq 0) ("p1=$($ids1 -join ',') p2=$($ids2 -join ',')")
        $fProc = Get-Events @{ process = 'cmd.exe'; limit = 50 }
        Assert-True 'list_events: фильтр по процессу' (@($fProc.events).Count -gt 0 -and @($fProc.events | Where-Object { $_.process -notlike '*cmd.exe*' }).Count -eq 0) ("count=$($fProc.total)")
        $fPath = Get-Events @{ path = 'Mode\m.txt'; limit = 50 }
        Assert-True 'list_events: фильтр по пути' (@($fPath.events).Count -gt 0 -and @($fPath.events | Where-Object { $_.path -notlike '*Mode\m.txt*' }).Count -eq 0) ("count=$($fPath.total)")
        $fRule = Get-Events @{ rule_id = $rj.id; limit = 100 }
        Assert-True 'list_events: фильтр по правилу' (@($fRule.events).Count -gt 0 -and @($fRule.events | Where-Object { $_.rule_id -ne $rj.id }).Count -eq 0 -and @($fRule.events | Where-Object { $_.rule_name -ne 'Журнал' }).Count -eq 0) ("count=$($fRule.total)")
        $fDec = Get-Events @{ decision = 1; limit = 100 }
        Assert-True 'list_events: фильтр по решению (запрещено)' (@($fDec.events).Count -gt 0 -and @($fDec.events | Where-Object { $_.decision -ne 1 }).Count -eq 0)
        $fAllow = Get-Events @{ decision = 0; limit = 100 }
        Assert-True 'list_events: фильтр по решению (разрешено)' (@($fAllow.events).Count -gt 0 -and @($fAllow.events | Where-Object { $_.decision -ne 0 }).Count -eq 0)
        $fOp = Get-Events @{ operation = 1; limit = 100 }
        Assert-True 'list_events: фильтр по типу операции' (@($fOp.events).Count -gt 0 -and @($fOp.events | Where-Object { $_.operation -ne 1 }).Count -eq 0)
        $fTime = Get-Events @{ from_ms = (Get-Date).AddMinutes(10).ToUniversalTime().Ticks; limit = 5 }
        # (Ticks-based value is intentionally far in the future: no events may match)
        Assert-True 'list_events: фильтр по времени (будущее — пусто)' (@($fTime.events).Count -eq 0 -and $fTime.total -eq 0)
        $nowMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        $fRecent = Get-Events @{ from_ms = ($nowMs - 3600000); to_ms = ($nowMs + 60000); limit = 10 }
        Assert-True 'list_events: фильтр по времени (последний час — есть события)' (@($fRecent.events).Count -gt 0) ("total=$($fRecent.total)")

        $stats = Invoke-Fg -Method 'get_stats' -Params @{}
        Assert-True 'get_stats: total = allowed + blocked, есть разрешённые и запрещённые' ($stats.total -eq ($stats.allowed + $stats.blocked) -and $stats.allowed -gt 0 -and $stats.blocked -gt 0) ("total=$($stats.total) allowed=$($stats.allowed) blocked=$($stats.blocked)")
        Assert-True 'get_stats: разрезы по операциям, причинам, правилам, процессам, путям, дням заполнены' (@($stats.by_operation).Count -gt 0 -and @($stats.by_reason).Count -gt 0 -and @($stats.by_rule).Count -gt 0 -and @($stats.by_process).Count -gt 0 -and @($stats.by_path).Count -gt 0 -and @($stats.by_day).Count -gt 0)
        $reason3 = @($stats.by_reason | Where-Object { $_.name -eq '3' } | Select-Object -First 1)
        Assert-True 'get_stats: встречается причина PROCESS_DENIED (3)' ($reason3.Count -eq 1 -and $reason3[0].count -gt 0)
        $sRule = Invoke-Fg -Method 'get_stats' -Params @{ rule_id = $rj.id }
        $eRule = Get-Events @{ rule_id = $rj.id; limit = 1 }
        Assert-True 'get_stats: фильтр по правилу согласован с журналом' ($sRule.total -eq $eRule.total -and $sRule.total -gt 0) ("stats=$($sRule.total) events=$($eRule.total)")
        $sDeny = Invoke-Fg -Method 'get_stats' -Params @{ decision = 1 }
        Assert-True 'get_stats: фильтр decision=1 даёт allowed=0' ($sDeny.allowed -eq 0 -and $sDeny.blocked -eq $sDeny.total -and $sDeny.total -gt 0)
        $sOp = Invoke-Fg -Method 'get_stats' -Params @{ operation = 1 }
        Assert-True 'get_stats: фильтр по операции согласован с журналом' ($sOp.total -eq $fOp.total)

        $audit = Invoke-Fg -Method 'list_audit' -Params @{ limit = 200 }
        $actions = @($audit | ForEach-Object { $_.action })
        Assert-True 'журнал изменений содержит добавление, изменение, удаление, включение/отключение и разрешение процесса' (
            ($actions -contains 'Добавлено правило защиты') -and ($actions -contains 'Изменено правило защиты') -and
            ($actions -contains 'Удалено правило защиты') -and ($actions -contains 'Правило включено') -and
            ($actions -contains 'Правило отключено') -and ($actions -contains 'Процесс добавлен в список разрешённых') -and
            ($actions -contains 'Защита отключена') -and ($actions -contains 'Изменены настройки службы')
        ) ("records=$(@($audit).Count) actions=$(($actions | Select-Object -Unique) -join '; ')")
        $sample = @($audit | Where-Object { $_.action -eq 'Добавлено правило защиты' }) | Select-Object -First 1
        Assert-True 'журнал изменений: запись содержит пользователя, время и детали' ($sample.user -and $sample.timestamp_ms -gt 0 -and $sample.details -match 'режим') ("$($sample.user): $($sample.details)")
    }

    # ================================================================ cleanup
    Section 'Очистка'
    Clear-FgRules | Out-Null
    if ($originalSettings) {
        Invoke-Fg -Method 'update_settings' -Params @{ protection_enabled = $true; retention_days = $originalSettings.retention_days } | Out-Null
    }
    $ov = Invoke-Fg -Method 'get_overview'
    Add-Result 'очистка: правил в драйвере и БД нет, защита включена' ($ov.driver.rule_count -eq 0 -and $ov.total_rules -eq 0 -and $ov.protection_enabled -eq $true -and $ov.driver.connected -eq $true) ("driver_rules=$($ov.driver.rule_count) dropped_events=$($ov.driver.dropped_events)")
} catch {
    Add-Result ('ИСКЛЮЧЕНИЕ: ' + $_.Exception.Message) $false ($_.ScriptStackTrace -replace "`r?`n", ' | ')
} finally {
    $results = @($script:FgResults)
    $passed = @($results | Where-Object { $_.pass }).Count
    $failed = @($results | Where-Object { -not $_.pass }).Count
    Write-Line ''
    Write-Line ("ИТОГО: пройдено $passed, провалено $failed, всего $($results.Count)")
    $summary = @{ passed = $passed; failed = $failed; total = $results.Count; finished = (Get-Date).ToString('s') }
    [System.IO.File]::WriteAllText($jsonFile, ($results | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText($summaryFile, ("passed=$passed`nfailed=$failed`ntotal=$($results.Count)"), (New-Object System.Text.UTF8Encoding($false)))
    $exitCode = if ($failed -gt 0 -or $results.Count -eq 0) { 1 } else { 0 }
}
exit $exitCode
