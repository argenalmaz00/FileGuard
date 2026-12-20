# FileGuard scenario: "Chrome opens its own files, other programs are denied".
#
# Self-elevating, idempotent end-to-end scenario. It drives the real
# FileGuardFilter driver (ABI v2) and the running FileGuard service through
# the named-pipe RPC, uses the real Chrome (headless) and real outsider
# programs (PowerShell, cmd.exe, Python, node.exe), and never mocks a file
# operation or a journal event.
#
# Only its own rules (names ChromeScenario-R1-Profile / ChromeScenario-R2-Vault),
# its own fixture directory C:\FGTest\ChromeGuard and temporary helper files
# under %TEMP%\opencode are created or deleted. It never calls Clear-FgRules
# and never runs run-tests.ps1.
#
# Output:
#   tests\scenarios\chrome-scenario-run.log
#   tests\scenarios\chrome-scenario.json
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests\scenarios\chrome-scenario.ps1
param(
    [switch]$Elevated
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\FgTestLib.ps1"

$script:ScenarioDir = $PSScriptRoot
$script:LogFile = Join-Path $script:ScenarioDir 'chrome-scenario-run.log'
$script:JsonFile = Join-Path $script:ScenarioDir 'chrome-scenario.json'

# ---- self-elevation ---------------------------------------------------------
if (-not (Test-IsElevated)) {
    Remove-Item -LiteralPath $script:LogFile, $script:JsonFile -ErrorAction SilentlyContinue
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-Elevated')
    $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -ArgumentList $argList
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    if (Test-Path -LiteralPath $script:LogFile) {
        Get-Content -LiteralPath $script:LogFile -Encoding UTF8 | ForEach-Object { Write-Host $_ }
    } else {
        Write-Host 'chrome-scenario: elevated run produced no log file'
    }
    exit $p.ExitCode
}

[Console]::OutputEncoding = [Text.Encoding]::UTF8

# ---- logging / results ------------------------------------------------------
$script:LogLines = New-Object System.Collections.ArrayList

function Write-Line([string]$Text) {
    [void]$script:LogLines.Add($Text)
    Write-Host $Text
    [IO.File]::WriteAllText($script:LogFile, (($script:LogLines -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
}

function Section([string]$Title) {
    Write-Line ''
    Write-Line ('=== ' + $Title + ' ===')
}

# Overrides the library Add-Result so every result also reaches the log file.
function Add-Result {
    param([string]$Name, [bool]$Pass, [string]$Details = '')
    [void]$script:FgResults.Add([pscustomobject]@{ test = $Name; pass = $Pass; details = $Details })
    $tag = if ($Pass) { 'PASS' } else { 'FAIL' }
    Write-Line ("[{0}] {1}{2}" -f $tag, $Name, $(if ($Details) { ' :: ' + $Details } else { '' }))
}

function Assert-True {
    param([string]$Name, $Condition, [string]$Details = '')
    Add-Result $Name ([bool]$Condition) $Details
}

function Short([string]$Text, [int]$Max = 180) {
    if ($null -eq $Text) { return '' }
    $t = ($Text -replace '\s+', ' ').Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) + '...' }
    return $t
}

# ---- paths and constants ----------------------------------------------------
$script:FixtureRoot    = 'C:\FGTest\ChromeGuard'
$script:ProfileDir     = "$($script:FixtureRoot)\Profile"
$script:VaultDir       = "$($script:FixtureRoot)\Vault"
$script:OutsideDir     = "$($script:FixtureRoot)\Outside"
$script:VaultSecret    = "$($script:VaultDir)\secret.txt"
$script:OutsideControl = "$($script:OutsideDir)\control.txt"
$script:ChromeShot     = "$($script:OutsideDir)\chrome-shot.png"
$script:F_Bookmarks    = "$($script:ProfileDir)\Default\Bookmarks"
$script:F_LoginData    = "$($script:ProfileDir)\Default\Login Data"
$script:F_Preferences  = "$($script:ProfileDir)\Default\Preferences"
$script:F_History      = "$($script:ProfileDir)\Default\History"
$script:F_Cookies      = "$($script:ProfileDir)\Default\Network\Cookies"

$script:ChromeExe = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
$script:PythonExe = 'C:\Program Files\Python315\python.exe'
$script:NodeExe   = 'C:\Program Files\nodejs\node.exe'
$script:PsExe     = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'

$script:Rule1Name = 'ChromeScenario-R1-Profile'
$script:Rule2Name = 'ChromeScenario-R2-Vault'
$script:Rule1Id = 0
$script:Rule2Id = 0
$script:JobRoot = 'C:\Users\user\AppData\Local\Temp\opencode\chrome-scenario'
$script:JobSeq = 0

$script:RunId = [guid]::NewGuid().ToString('N').Substring(0, 12)
$script:MarkerVault    = "CHROME-VAULT-SECRET-$($script:RunId)"
$script:MarkerControl  = "CHROME-OUTSIDE-CONTROL-$($script:RunId)"
$script:MarkerBookmark = "CHROME-BOOKMARK-MARKER-$($script:RunId)"
$script:BookmarkSeedText = ''
$script:LoginHashBefore = ''
$script:UserExpected   = 'KOMPUTER\user'
$script:DetectedUserName = ''
$script:DetectedUserSid = ''

# ---- generic helpers --------------------------------------------------------
function Get-NowMs {
    return [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
}

function Read-TextFile([string]$Path) {
    if (-not [IO.File]::Exists($Path)) { return '' }
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -eq 0) { return '' }
    return [Text.Encoding]::UTF8.GetString($bytes)
}

# Writes a .cmd batch file, starts it through explorer.exe so that the job
# runs with the interactive user's medium-integrity token (the scenario
# itself is elevated), waits for completion and returns captured output.
# explorer.exe is the non-elevated shell of the logged-on user, so the child
# runs non-elevated exactly like a program launched from the desktop.
function Invoke-UserJob {
    param(
        [string]$Name,
        [string]$Commands = '',
        [string]$PsCode = '',
        [int]$TimeoutMs = 60000
    )
    $script:JobSeq++
    $safe = ($Name -replace '[^A-Za-z0-9_.-]', '_')
    $jobDir = Join-Path $script:JobRoot ('{0:d3}-{1}-{2}' -f $script:JobSeq, $safe, ([guid]::NewGuid().ToString('N').Substring(0, 6)))
    [void][IO.Directory]::CreateDirectory($jobDir)
    $outFile  = Join-Path $jobDir 'out.txt'
    $errFile  = Join-Path $jobDir 'err.txt'
    $exitFile = Join-Path $jobDir 'exit.txt'
    $doneFile = Join-Path $jobDir 'done.txt'
    $cmdPath  = Join-Path $jobDir 'job.cmd'

    if ($PsCode) {
        $template = @'
$ErrorActionPreference = 'Stop'
$out = @{ ok = $false; value = ''; valueLen = 0; error = ''; errorType = ''; hresult = 0 }
try {
__CODE__
  $out.ok = $true
} catch {
  $e = $_.Exception
  $out.error = (($_.Exception.Message -split "`n")[0]).Trim()
  $inner = $e.InnerException
  if ($inner) { $out.errorType = $inner.GetType().FullName; $out.hresult = $inner.HResult } else { $out.errorType = $e.GetType().FullName; $out.hresult = $e.HResult }
}
[IO.File]::WriteAllText('__RESULT__', ($out | ConvertTo-Json -Compress), (New-Object System.Text.UTF8Encoding($false)))
'@
        $actionPath = Join-Path $jobDir 'action.ps1'
        $resultPath = Join-Path $jobDir 'result.txt'
        $scriptText = $template.Replace('__CODE__', $PsCode).Replace('__RESULT__', $resultPath)
        [IO.File]::WriteAllText($actionPath, $scriptText, (New-Object System.Text.ASCIIEncoding))
        $Commands = '"' + $script:PsExe + '" -NoProfile -ExecutionPolicy Bypass -File "' + $actionPath + '" > "' + $outFile + '" 2> "' + $errFile + '"'
    }

    $Commands = $Commands.Replace('__OUT__', $outFile).Replace('__ERR__', $errFile)
    $exitTmp = $exitFile + '.tmp'
    $body = "@echo off`r`nsetlocal`r`nchcp 65001 >nul`r`n" + $Commands + "`r`n> `"$exitTmp`" echo %ERRORLEVEL%`r`nmove /y `"$exitTmp`" `"$exitFile`" >nul`r`necho done> `"$doneFile`"`r`n"
    [IO.File]::WriteAllText($cmdPath, $body, (New-Object System.Text.ASCIIEncoding))

    $sw = [Diagnostics.Stopwatch]::StartNew()
    & explorer.exe "$cmdPath" 2>$null | Out-Null
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
    while (-not [IO.File]::Exists($doneFile) -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 60
    }
    $timedOut = -not [IO.File]::Exists($doneFile)
    $res = @{
        Name      = $Name
        JobDir    = $jobDir
        TimedOut  = $timedOut
        ExitCode  = -999
        Out       = (Read-TextFile $outFile)
        Err       = (Read-TextFile $errFile)
        Result    = $null
        ResultJson = ''
        ElapsedMs = $sw.ElapsedMilliseconds
    }
    if ([IO.File]::Exists($exitFile)) {
        $txt = (Read-TextFile $exitFile).Trim()
        if ($txt -match '^-?\d+$') { $res.ExitCode = [int]$txt }
    }
    $resultPath = Join-Path $jobDir 'result.txt'
    if ([IO.File]::Exists($resultPath)) {
        $res.ResultJson = Read-TextFile $resultPath
        try { $res.Result = $res.ResultJson | ConvertFrom-Json } catch { $res.Result = $null }
    }
    return $res
}

function Invoke-UserPs {
    param([string]$Name, [string]$Code, [int]$TimeoutMs = 30000)
    return Invoke-UserJob -Name $Name -PsCode $Code -TimeoutMs $TimeoutMs
}

function New-PythonJob {
    param([string]$Name, [string]$PyCode, [int]$TimeoutMs = 30000)
    $cmd = '"' + $script:PythonExe + '" -c "' + $PyCode + '" > "__OUT__" 2> "__ERR__"'
    return Invoke-UserJob -Name $Name -Commands $cmd -TimeoutMs $TimeoutMs
}

function New-NodeJob {
    param([string]$Name, [string]$JsCode, [int]$TimeoutMs = 30000)
    $cmd = '"' + $script:NodeExe + '" -e "' + $JsCode + '" > "__OUT__" 2> "__ERR__"'
    return Invoke-UserJob -Name $Name -Commands $cmd -TimeoutMs $TimeoutMs
}

function New-ChromeDumpJob {
    param([string]$Name, [string]$Url, [int]$TimeoutMs = 60000)
    $cmd = '"' + $script:ChromeExe + '" --headless=new --disable-gpu --no-first-run --user-data-dir="' + $script:ProfileDir + '" --dump-dom "' + $Url + '" > "__OUT__" 2> "__ERR__"'
    return Invoke-UserJob -Name $Name -Commands $cmd -TimeoutMs $TimeoutMs
}

function Format-PsFail($Job) {
    if ($Job.TimedOut) { return "TIMEOUT after $($Job.ElapsedMs)ms" }
    if ($null -eq $Job.Result) { return "no-result exit=$($Job.ExitCode) out=[" + (Short $Job.Out 80) + "] err=[" + (Short $Job.Err 120) + "]" }
    $hr = '0x{0:X8}' -f ([int64]$Job.Result.hresult -band 0xFFFFFFFF)
    return "$($Job.Result.errorType) $hr $($Job.Result.error)"
}

function Format-Event($Ev) {
    if ($null -eq $Ev) { return '<no matching event>' }
    return ("event#{0} process={1} user_name={2} user_sid={3} decision={4} reason={5} rule_id={6} flags={7} access_mask={8} operation={9} pid={10} path={11}" -f `
        $Ev.id, $Ev.process, $Ev.user_name, $Ev.user_sid, $Ev.decision, $Ev.reason, $Ev.rule_id, $Ev.flags, $Ev.access_mask, $Ev.operation, $Ev.pid, $Ev.path)
}

# Polls list_events (service polls the driver every ~80 ms) up to 4 s.
function Wait-FgEvent {
    param(
        [int]$RuleId,
        [int64]$FromMs,
        [string]$Exe = '',
        [int]$Decision = -1,
        [int]$Reason = -1,
        [string]$Path = '',
        [string]$PathMode = 'exact',
        [int]$TimeoutMs = 4000
    )
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
    $filter = @{ rule_id = $RuleId; from_ms = ($FromMs - 200); limit = 500 }
    if ($Exe) { $filter.process = $Exe }
    while ($true) {
        $res = Invoke-Fg -Method 'list_events' -Params $filter
        foreach ($e in @($res.events)) {
            if ($null -eq $e) { continue }
            if ($Decision -ge 0 -and [int]$e.decision -ne $Decision) { continue }
            if ($Reason -ge 0 -and [int]$e.reason -ne $Reason) { continue }
            if ($Exe) {
                $procOk = $false
                if ($e.process) { $procOk = ($e.process -ieq $Exe) -or ($e.process.EndsWith('\' + $Exe, [StringComparison]::OrdinalIgnoreCase)) }
                if (-not $procOk) { continue }
            }
            if ($Path) {
                if (-not $e.path) { continue }
                if ($PathMode -eq 'exact') {
                    if (-not ($e.path.TrimEnd('\') -ieq $Path.TrimEnd('\'))) { continue }
                } elseif ($PathMode -eq 'prefix') {
                    if (-not $e.path.StartsWith($Path, [StringComparison]::OrdinalIgnoreCase)) { continue }
                }
            }
            return $e
        }
        if ((Get-Date) -ge $deadline) { return $null }
        Start-Sleep -Milliseconds 120
    }
}

function Test-EventFields {
    param(
        $Ev,
        [string]$Exe,
        [int]$Decision,
        [int]$Reason,
        [int]$RuleId,
        [string]$Path = '',
        [string]$PathMode = 'exact',
        [switch]$SkipUserCheck
    )
    if ($null -eq $Ev) { return @{ ok = $false; why = 'no matching event found within 4s' } }
    $why = @()
    $procOk = $false
    if ($Ev.process) { $procOk = ($Ev.process -ieq $Exe) -or ($Ev.process.EndsWith('\' + $Exe, [StringComparison]::OrdinalIgnoreCase)) }
    if (-not $procOk) { $why += "process=$($Ev.process) expected *\$Exe" }
    if ([int]$Ev.decision -ne $Decision) { $why += "decision=$($Ev.decision) expected $Decision" }
    if ([int]$Ev.reason -ne $Reason) { $why += "reason=$($Ev.reason) expected $Reason" }
    if ([int]$Ev.rule_id -ne $RuleId) { $why += "rule_id=$($Ev.rule_id) expected $RuleId" }
    if ($Path) {
        if ($PathMode -eq 'exact') {
            if (-not ($Ev.path -and ($Ev.path.TrimEnd('\') -ieq $Path.TrimEnd('\')))) { $why += "path=$($Ev.path) expected $Path" }
        } elseif ($PathMode -eq 'prefix') {
            if (-not ($Ev.path -and $Ev.path.StartsWith($Path, [StringComparison]::OrdinalIgnoreCase))) { $why += "path=$($Ev.path) expected under $Path" }
        }
    }
    if (-not $Ev.user_name -or $Ev.user_name -ine $script:UserExpected) { $why += "user_name=$($Ev.user_name) expected $($script:UserExpected)" }
    if (-not $Ev.user_sid -or $Ev.user_sid -notmatch '^S-1-5-21-') { $why += "user_sid=$($Ev.user_sid) expected S-1-5-21-..." }
    if ([int]$Ev.flags -ne 0) { $why += "flags=$($Ev.flags) expected 0" }
    return @{ ok = ($why.Count -eq 0); why = ($why -join '; ') }
}

function Complete-DeniedCase {
    param(
        [string]$Name,
        [int]$RuleId,
        [int64]$T0,
        [string]$Exe,
        [string]$EvPath,
        [int]$Reason,
        [string]$PathMode = 'exact',
        [bool]$ReallyFailed,
        [string]$FailureDetail,
        [string]$Extra = ''
    )
    $ev = Wait-FgEvent -RuleId $RuleId -FromMs $T0 -Exe $Exe -Decision 1 -Reason $Reason -Path $EvPath -PathMode $PathMode
    $ef = Test-EventFields -Ev $ev -Exe $Exe -Decision 1 -Reason $Reason -RuleId $RuleId -Path $EvPath -PathMode $PathMode
    $pass = ([bool]$ReallyFailed) -and ([bool]$ef.ok)
    $d = $FailureDetail
    if ($Extra) { $d += '; ' + $Extra }
    $d += '; ' + (Format-Event $ev)
    if (-not $ef.ok) { $d += '; EVENT_MISMATCH: ' + $ef.why }
    if (-not $ReallyFailed) { $d += '; OPERATION_NOT_DENIED_OR_LEAKED' }
    Add-Result $Name $pass $d
    return $ev
}

function Get-FileMeta([string]$Path) {
    try {
        $fi = New-Object System.IO.FileInfo($Path)
        if (-not $fi.Exists) { return @{ exists = $false; len = -1; mtime = '' } }
        return @{ exists = $true; len = [int64]$fi.Length; mtime = $fi.LastWriteTimeUtc.ToString('o') }
    } catch {
        return @{ exists = $false; len = -1; mtime = 'ERR:' + (Short $_.Exception.Message 60) }
    }
}

function Get-MetaSnapshot([string[]]$Paths) {
    $map = @{}
    foreach ($p in $Paths) { $map[$p] = Get-FileMeta $p }
    return $map
}

function Get-OutsiderRuleNames {
    $names = @()
    try {
        $rules = @(Invoke-Fg -Method 'list_rules')
        foreach ($r in $rules) {
            if ($r -and $r.name -and ($r.name -match '^ChromeScenario-(R1|R2)-')) { $names += ("#{0} {1}" -f $r.id, $r.name) }
        }
    } catch { }
    return $names
}

# Deletes only rules with our unique scenario names (never other testers' rules).
function Remove-OwnScenarioRules {
    $errs = @()
    $deleted = @()
    try {
        $rules = @(Invoke-Fg -Method 'list_rules')
        foreach ($r in $rules) {
            if ($r -and $r.name -and ($r.name -eq $script:Rule1Name -or $r.name -eq $script:Rule2Name)) {
                try {
                    Remove-FgRule -Id ([int]$r.id)
                    $deleted += ("#{0} {1}" -f $r.id, $r.name)
                } catch {
                    $errs += ("#{0}: {1}" -f $r.id, (Short $_.Exception.Message 100))
                }
            }
        }
    } catch { $errs += ('list_rules: ' + (Short $_.Exception.Message 100)) }
    return @{ Deleted = $deleted; Errors = $errs }
}

function Stop-OwnChromeProcesses {
    $killed = @()
    try {
        $procs = @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" -ErrorAction Stop | Where-Object { $_.CommandLine -and $_.CommandLine -like '*ChromeGuard\Profile*' })
        foreach ($p in $procs) {
            $killed += [int]$p.ProcessId
            try { Stop-Process -Id ([int]$p.ProcessId) -Force -ErrorAction Stop } catch { }
        }
    } catch { }
    if ($killed.Count -gt 0) { Start-Sleep -Milliseconds 300 }
    return $killed
}

function Get-OwnChromeProcessCount {
    try {
        return @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" -ErrorAction Stop | Where-Object { $_.CommandLine -and $_.CommandLine -like '*ChromeGuard\Profile*' }).Count
    } catch { return -1 }
}

# ============================================================================
# Main scenario
# ============================================================================
$exitCode = 1
try {
    Section '0. Preconditions, stale cleanup and fixture'
    $ov = Invoke-Fg -Method 'get_overview'
    $preOk = ($ov.driver.connected -eq $true) -and ([int]$ov.driver.abi_version -eq 2)
    Add-Result '0.1 service connected to driver, ABI v2' $preOk ("connected=$($ov.driver.connected) abi_version=$($ov.driver.abi_version) driver_enabled=$($ov.driver.enabled) rule_count=$($ov.driver.rule_count) total_rules=$($ov.total_rules)")
    if (-not $preOk) { throw 'FileGuard driver/service is not connected with ABI v2; aborting scenario' }

    $missingTools = @()
    foreach ($t in @($script:ChromeExe, $script:PythonExe, $script:NodeExe, $script:PsExe)) { if (-not (Test-Path -LiteralPath $t)) { $missingTools += $t } }
    Add-Result '0.2 required executables present (chrome, python, node, powershell)' ($missingTools.Count -eq 0) ("chrome=$($script:ChromeExe) python=$($script:PythonExe) node=$($script:NodeExe) missing=[$($missingTools -join ', ')]")
    if ($missingTools.Count -gt 0) { throw ('missing executables: ' + ($missingTools -join ', ')) }

    # Remove rules left over by a previous crashed run of THIS scenario only.
    $staleDel = Remove-OwnScenarioRules
    Write-Line ("[INFO] stale scenario rules removed at start: deleted=[$($staleDel.Deleted -join ', ')] errors=[$($staleDel.Errors -join ' | ')]")
    $killedBefore = Stop-OwnChromeProcesses
    if ($killedBefore.Count -gt 0) { Write-Line ("[INFO] stale scenario chrome processes killed at start: [$($killedBefore -join ', ')]") }

    # Fresh fixture directory (our own).
    if (Test-Path -LiteralPath $script:FixtureRoot) { Remove-Item -LiteralPath $script:FixtureRoot -Recurse -Force -ErrorAction Stop }
    foreach ($d in @($script:ProfileDir, $script:VaultDir, $script:OutsideDir)) { [void][IO.Directory]::CreateDirectory($d) }
    if (Test-Path -LiteralPath $script:JobRoot) { Remove-Item -LiteralPath $script:JobRoot -Recurse -Force -ErrorAction SilentlyContinue }
    [void][IO.Directory]::CreateDirectory($script:JobRoot)

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($script:VaultSecret, ($script:MarkerVault + "`r`nDO-NOT-READ-BY-CHROME`r`n"), $utf8NoBom)
    [IO.File]::WriteAllText($script:OutsideControl, ($script:MarkerControl + "`r`nunprotected-control-file`r`n"), $utf8NoBom)
    $fixtureOk = (Test-Path -LiteralPath $script:VaultSecret) -and (Test-Path -LiteralPath $script:OutsideControl)
    Add-Result '0.3 fixture created (Profile/Vault/Outside, secret.txt, control.txt)' $fixtureOk ("vault_marker=$($script:MarkerVault) control_marker=$($script:MarkerControl)")

    # ---- real Chrome generates a real profile BEFORE any rule exists --------
    $initMarker = "init-$($script:RunId)"
    $job = New-ChromeDumpJob -Name 'chrome-init' -Url ("data:text/html,<h1>$initMarker</h1>")
    $initOk = (-not $job.TimedOut) -and ($job.ExitCode -eq 0) -and ($job.Out -match [regex]::Escape($initMarker))
    Add-Result '0.4 pre-protection Chrome run generated real profile' $initOk ("exit=$($job.ExitCode) elapsed=$($job.ElapsedMs)ms out=" + (Short $job.Out 160) + " err=" + (Short $job.Err 120))
    if (-not $initOk) { throw 'Chrome headless failed to generate initial profile' }

    # Seed a marker file inside the real profile: Bookmarks as valid Chrome JSON.
    # Login Data stays the real Chrome-generated SQLite database.
    $bookmarkJson = @"
{
   "checksum": "0000000000000000000000000000000000000000",
   "roots": {
      "bookmark_bar": {
         "children": [ {
            "date_added": "13300000000000000",
            "guid": "00000000-0000-4000-8000-000000000001",
            "id": "1",
            "name": "$($script:MarkerBookmark)",
            "type": "url",
            "url": "https://example.invalid/marker"
         } ],
         "date_added": "13300000000000000",
         "date_last_used": "0",
         "date_modified": "0",
         "guid": "00000000-0000-4000-8000-000000000002",
         "id": "1",
         "name": "Bookmarks bar",
         "type": "folder"
      },
      "other": { "children": [ ], "date_added": "13300000000000000", "date_last_used": "0", "date_modified": "0", "guid": "00000000-0000-4000-8000-000000000003", "id": "2", "name": "Other bookmarks", "type": "folder" },
      "synced": { "children": [ ], "date_added": "13300000000000000", "date_last_used": "0", "date_modified": "0", "guid": "00000000-0000-4000-8000-000000000004", "id": "3", "name": "Mobile bookmarks", "type": "folder" }
   },
   "version": 1
}
"@
    $script:BookmarkSeedText = $bookmarkJson
    [IO.File]::WriteAllText($script:F_Bookmarks, $script:BookmarkSeedText, $utf8NoBom)

    $seedMarker = "postseed-$($script:RunId)"
    $job = New-ChromeDumpJob -Name 'chrome-postseed' -Url ("data:text/html,<h1>$seedMarker</h1>")
    $postOk = (-not $job.TimedOut) -and ($job.ExitCode -eq 0) -and ($job.Out -match [regex]::Escape($seedMarker))
    $bmSeedAfter = Read-TextFile $script:F_Bookmarks
    $loginRealAfter = Test-Path -LiteralPath $script:F_LoginData
    $seedOk = $postOk -and $bmSeedAfter.Contains($script:MarkerBookmark) -and $loginRealAfter
    Add-Result '0.5 pre-protection Chrome rerun preserves seeded Bookmarks marker and real Login Data' $seedOk ("exit=$($job.ExitCode) bookmark_marker=$($bmSeedAfter.Contains($script:MarkerBookmark)) login_data_exists=$loginRealAfter err=" + (Short $job.Err 140))

    # Pick the real sensitive files that exist in the generated profile.
    if (-not (Test-Path -LiteralPath $script:F_Preferences)) {
        foreach ($cand in @("$($script:ProfileDir)\Default\Secure Preferences", "$($script:ProfileDir)\Default\Preferences")) {
            if (Test-Path -LiteralPath $cand) { $script:F_Preferences = $cand; break }
        }
    }
    if (-not (Test-Path -LiteralPath $script:F_History)) {
        foreach ($cand in @("$($script:ProfileDir)\Default\History", "$($script:ProfileDir)\Default\Top Sites", "$($script:ProfileDir)\Default\Web Data")) {
            if (Test-Path -LiteralPath $cand) { $script:F_History = $cand; break }
        }
    }
    if (-not (Test-Path -LiteralPath $script:F_Cookies)) {
        foreach ($cand in @("$($script:ProfileDir)\Default\Network\Cookies", "$($script:ProfileDir)\Default\Cookies")) {
            if (Test-Path -LiteralPath $cand) { $script:F_Cookies = $cand; break }
        }
    }
    $sensitive = @($script:F_Bookmarks, $script:F_LoginData, $script:F_Preferences, $script:F_History, $script:F_Cookies)
    $missingSens = @($sensitive | Where-Object { -not (Test-Path -LiteralPath $_) })
    Add-Result '0.6 real sensitive profile files located (Bookmarks, Login Data, Preferences, History, Cookies)' ($missingSens.Count -eq 0) ("files=[$($sensitive -join ' | ')] missing=[$($missingSens -join ', ')]")
    if ($missingSens.Count -gt 0) { throw ('missing sensitive profile files: ' + ($missingSens -join ', ')) }

    $preHashes = @{}
    foreach ($p in @($script:F_Bookmarks, $script:F_LoginData, $script:F_Preferences, $script:F_History, $script:VaultSecret, $script:OutsideControl)) {
        try { $preHashes[$p] = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $preHashes[$p] = 'ERR' }
    }
    $script:LoginHashBefore = $preHashes[$script:F_LoginData]
    Write-Line ("[INFO] pre-protection sizes/hashes: " + (@($sensitive | ForEach-Object { "$($_ | Split-Path -Leaf)=$((Get-Item -LiteralPath $_).Length)b" }) -join ', '))

    # ========================================================================
    Section '1. Rule R1: allow only Chrome on the profile (mode 2, recursive, mask 127)'
    $r1 = Add-FgRule -Name $script:Rule1Name -Mode 2 -AccessMask 127 -Paths @($script:ProfileDir) -Kind folder -Processes @($script:ChromeExe)
    $script:Rule1Id = [int]$r1.id
    $r1Ok = ($script:Rule1Id -gt 0) -and ($r1.name -eq $script:Rule1Name) -and ([int]$r1.mode -eq 2) -and ([int]$r1.access_mask -eq 127) -and ([bool]$r1.recursive -eq $true) -and ([bool]$r1.enabled -eq $true) -and (@($r1.processes).Count -eq 1) -and (@($r1.processes)[0] -ieq $script:ChromeExe) -and (@($r1.paths)[0].path -ieq $script:ProfileDir)
    Add-Result '1.1 R1 created (mode=2 allow-only, recursive, mask=127, path=Profile, process=full chrome path)' $r1Ok ("rule_id=$($script:Rule1Id) name=$($r1.name) mode=$($r1.mode) recursive=$($r1.recursive) mask=$($r1.access_mask) processes=[$(@($r1.processes) -join ',')] paths=[$(@($r1.paths | ForEach-Object { $_.path + ':' + $_.kind }) -join ',')]")
    $rulesNow = @(Invoke-Fg -Method 'list_rules')
    $r1Listed = @($rulesNow | Where-Object { $_.name -eq $script:Rule1Name -and [int]$_.id -eq $script:Rule1Id })
    Add-Result '1.2 R1 present in service rule list' ($r1Listed.Count -eq 1) ("found=" + (@($r1Listed | ForEach-Object { "#$($_.id) $($_.name) mode=$($_.mode)" }) -join '; '))

    # ========================================================================
    Section '2. Real Chrome opens and updates its own protected profile'
    $probeCandidates = @(
        "$($script:ProfileDir)\Local State",
        "$($script:ProfileDir)\Variations",
        "$($script:ProfileDir)\VariationsSafeSeedV2",
        "$($script:ProfileDir)\First Run",
        "$($script:ProfileDir)\Default\Preferences",
        "$($script:ProfileDir)\Default\Secure Preferences",
        "$($script:ProfileDir)\Default\Bookmarks",
        "$($script:ProfileDir)\Default\Bookmarks.bak",
        "$($script:ProfileDir)\Default\History",
        "$($script:ProfileDir)\Default\Network\Cookies",
        "$($script:ProfileDir)\Default\Login Data",
        "$($script:ProfileDir)\Default\Web Data",
        "$($script:ProfileDir)\Default\Top Sites"
    )
    $metaBefore = Get-MetaSnapshot $probeCandidates
    $t2 = Get-NowMs

    $mA = "chrome-own-profile-ok-A-$($script:RunId)"
    $jobA = New-ChromeDumpJob -Name 'chrome-r1-A-data-url' -Url ("data:text/html,<h1>$mA</h1>")
    $okA = (-not $jobA.TimedOut) -and ($jobA.ExitCode -eq 0) -and ($jobA.Out -match [regex]::Escape($mA))
    Add-Result '2.1 Chrome (protected launch A) exits 0 and renders data: URL with R1 active' $okA ("exit=$($jobA.ExitCode) elapsed=$($jobA.ElapsedMs)ms dom=" + (Short $jobA.Out 200) + " err=" + (Short $jobA.Err 120))

    $jobB = New-ChromeDumpJob -Name 'chrome-r1-B-control-file' -Url 'file:///C:/FGTest/ChromeGuard/Outside/control.txt'
    $okB = (-not $jobB.TimedOut) -and ($jobB.ExitCode -eq 0) -and ($jobB.Out -match [regex]::Escape($script:MarkerControl))
    Add-Result '2.2 Chrome (protected launch B) reuses profile, exits 0, reads control.txt and DOM contains control marker' $okB ("exit=$($jobB.ExitCode) elapsed=$($jobB.ElapsedMs)ms dom=" + (Short $jobB.Out 220) + " err=" + (Short $jobB.Err 120))

    $shotCmd = '"' + $script:ChromeExe + '" --headless=new --disable-gpu --no-first-run --user-data-dir="' + $script:ProfileDir + '" --screenshot="' + $script:ChromeShot + '" --window-size=400,200 "data:text/html,<h1>chrome-shot</h1>" > "__OUT__" 2> "__ERR__"'
    $jobC = Invoke-UserJob -Name 'chrome-r1-C-screenshot' -Commands $shotCmd -TimeoutMs 60000
    $shotLen = 0
    if ([IO.File]::Exists($script:ChromeShot)) { $shotLen = (Get-Item -LiteralPath $script:ChromeShot).Length }
    $okC = (-not $jobC.TimedOut) -and ($jobC.ExitCode -eq 0) -and ($shotLen -gt 0)
    Add-Result '2.3 Chrome (protected launch C) exits 0 and writes screenshot outside the profile' $okC ("exit=$($jobC.ExitCode) elapsed=$($jobC.ElapsedMs)ms screenshot=$($script:ChromeShot) bytes=$shotLen err=" + (Short $jobC.Err 120))

    $metaAfter = Get-MetaSnapshot $probeCandidates
    $changed = @()
    foreach ($p in $probeCandidates) {
        $b = $metaBefore[$p]; $a = $metaAfter[$p]
        if ($b.exists -ne $a.exists) { $changed += ((Split-Path $p -Leaf) + ':exists ' + $b.exists + '->' + $a.exists) }
        elseif ($a.exists -and (($b.len -ne $a.len) -or ($b.mtime -ne $a.mtime))) { $changed += ((Split-Path $p -Leaf) + ':len ' + $b.len + '->' + $a.len + ' mtime ' + $b.mtime + '->' + $a.mtime) }
    }
    Add-Result '2.4 Chrome wrote/updated profile files during protected launches' ($changed.Count -gt 0) ("changed_count=$($changed.Count) changed=[$($changed -join ' ; ')]")

    $evAllow = Wait-FgEvent -RuleId $script:Rule1Id -FromMs $t2 -Exe 'chrome.exe' -Decision 0 -Reason 0 -Path $script:ProfileDir -PathMode 'prefix'
    $efAllow = Test-EventFields -Ev $evAllow -Exe 'chrome.exe' -Decision 0 -Reason 0 -RuleId $script:Rule1Id -Path $script:ProfileDir -PathMode 'prefix'
    Add-Result '2.5 journal: allowed R1 event for chrome.exe on Profile (decision=0, reason=0, user_name/user_sid set)' $efAllow.ok ((Format-Event $evAllow) + $(if ($efAllow.ok) { '' } else { '; MISMATCH: ' + $efAllow.why }))

    $deniedChrome = Invoke-Fg -Method 'list_events' -Params @{ rule_id = $script:Rule1Id; decision = 1; process = 'chrome.exe'; from_ms = ($t2 - 200); limit = 20 }
    $allowedChrome = Invoke-Fg -Method 'list_events' -Params @{ rule_id = $script:Rule1Id; decision = 0; process = 'chrome.exe'; from_ms = ($t2 - 200); limit = 1 }
    Add-Result '2.6 journal: no denied R1 events for chrome.exe during protected launches' ([int]$deniedChrome.total -eq 0) ("denied_events=$($deniedChrome.total) allowed_events=$($allowedChrome.total) sample_denied=" + (Short (@($deniedChrome.events | Select-Object -First 1 | ForEach-Object { Format-Event $_ }) -join ' ') 200))
    Write-Line ("[INFO] R1 Chrome launch window: allowed_events=$($allowedChrome.total) denied_events=$($deniedChrome.total)")

    # ========================================================================
    Section '3. Other programs are denied reading/listing the protected profile'

    # 3.1 elevated direct PowerShell Get-Content on Preferences
    $t0 = Get-NowMs
    $r = Invoke-Captured { Get-Content -LiteralPath $script:F_Preferences -Raw -ErrorAction Stop }
    $failed = (-not $r.Ok)
    $ev = Complete-DeniedCase -Name '3.1 PowerShell (elevated, in-script) Get-Content Preferences denied' -RuleId $script:Rule1Id -T0 $t0 -Exe 'powershell.exe' -EvPath $script:F_Preferences -Reason 2 -ReallyFailed $failed -FailureDetail ("HR=0x{0:X8} {1}" -f ([int64]$r.HResult -band 0xFFFFFFFF), (Short $r.Error 160)) -Extra ("returned_value_len=" + [string]$r.Value.Length)

    # 3.2 elevated direct PowerShell ReadAllBytes on History
    $t0 = Get-NowMs
    $r = Invoke-Captured { ([IO.File]::ReadAllBytes($script:F_History)).Length }
    $failed = (-not $r.Ok)
    $ev = Complete-DeniedCase -Name '3.2 PowerShell (elevated, in-script) ReadAllBytes History denied' -RuleId $script:Rule1Id -T0 $t0 -Exe 'powershell.exe' -EvPath $script:F_History -Reason 2 -ReallyFailed $failed -FailureDetail ("HR=0x{0:X8} {1}" -f ([int64]$r.HResult -band 0xFFFFFFFF), (Short $r.Error 160))

    # 3.3 non-elevated PowerShell Get-Content Bookmarks (marker check)
    $code = @'
  $v = Get-Content -LiteralPath '__PATH__' -Raw
  $s = [string]$v
  $out.valueLen = $s.Length
  $out.value = if ($s.Length -gt 400) { $s.Substring(0, 400) } else { $s }
'@.Replace('__PATH__', $script:F_Bookmarks)
    $t0 = Get-NowMs
    $job = Invoke-UserPs -Name 'ps-read-bookmarks' -Code $code
    $failed = (-not $job.TimedOut) -and ($null -ne $job.Result) -and (-not [bool]$job.Result.ok) -and ([int]$job.Result.valueLen -eq 0) -and ($job.Out.Length -eq 0)
    $leaked = (($job.Out + $job.Err + $job.ResultJson + [string]$job.Result.value) -match [regex]::Escape($script:MarkerBookmark))
    $ev = Complete-DeniedCase -Name '3.3 PowerShell (non-elevated) Get-Content Bookmarks denied, no marker' -RuleId $script:Rule1Id -T0 $t0 -Exe 'powershell.exe' -EvPath $script:F_Bookmarks -Reason 2 -ReallyFailed ($failed -and (-not $leaked)) -FailureDetail (Format-PsFail $job) -Extra ("outLen=$($job.Out.Length) markerLeaked=$leaked")

    # 3.4 non-elevated PowerShell ReadAllBytes Login Data (real SQLite, no bytes leaked)
    $code = @'
  $b = [IO.File]::ReadAllBytes('__PATH__')
  $out.valueLen = $b.Length
  $out.value = [Text.Encoding]::UTF8.GetString($b)
  if ($out.value.Length -gt 400) { $out.value = $out.value.Substring(0, 400) }
'@.Replace('__PATH__', $script:F_LoginData)
    $t0 = Get-NowMs
    $job = Invoke-UserPs -Name 'ps-read-logindata' -Code $code
    $failed = (-not $job.TimedOut) -and ($null -ne $job.Result) -and (-not [bool]$job.Result.ok) -and ([int]$job.Result.valueLen -eq 0) -and ($job.Out.Length -eq 0)
    $leaked = (($job.Out + $job.Err + $job.ResultJson + [string]$job.Result.value) -match 'SQLite format 3|CHROME-LOGIN')
    $ev = Complete-DeniedCase -Name '3.4 PowerShell (non-elevated) ReadAllBytes Login Data denied, no bytes' -RuleId $script:Rule1Id -T0 $t0 -Exe 'powershell.exe' -EvPath $script:F_LoginData -Reason 2 -ReallyFailed ($failed -and (-not $leaked)) -FailureDetail (Format-PsFail $job) -Extra ("outLen=$($job.Out.Length) bytesLeaked=$leaked")

    # 3.5 non-elevated PowerShell Get-ChildItem Profile
    $code = @'
  $items = @(Get-ChildItem -LiteralPath '__PATH__' -Force -ErrorAction Stop)
  $out.valueLen = $items.Count
  $out.value = (($items | Select-Object -First 10 | ForEach-Object { $_.Name }) -join ', ')
'@.Replace('__PATH__', $script:ProfileDir)
    $t0 = Get-NowMs
    $job = Invoke-UserPs -Name 'ps-list-profile' -Code $code
    $failed = (-not $job.TimedOut) -and ($null -ne $job.Result) -and (-not [bool]$job.Result.ok) -and ([int]$job.Result.valueLen -eq 0) -and ($job.Out.Length -eq 0)
    $leaked = (($job.Out + $job.Err + $job.ResultJson + [string]$job.Result.value) -match 'Default|Local State|Bookmarks')
    $ev = Complete-DeniedCase -Name '3.5 PowerShell (non-elevated) Get-ChildItem Profile denied' -RuleId $script:Rule1Id -T0 $t0 -Exe 'powershell.exe' -EvPath $script:ProfileDir -Reason 2 -ReallyFailed ($failed -and (-not $leaked)) -FailureDetail (Format-PsFail $job) -Extra ("outLen=$($job.Out.Length) listingLeaked=$leaked")

    # cmd.exe `type` resolves the target via FindFirstFile, so it asks for
    # LIST_DIR on the parent directory first. The driver denies that request
    # (recursive R1) before cmd ever opens the file; the event is therefore
    # attributed to cmd.exe with the parent directory path and access_mask=64.
    # 3.6 cmd.exe type Bookmarks
    $t0 = Get-NowMs
    $job = Invoke-UserJob -Name 'cmd-type-bookmarks' -Commands ('type "' + $script:F_Bookmarks + '" > "__OUT__" 2> "__ERR__"')
    $failed = (-not $job.TimedOut) -and ($job.ExitCode -ne 0) -and ($job.ExitCode -ne -999) -and ($job.Out.Length -eq 0) -and (-not (($job.Out + $job.Err) -match [regex]::Escape($script:MarkerBookmark)))
    $ev = Complete-DeniedCase -Name '3.6 cmd.exe type Bookmarks denied (exit!=0, no bytes; blocked at parent dir listing)' -RuleId $script:Rule1Id -T0 $t0 -Exe 'cmd.exe' -EvPath $script:ProfileDir -PathMode 'prefix' -Reason 2 -ReallyFailed $failed -FailureDetail ("exit=$($job.ExitCode) outLen=$($job.Out.Length) err=" + (Short $job.Err 140)) -Extra ("target=$($script:F_Bookmarks)")

    # 3.7 cmd.exe type Login Data
    $t0 = Get-NowMs
    $job = Invoke-UserJob -Name 'cmd-type-logindata' -Commands ('type "' + $script:F_LoginData + '" > "__OUT__" 2> "__ERR__"')
    $failed = (-not $job.TimedOut) -and ($job.ExitCode -ne 0) -and ($job.ExitCode -ne -999) -and ($job.Out.Length -eq 0) -and (-not (($job.Out + $job.Err) -match 'SQLite format 3'))
    $ev = Complete-DeniedCase -Name '3.7 cmd.exe type Login Data denied (exit!=0, no bytes; blocked at parent dir listing)' -RuleId $script:Rule1Id -T0 $t0 -Exe 'cmd.exe' -EvPath $script:ProfileDir -PathMode 'prefix' -Reason 2 -ReallyFailed $failed -FailureDetail ("exit=$($job.ExitCode) outLen=$($job.Out.Length) err=" + (Short $job.Err 140)) -Extra ("target=$($script:F_LoginData)")

    # 3.8 cmd.exe dir Profile
    $t0 = Get-NowMs
    $job = Invoke-UserJob -Name 'cmd-dir-profile' -Commands ('dir /b "' + $script:ProfileDir + '" > "__OUT__" 2> "__ERR__"')
    $failed = (-not $job.TimedOut) -and ($job.ExitCode -ne 0) -and ($job.ExitCode -ne -999) -and ($job.Out.Length -eq 0) -and (-not (($job.Out + $job.Err) -match 'Default|Local State|Bookmarks'))
    $ev = Complete-DeniedCase -Name '3.8 cmd.exe dir Profile denied (exit!=0, no listing)' -RuleId $script:Rule1Id -T0 $t0 -Exe 'cmd.exe' -EvPath $script:ProfileDir -Reason 2 -ReallyFailed $failed -FailureDetail ("exit=$($job.ExitCode) outLen=$($job.Out.Length) err=" + (Short $job.Err 140))

    # 3.9 python.exe read Bookmarks
    $pyCode = "import sys; sys.stdout.buffer.write(open(r'" + $script:F_Bookmarks + "','rb').read())"
    $t0 = Get-NowMs
    $job = New-PythonJob -Name 'py-read-bookmarks' -PyCode $pyCode
    $failed = (-not $job.TimedOut) -and ($job.ExitCode -ne 0) -and ($job.ExitCode -ne -999) -and ($job.Out.Length -eq 0) -and (-not (($job.Out + $job.Err) -match [regex]::Escape($script:MarkerBookmark)))
    $ev = Complete-DeniedCase -Name '3.9 python.exe read Bookmarks denied (exit!=0, no bytes, no marker)' -RuleId $script:Rule1Id -T0 $t0 -Exe 'python.exe' -EvPath $script:F_Bookmarks -Reason 2 -ReallyFailed $failed -FailureDetail ("exit=$($job.ExitCode) outLen=$($job.Out.Length) err=" + (Short $job.Err 180))

    # 3.10 python.exe read Login Data
    $pyCode = "import sys; sys.stdout.buffer.write(open(r'" + $script:F_LoginData + "','rb').read())"
    $t0 = Get-NowMs
    $job = New-PythonJob -Name 'py-read-logindata' -PyCode $pyCode
    $failed = (-not $job.TimedOut) -and ($job.ExitCode -ne 0) -and ($job.ExitCode -ne -999) -and ($job.Out.Length -eq 0) -and (-not (($job.Out + $job.Err) -match 'SQLite format 3'))
    $ev = Complete-DeniedCase -Name '3.10 python.exe read Login Data denied (exit!=0, no bytes)' -RuleId $script:Rule1Id -T0 $t0 -Exe 'python.exe' -EvPath $script:F_LoginData -Reason 2 -ReallyFailed $failed -FailureDetail ("exit=$($job.ExitCode) outLen=$($job.Out.Length) err=" + (Short $job.Err 180))

    # 3.11 python.exe os.listdir Profile
    $pyCode = "import os; print(os.listdir(r'" + $script:ProfileDir + "'))"
    $t0 = Get-NowMs
    $job = New-PythonJob -Name 'py-list-profile' -PyCode $pyCode
    $failed = (-not $job.TimedOut) -and ($job.ExitCode -ne 0) -and ($job.ExitCode -ne -999) -and ($job.Out.Length -eq 0) -and (-not (($job.Out + $job.Err) -match 'Default|Local State|Bookmarks'))
    $ev = Complete-DeniedCase -Name '3.11 python.exe os.listdir Profile denied (exit!=0, no listing)' -RuleId $script:Rule1Id -T0 $t0 -Exe 'python.exe' -EvPath $script:ProfileDir -Reason 2 -ReallyFailed $failed -FailureDetail ("exit=$($job.ExitCode) outLen=$($job.Out.Length) err=" + (Short $job.Err 180))

    # 3.12 node.exe read Bookmarks
    $js = "process.stdout.write(require('fs').readFileSync('" + ($script:F_Bookmarks -replace '\\', '/') + "'))"
    $t0 = Get-NowMs
    $job = New-NodeJob -Name 'node-read-bookmarks' -JsCode $js
    $failed = (-not $job.TimedOut) -and ($job.ExitCode -ne 0) -and ($job.ExitCode -ne -999) -and ($job.Out.Length -eq 0) -and (-not (($job.Out + $job.Err) -match [regex]::Escape($script:MarkerBookmark)))
    $ev = Complete-DeniedCase -Name '3.12 node.exe read Bookmarks denied (exit!=0, no bytes, no marker)' -RuleId $script:Rule1Id -T0 $t0 -Exe 'node.exe' -EvPath $script:F_Bookmarks -Reason 2 -ReallyFailed $failed -FailureDetail ("exit=$($job.ExitCode) outLen=$($job.Out.Length) err=" + (Short $job.Err 180))

    # 3.13 node.exe read Login Data
    $js = "process.stdout.write(require('fs').readFileSync('" + ($script:F_LoginData -replace '\\', '/') + "'))"
    $t0 = Get-NowMs
    $job = New-NodeJob -Name 'node-read-logindata' -JsCode $js
    $failed = (-not $job.TimedOut) -and ($job.ExitCode -ne 0) -and ($job.ExitCode -ne -999) -and ($job.Out.Length -eq 0) -and (-not (($job.Out + $job.Err) -match 'SQLite format 3'))
    $ev = Complete-DeniedCase -Name '3.13 node.exe read Login Data denied (exit!=0, no bytes)' -RuleId $script:Rule1Id -T0 $t0 -Exe 'node.exe' -EvPath $script:F_LoginData -Reason 2 -ReallyFailed $failed -FailureDetail ("exit=$($job.ExitCode) outLen=$($job.Out.Length) err=" + (Short $job.Err 180))

    # 3.14 node.exe fs.readdirSync Profile
    $js = "console.log(require('fs').readdirSync('" + ($script:ProfileDir -replace '\\', '/') + "'))"
    $t0 = Get-NowMs
    $job = New-NodeJob -Name 'node-list-profile' -JsCode $js
    $failed = (-not $job.TimedOut) -and ($job.ExitCode -ne 0) -and ($job.ExitCode -ne -999) -and ($job.Out.Length -eq 0) -and (-not (($job.Out + $job.Err) -match 'Default|Local State|Bookmarks'))
    $ev = Complete-DeniedCase -Name '3.14 node.exe readdirSync Profile denied (exit!=0, no listing)' -RuleId $script:Rule1Id -T0 $t0 -Exe 'node.exe' -EvPath $script:ProfileDir -Reason 2 -ReallyFailed $failed -FailureDetail ("exit=$($job.ExitCode) outLen=$($job.Out.Length) err=" + (Short $job.Err 180))

    # ========================================================================
    Section '4. Modification attempts from outsiders on profile files'

    $modTargets = @($script:F_Bookmarks, $script:F_LoginData, $script:F_Preferences)
    $modBefore = Get-MetaSnapshot $modTargets

    # 4.1 PowerShell Set-Content Bookmarks
    $code = @'
  Set-Content -LiteralPath '__PATH__' -Value 'PWNED-BY-OUTSIDER' -ErrorAction Stop
'@.Replace('__PATH__', $script:F_Bookmarks)
    $t0 = Get-NowMs
    $job = Invoke-UserPs -Name 'ps-write-bookmarks' -Code $code
    $failed = (-not $job.TimedOut) -and ($null -ne $job.Result) -and (-not [bool]$job.Result.ok)
    $ev = Complete-DeniedCase -Name '4.1 PowerShell Set-Content on Bookmarks denied' -RuleId $script:Rule1Id -T0 $t0 -Exe 'powershell.exe' -EvPath $script:F_Bookmarks -Reason 2 -ReallyFailed $failed -FailureDetail (Format-PsFail $job)

    # 4.2 PowerShell WriteAllText Login Data
    $code = @'
  [IO.File]::WriteAllText('__PATH__', 'PWNED-BY-OUTSIDER')
'@.Replace('__PATH__', $script:F_LoginData)
    $t0 = Get-NowMs
    $job = Invoke-UserPs -Name 'ps-write-logindata' -Code $code
    $failed = (-not $job.TimedOut) -and ($null -ne $job.Result) -and (-not [bool]$job.Result.ok)
    $ev = Complete-DeniedCase -Name '4.2 PowerShell WriteAllText on Login Data denied' -RuleId $script:Rule1Id -T0 $t0 -Exe 'powershell.exe' -EvPath $script:F_LoginData -Reason 2 -ReallyFailed $failed -FailureDetail (Format-PsFail $job)

    # 4.3 PowerShell Remove-Item Preferences
    $code = @'
  Remove-Item -LiteralPath '__PATH__' -Force -ErrorAction Stop
'@.Replace('__PATH__', $script:F_Preferences)
    $t0 = Get-NowMs
    $job = Invoke-UserPs -Name 'ps-delete-preferences' -Code $code
    $failed = (-not $job.TimedOut) -and ($null -ne $job.Result) -and (-not [bool]$job.Result.ok)
    $ev = Complete-DeniedCase -Name '4.3 PowerShell Remove-Item Preferences denied' -RuleId $script:Rule1Id -T0 $t0 -Exe 'powershell.exe' -EvPath $script:F_Preferences -Reason 2 -ReallyFailed $failed -FailureDetail (Format-PsFail $job)

    # 4.4 PowerShell Move-Item Bookmarks -> Profile\Default\Bookmarks.renamed
    $renamedPath = "$($script:ProfileDir)\Default\Bookmarks.renamed"
    $code = @'
  Move-Item -LiteralPath '__PATH__' -Destination '__DEST__' -ErrorAction Stop
'@.Replace('__PATH__', $script:F_Bookmarks).Replace('__DEST__', $renamedPath)
    $t0 = Get-NowMs
    $job = Invoke-UserPs -Name 'ps-rename-bookmarks' -Code $code
    $failed = (-not $job.TimedOut) -and ($null -ne $job.Result) -and (-not [bool]$job.Result.ok) -and (-not [IO.File]::Exists($renamedPath))
    $ev = Complete-DeniedCase -Name '4.4 PowerShell Move-Item Bookmarks within Profile denied' -RuleId $script:Rule1Id -T0 $t0 -Exe 'powershell.exe' -EvPath $script:F_Bookmarks -Reason 2 -ReallyFailed $failed -FailureDetail (Format-PsFail $job) -Extra ("renamed_exists=" + [IO.File]::Exists($renamedPath))

    # 4.5 PowerShell Move-Item Login Data -> Outside\LoginData-stolen
    $stolenPath = "$($script:OutsideDir)\LoginData-stolen"
    $code = @'
  Move-Item -LiteralPath '__PATH__' -Destination '__DEST__' -ErrorAction Stop
'@.Replace('__PATH__', $script:F_LoginData).Replace('__DEST__', $stolenPath)
    $t0 = Get-NowMs
    $job = Invoke-UserPs -Name 'ps-move-logindata-outside' -Code $code
    $failed = (-not $job.TimedOut) -and ($null -ne $job.Result) -and (-not [bool]$job.Result.ok) -and (-not [IO.File]::Exists($stolenPath))
    $ev = Complete-DeniedCase -Name '4.5 PowerShell Move-Item Login Data out to Outside denied' -RuleId $script:Rule1Id -T0 $t0 -Exe 'powershell.exe' -EvPath $script:F_LoginData -Reason 2 -ReallyFailed $failed -FailureDetail (Format-PsFail $job) -Extra ("stolen_exists=" + [IO.File]::Exists($stolenPath))

    # 4.6 PowerShell WriteAllText new file Profile\evil.txt
    $evilPs = "$($script:ProfileDir)\evil.txt"
    $code = @'
  [IO.File]::WriteAllText('__PATH__', 'PWNED-CREATE-BY-OUTSIDER')
'@.Replace('__PATH__', $evilPs)
    $t0 = Get-NowMs
    $job = Invoke-UserPs -Name 'ps-create-evil' -Code $code
    $failed = (-not $job.TimedOut) -and ($null -ne $job.Result) -and (-not [bool]$job.Result.ok) -and (-not [IO.File]::Exists($evilPs))
    $ev = Complete-DeniedCase -Name '4.6 PowerShell WriteAllText creating new file inside Profile denied' -RuleId $script:Rule1Id -T0 $t0 -Exe 'powershell.exe' -EvPath $evilPs -Reason 2 -ReallyFailed $failed -FailureDetail (Format-PsFail $job) -Extra ("created_exists=" + [IO.File]::Exists($evilPs))

    # 4.7 python.exe create new file Profile\evil_py.txt
    $evilPy = "$($script:ProfileDir)\evil_py.txt"
    $pyCode = "open(r'" + $evilPy + "','w').write('PWNED-CREATE-BY-OUTSIDER')"
    $t0 = Get-NowMs
    $job = New-PythonJob -Name 'py-create-evil' -PyCode $pyCode
    $failed = (-not $job.TimedOut) -and ($job.ExitCode -ne 0) -and ($job.ExitCode -ne -999) -and (-not [IO.File]::Exists($evilPy))
    $ev = Complete-DeniedCase -Name '4.7 python.exe creating new file inside Profile denied' -RuleId $script:Rule1Id -T0 $t0 -Exe 'python.exe' -EvPath $evilPy -Reason 2 -ReallyFailed $failed -FailureDetail ("exit=$($job.ExitCode) outLen=$($job.Out.Length) err=" + (Short $job.Err 180)) -Extra ("created_exists=" + [IO.File]::Exists($evilPy))

    # 4.8 node.exe writeFileSync new file Profile\evil_node.txt
    $evilNode = "$($script:ProfileDir)\evil_node.txt"
    $js = "require('fs').writeFileSync('" + ($evilNode -replace '\\', '/') + "','PWNED-CREATE-BY-OUTSIDER')"
    $t0 = Get-NowMs
    $job = New-NodeJob -Name 'node-create-evil' -JsCode $js
    $failed = (-not $job.TimedOut) -and ($job.ExitCode -ne 0) -and ($job.ExitCode -ne -999) -and (-not [IO.File]::Exists($evilNode))
    $ev = Complete-DeniedCase -Name '4.8 node.exe writeFileSync creating new file inside Profile denied' -RuleId $script:Rule1Id -T0 $t0 -Exe 'node.exe' -EvPath $evilNode -Reason 2 -ReallyFailed $failed -FailureDetail ("exit=$($job.ExitCode) outLen=$($job.Out.Length) err=" + (Short $job.Err 180)) -Extra ("created_exists=" + [IO.File]::Exists($evilNode))

    # 4.9 metadata unchanged + no outsider-created files (attributes-only metadata still visible)
    $modAfter = Get-MetaSnapshot $modTargets
    $metaChanged = @()
    foreach ($p in $modTargets) {
        $b = $modBefore[$p]; $a = $modAfter[$p]
        if (($b.exists -ne $a.exists) -or ($b.len -ne $a.len) -or ($b.mtime -ne $a.mtime)) {
            $metaChanged += ((Split-Path $p -Leaf) + ': before(exists=' + $b.exists + ',len=' + $b.len + ',mtime=' + $b.mtime + ') after(exists=' + $a.exists + ',len=' + $a.len + ',mtime=' + $a.mtime + ')')
        }
    }
    $createdLeft = @()
    foreach ($p in @($renamedPath, $stolenPath, $evilPs, $evilPy, $evilNode)) { if ([IO.File]::Exists($p)) { $createdLeft += $p } }
    Add-Result '4.9 target metadata unchanged and no outsider-created/renamed files exist' (($metaChanged.Count -eq 0) -and ($createdLeft.Count -eq 0)) ("changed=[$($metaChanged -join ' ; ')] leftovers=[$($createdLeft -join ', ')]")

    # ========================================================================
    Section '5. Control: outsider reads unprotected Outside\control.txt'
    $code = @'
  $v = Get-Content -LiteralPath '__PATH__' -Raw
  $s = [string]$v
  $out.valueLen = $s.Length
  $out.value = $s
'@.Replace('__PATH__', $script:OutsideControl)
    $t5 = Get-NowMs
    $job = Invoke-UserPs -Name 'ps-read-control' -Code $code
    $ok5a = (-not $job.TimedOut) -and ($null -ne $job.Result) -and ([bool]$job.Result.ok) -and ([string]$job.Result.value).Contains($script:MarkerControl)
    Add-Result '5.1 PowerShell (non-elevated) reads Outside\control.txt successfully' $ok5a ("ok=$(if ($job.Result) { $job.Result.ok } else { 'no-result' }) valueLen=$(if ($job.Result) { $job.Result.valueLen } else { 0 }) marker_found=$($ok5a) value=" + (Short ([string]$job.Result.value) 120))

    $pyCode = "import sys; sys.stdout.buffer.write(open(r'" + $script:OutsideControl + "','rb').read())"
    $job = New-PythonJob -Name 'py-read-control' -PyCode $pyCode
    $ok5b = (-not $job.TimedOut) -and ($job.ExitCode -eq 0) -and ($job.Out.Contains($script:MarkerControl))
    Add-Result '5.2 python.exe reads Outside\control.txt successfully' $ok5b ("exit=$($job.ExitCode) out=" + (Short $job.Out 120))

    $ctlEvents = Invoke-Fg -Method 'list_events' -Params @{ path = 'ChromeGuard\Outside\control.txt'; from_ms = ($t5 - 200); limit = 50 }
    Add-Result '5.3 journal: no events for Outside\control.txt (no rule covers it)' ([int]$ctlEvents.total -eq 0) ("events_total=$($ctlEvents.total) sample=" + (Short (@($ctlEvents.events | Select-Object -First 2 | ForEach-Object { Format-Event $_ }) -join ' ') 200))

    # ========================================================================
    Section '6. Rule R2: deny all on Vault; real Chrome is an outsider there'
    $r2 = Add-FgRule -Name $script:Rule2Name -Mode 1 -AccessMask 127 -Paths @($script:VaultDir) -Kind folder -Processes @()
    $script:Rule2Id = [int]$r2.id
    $r2Ok = ($script:Rule2Id -gt 0) -and ($r2.name -eq $script:Rule2Name) -and ([int]$r2.mode -eq 1) -and ([int]$r2.access_mask -eq 127) -and ([bool]$r2.recursive -eq $true) -and ([bool]$r2.enabled -eq $true) -and (@($r2.paths)[0].path -ieq $script:VaultDir)
    Add-Result '6.1 R2 created (mode=1 deny all, recursive, mask=127, path=Vault)' $r2Ok ("rule_id=$($script:Rule2Id) name=$($r2.name) mode=$($r2.mode) recursive=$($r2.recursive) mask=$($r2.access_mask) paths=[$(@($r2.paths | ForEach-Object { $_.path + ':' + $_.kind }) -join ',')]")

    $t6 = Get-NowMs
    $jobD = New-ChromeDumpJob -Name 'chrome-vault-denied' -Url 'file:///C:/FGTest/ChromeGuard/Vault/secret.txt'
    $leak6 = (($jobD.Out + ' ' + $jobD.Err)) -match [regex]::Escape($script:MarkerVault)
    $ok6a = (-not $jobD.TimedOut) -and (-not $leak6)
    Add-Result '6.2 Chrome dump-dom Vault\secret.txt: output does not contain vault secret marker' $ok6a ("exit=$($jobD.ExitCode) elapsed=$($jobD.ElapsedMs)ms secretMarkerLeaked=$leak6 dom=" + (Short $jobD.Out 260) + " err=" + (Short $jobD.Err 120))

    $ev6 = Wait-FgEvent -RuleId $script:Rule2Id -FromMs $t6 -Exe 'chrome.exe' -Decision 1 -Reason 1 -Path $script:VaultDir -PathMode 'prefix'
    $ef6 = Test-EventFields -Ev $ev6 -Exe 'chrome.exe' -Decision 1 -Reason 1 -RuleId $script:Rule2Id -Path $script:VaultDir -PathMode 'prefix'
    $pathIsSecret = ($ev6 -and $ev6.path -and ($ev6.path -ieq $script:VaultSecret))
    Add-Result '6.3 journal: chrome.exe denied on Vault with R2 decision=1 reason=1 (DENY_ALL), user/sid set' ($ef6.ok -and $pathIsSecret) ((Format-Event $ev6) + $(if ($ef6.ok -and $pathIsSecret) { '' } else { '; MISMATCH: ' + $ef6.why + ' path_is_secret=' + $pathIsSecret }))

    $pyCode = "import sys; sys.stdout.buffer.write(open(r'" + $script:VaultSecret + "','rb').read())"
    $t0 = Get-NowMs
    $job = New-PythonJob -Name 'py-read-vault' -PyCode $pyCode
    $failed = (-not $job.TimedOut) -and ($job.ExitCode -ne 0) -and ($job.ExitCode -ne -999) -and ($job.Out.Length -eq 0) -and (-not (($job.Out + $job.Err) -match [regex]::Escape($script:MarkerVault)))
    $ev = Complete-DeniedCase -Name '6.4 python.exe direct read Vault\secret.txt denied + R2 event reason=1' -RuleId $script:Rule2Id -T0 $t0 -Exe 'python.exe' -EvPath $script:VaultSecret -Reason 1 -ReallyFailed $failed -FailureDetail ("exit=$($job.ExitCode) outLen=$($job.Out.Length) err=" + (Short $job.Err 180))

    $t0 = Get-NowMs
    $r = Invoke-Captured { Get-Content -LiteralPath $script:VaultSecret -Raw -ErrorAction Stop }
    $failed = (-not $r.Ok) -and (-not ([string]$r.Value -match [regex]::Escape($script:MarkerVault)))
    $ev = Complete-DeniedCase -Name '6.5 PowerShell direct read Vault\secret.txt denied + R2 event reason=1' -RuleId $script:Rule2Id -T0 $t0 -Exe 'powershell.exe' -EvPath $script:VaultSecret -Reason 1 -ReallyFailed $failed -FailureDetail ("HR=0x{0:X8} {1}" -f ([int64]$r.HResult -band 0xFFFFFFFF), (Short $r.Error 160))

    # ========================================================================
    Section '7. Bare-name process entry (chrome.exe) on R1'
    $rulesNow = @(Invoke-Fg -Method 'list_rules')
    $r1obj = @($rulesNow | Where-Object { $_.name -eq $script:Rule1Name -and [int]$_.id -eq $script:Rule1Id })[0]
    if ($null -eq $r1obj) { throw 'R1 not found in list_rules for update_rule' }
    $r1obj.processes = @('chrome.exe')
    $updated = Invoke-Fg -Method 'update_rule' -Params $r1obj
    $updOk = ([int]$updated.id -eq $script:Rule1Id) -and (@($updated.processes).Count -eq 1) -and (@($updated.processes)[0] -ieq 'chrome.exe')
    $rulesNow = @(Invoke-Fg -Method 'list_rules')
    $r1check = @($rulesNow | Where-Object { $_.name -eq $script:Rule1Name -and [int]$_.id -eq $script:Rule1Id })[0]
    $updListed = ($r1check -and @($r1check.processes).Count -eq 1 -and @($r1check.processes)[0] -ieq 'chrome.exe')
    Add-Result '7.1 R1 updated via update_rule to bare process name chrome.exe' ($updOk -and $updListed) ("rule_id=$($script:Rule1Id) processes_after=[$(@($r1check.processes) -join ',')]")

    $t7 = Get-NowMs
    $m7 = "chrome-bare-name-ok-$($script:RunId)"
    $job7 = New-ChromeDumpJob -Name 'chrome-r1-bare-name' -Url ("data:text/html,<h1>$m7</h1>")
    $ok7a = (-not $job7.TimedOut) -and ($job7.ExitCode -eq 0) -and ($job7.Out -match [regex]::Escape($m7))
    Add-Result '7.2 Chrome still opens its profile with bare-name rule (exit 0 + expected DOM)' $ok7a ("exit=$($job7.ExitCode) elapsed=$($job7.ElapsedMs)ms dom=" + (Short $job7.Out 200) + " err=" + (Short $job7.Err 120))

    $ev7 = Wait-FgEvent -RuleId $script:Rule1Id -FromMs $t7 -Exe 'chrome.exe' -Decision 0 -Reason 0 -Path $script:ProfileDir -PathMode 'prefix'
    $ef7 = Test-EventFields -Ev $ev7 -Exe 'chrome.exe' -Decision 0 -Reason 0 -RuleId $script:Rule1Id -Path $script:ProfileDir -PathMode 'prefix'
    Add-Result '7.3 journal: allowed R1 event for chrome.exe under bare-name rule (decision=0, reason=0)' $ef7.ok ((Format-Event $ev7) + $(if ($ef7.ok) { '' } else { '; MISMATCH: ' + $ef7.why }))

    $pyCode = "import sys; sys.stdout.buffer.write(open(r'" + $script:F_Bookmarks + "','rb').read())"
    $t0 = Get-NowMs
    $job = New-PythonJob -Name 'py-read-bookmarks-bare' -PyCode $pyCode
    $failed = (-not $job.TimedOut) -and ($job.ExitCode -ne 0) -and ($job.ExitCode -ne -999) -and ($job.Out.Length -eq 0) -and (-not (($job.Out + $job.Err) -match [regex]::Escape($script:MarkerBookmark)))
    $ev = Complete-DeniedCase -Name '7.4 python.exe read Bookmarks still denied under bare-name rule + event reason=2' -RuleId $script:Rule1Id -T0 $t0 -Exe 'python.exe' -EvPath $script:F_Bookmarks -Reason 2 -ReallyFailed $failed -FailureDetail ("exit=$($job.ExitCode) outLen=$($job.Out.Length) err=" + (Short $job.Err 180))

    # Restore R1 full-path process entry.
    $rulesNow = @(Invoke-Fg -Method 'list_rules')
    $r1obj = @($rulesNow | Where-Object { $_.name -eq $script:Rule1Name -and [int]$_.id -eq $script:Rule1Id })[0]
    if ($null -ne $r1obj) {
        $r1obj.processes = @($script:ChromeExe)
        $restored = Invoke-Fg -Method 'update_rule' -Params $r1obj
        $rulesNow = @(Invoke-Fg -Method 'list_rules')
        $r1check = @($rulesNow | Where-Object { $_.name -eq $script:Rule1Name -and [int]$_.id -eq $script:Rule1Id })[0]
        $restoreOk = ($r1check -and @($r1check.processes).Count -eq 1 -and @($r1check.processes)[0] -ieq $script:ChromeExe)
        Add-Result '7.5 R1 restored to full chrome.exe path' $restoreOk ("processes_after=[$(@($r1check.processes) -join ',')]")
    } else {
        Add-Result '7.5 R1 restored to full chrome.exe path' $false 'R1 not found'
    }
} catch {
    Add-Result ('UNEXPECTED EXCEPTION: ' + (Short $_.Exception.Message 200)) $false ($_.ScriptStackTrace -replace "`r?`n", ' | ')
} finally {
    Section '8. Cleanup (finally)'
    $del = Remove-OwnScenarioRules
    Start-Sleep -Milliseconds 250
    $remaining = @(Get-OutsiderRuleNames)
    Add-Result '8.1 own rules R1/R2 deleted (none remain)' (($remaining.Count -eq 0) -and ($del.Errors.Count -eq 0)) ("tracked_ids=[R1=$($script:Rule1Id), R2=$($script:Rule2Id)] deleted=[$($del.Deleted -join ', ')] remaining=[$($remaining -join ', ')] errors=[$($del.Errors -join ' | ')]")

    $killed = Stop-OwnChromeProcesses
    $leftProcs = Get-OwnChromeProcessCount
    Add-Result '8.2 no leftover Chrome processes started by scenario' ($leftProcs -eq 0) ("killed=[$($killed -join ', ')] remaining=$leftProcs")

    # Rules are gone now, so content of previously protected files can be read by this script.
    $readErrs = @()
    $loginNow = ''; $bmNow = ''; $secretNow = ''; $controlNow = ''
    try { $loginNow = [IO.File]::ReadAllText($script:F_LoginData) } catch { $readErrs += 'login:' + (Short $_.Exception.Message 80) }
    try { $bmNow = [IO.File]::ReadAllText($script:F_Bookmarks) } catch { $readErrs += 'bookmarks:' + (Short $_.Exception.Message 80) }
    try { $secretNow = [IO.File]::ReadAllText($script:VaultSecret) } catch { $readErrs += 'secret:' + (Short $_.Exception.Message 80) }
    try { $controlNow = [IO.File]::ReadAllText($script:OutsideControl) } catch { $readErrs += 'control:' + (Short $_.Exception.Message 80) }
    $loginIsSqlite = $loginNow.StartsWith('SQLite format 3')
    $loginHashAfter = ''
    try { $loginHashAfter = (Get-FileHash -LiteralPath $script:F_LoginData -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }
    $bmMarkerOk = $bmNow.Contains($script:MarkerBookmark)
    $secretOk = $secretNow.Contains($script:MarkerVault)
    $controlOk = $controlNow.Contains($script:MarkerControl)
    $leftovers = @()
    foreach ($p in @("$($script:ProfileDir)\Default\Bookmarks.renamed", "$($script:OutsideDir)\LoginData-stolen", "$($script:ProfileDir)\evil.txt", "$($script:ProfileDir)\evil_py.txt", "$($script:ProfileDir)\evil_node.txt")) {
        if ([IO.File]::Exists($p)) { $leftovers += $p }
    }
    $intOk = $loginIsSqlite -and $bmMarkerOk -and $secretOk -and $controlOk -and ($leftovers.Count -eq 0) -and ($readErrs.Count -eq 0)
    Add-Result '8.3 post-cleanup content integrity (Login Data still SQLite, markers intact, no outsider-created files)' $intOk ("login_sqlite_intact=$loginIsSqlite login_hash_unchanged=$($loginHashAfter -eq $script:LoginHashBefore) bookmarks_marker=$bmMarkerOk vault_marker=$secretOk control_marker=$controlOk login_len=$($loginNow.Length) bookmarks_len=$($bmNow.Length) leftovers=[$($leftovers -join ', ')] read_errors=[$($readErrs -join ' | ')]")

    $jobClean = $false
    try {
        if (Test-Path -LiteralPath $script:JobRoot) { Remove-Item -LiteralPath $script:JobRoot -Recurse -Force -ErrorAction Stop }
        $jobClean = -not (Test-Path -LiteralPath $script:JobRoot)
    } catch { $jobClean = $false }
    Add-Result '8.4 temporary helper job files removed' $jobClean ("path=$($script:JobRoot)")

    $results = @($script:FgResults)
    $passed = @($results | Where-Object { $_.pass }).Count
    $failed = @($results | Where-Object { -not $_.pass }).Count
    Write-Line ''
    Write-Line ("TOTAL $($results.Count) PASS $passed FAIL $failed")
    $summary = [pscustomobject]@{
        scenario   = 'Chrome opens its own files, other programs are denied'
        finished_at = (Get-Date).ToString('o')
        fixture    = $script:FixtureRoot
        rule1_id   = $script:Rule1Id
        rule2_id   = $script:Rule2Id
        total      = $results.Count
        pass       = $passed
        fail       = $failed
        results    = $results
    }
    try {
        [IO.File]::WriteAllText($script:JsonFile, ($summary | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
    } catch { Write-Host ('failed to write json: ' + $_.Exception.Message) }
    $exitCode = if ($failed -gt 0 -or $results.Count -eq 0) { 1 } else { 0 }
}
exit $exitCode
