# FileGuard scenario test: "ask user" (mode 4), "block important zone" (mode 1),
# "allow program's own zone" (mode 2), confirmation workflow, rule deletion,
# and SMB/UNC observation. Real operations against the live minifilter, no mocks.
#
# Self-elevates (UAC auto-consent in the test VM). Owns only:
#   * fixture dir  C:\FGTest\AskScenario\
#   * SMB share    FGASK
#   * rules it creates (tracked by id; never touches other testers' rules)
#   * chrome/python/node processes started by this scenario
#
# The script file is ASCII-only on purpose (Windows PowerShell 5.1 reads
# BOM-less UTF-8 as cp1251). Runtime log is written as UTF-8 (no BOM).
param(
    [switch]$Elevated
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\FgTestLib.ps1"

$logFile = Join-Path $PSScriptRoot 'ask-scenario-run.log'

# ---- self-elevation ---------------------------------------------------------
if (-not (Test-IsElevated)) {
    if (Test-Path -LiteralPath $logFile) { Remove-Item -LiteralPath $logFile -Force -ErrorAction SilentlyContinue }
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-Elevated')
    $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -ArgumentList $argList
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    if (Test-Path -LiteralPath $logFile) {
        Get-Content -LiteralPath $logFile -Encoding UTF8 | ForEach-Object { Write-Host $_ }
    } else {
        Write-Host '[FAIL] elevated run produced no log file'
        exit 1
    }
    exit $p.ExitCode
}

# ---- logging ----------------------------------------------------------------
$script:LogLines = New-Object System.Collections.ArrayList
function Write-Log {
    param([string]$Text = '')
    [void]$script:LogLines.Add($Text)
    Write-Host $Text
    [System.IO.File]::WriteAllText($logFile, ($script:LogLines -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
}
function Section {
    param([string]$Title)
    Write-Log ''
    Write-Log ('=== ' + $Title + ' ===')
}
# Override Add-Result from FgTestLib so results also go to the log file.
function Add-Result {
    param([string]$Name, [bool]$Pass, [string]$Details = '')
    [void]$script:FgResults.Add([pscustomobject]@{ test = $Name; pass = $Pass; details = $Details })
    $tag = if ($Pass) { 'PASS' } else { 'FAIL' }
    Write-Log ("[{0}] {1}{2}" -f $tag, $Name, $(if ($Details) { " :: $Details" } else { '' }))
}

# ---- constants / paths ------------------------------------------------------
$script:Root = 'C:\FGTest\AskScenario'
$script:Important = Join-Path $script:Root 'Important'
$script:Downloads = Join-Path $script:Root 'Downloads'
$script:Own = Join-Path $script:Root 'Own'
$script:Tools = Join-Path $script:Root 'tools'
$script:ChromeProfile = Join-Path $script:Root 'chrome-profile'
$script:ClientPy = Join-Path $script:Tools 'client.py'
$script:ChromeExe = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
$script:PythonExe = 'C:\Program Files\Python315\python.exe'
$script:NodeExe = 'C:\Program Files\nodejs\node.exe'
$script:ShareName = 'FGASK'
$script:ExpectedUser = 'KOMPUTER\user'

$script:CreatedRuleIds = New-Object System.Collections.ArrayList
$script:R2Id = 0

$M = @{
    Tokens = 'ASK-IMPORTANT-TOKENS-9F4C2A7E'
    Keys   = 'ASK-IMPORTANT-KEYS-3B7D1E55'
    Dump   = 'ASK-DUMP-LOG-5A8E6C19'
    App    = 'ASK-APP-LOG-1D9F4B73'
    Own    = 'ASK-OWN-ALLOWED-7C2E8A42'
    Temp   = 'ASK-TEMP-ASK-6E2B9D10'
}

# ---- helpers ----------------------------------------------------------------
function Get-Rule {
    param([int]$Id)
    $rules = Invoke-Fg -Method 'list_rules'
    return (@($rules | Where-Object { $_.id -eq $Id }) | Select-Object -First 1)
}

function Get-Pending {
    return @(Invoke-Fg -Method 'get_pending_confirmations')
}

function Get-LatestEventId {
    $res = Invoke-Fg -Method 'list_events' -Params @{ limit = 1 }
    $evs = @($res.events)
    if ($evs.Count -eq 0) { return [long]0 }
    return [long]$evs[0].id
}

function Get-EventById {
    param([int]$RuleId, [long]$Id)
    if ($Id -le 0) { return $null }
    $res = Invoke-Fg -Method 'list_events' -Params @{ rule_id = $RuleId; limit = 500 }
    return (@($res.events | Where-Object { $_.id -eq $Id }) | Select-Object -First 1)
}

function Format-Event {
    param($e)
    if ($null -eq $e) { return '<none>' }
    return ("id={0} rule_id={1} rule_name='{2}' decision={3} reason={4} flags={5} ack={6} process='{7}' path='{8}' access_mask={9} op={10} pid={11} user='{12}' sid='{13}'" -f `
        $e.id, $e.rule_id, $e.rule_name, $e.decision, $e.reason, $e.flags, $e.acknowledged, $e.process, $e.path, $e.access_mask, $e.operation, $e.pid, $e.user_name, $e.user_sid)
}

# Polls the journal for the newest event matching the given criteria.
# Returns the matching EventRecord or $null on timeout.
function Wait-Event {
    param(
        [int]$RuleId,
        [string]$Process = '',
        [string]$Path = '',
        [int]$Decision = -1,
        [int]$Reason = -1,
        [int]$FlagsBit1 = -1,   # -1 = any, 0 = NEEDS_CONFIRMATION clear, 1 = set
        [long]$AfterId = 0,
        [int]$TimeoutMs = 4000
    )
    $filter = @{ rule_id = $RuleId; limit = 500 }
    if ($Process) { $filter.process = $Process }
    if ($Path) { $filter.path = $Path }
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
    while ($true) {
        $res = Invoke-Fg -Method 'list_events' -Params $filter
        $found = @($res.events | Where-Object {
            ($_.id -gt $AfterId) -and
            ($Decision -lt 0 -or $_.decision -eq $Decision) -and
            ($Reason -lt 0 -or $_.reason -eq $Reason) -and
            ($FlagsBit1 -lt 0 -or ((($_.flags -band 1) -ne 0) -eq ($FlagsBit1 -eq 1))) -and
            (-not $Path -or $_.path -like "*$Path*") -and
            (-not $Process -or $_.process -like "*$Process*")
        }) | Select-Object -First 1
        if ($found) { return $found }
        if ((Get-Date) -ge $deadline) { return $null }
        Start-Sleep -Milliseconds 100
    }
}

function Wait-PendingId {
    param([long]$Id, [int]$TimeoutMs = 4000)
    if ($Id -le 0) { return $null }
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
    while ($true) {
        $found = @((Get-Pending) | Where-Object { $_.id -eq $Id }) | Select-Object -First 1
        if ($found) { return $found }
        if ((Get-Date) -ge $deadline) { return $null }
        Start-Sleep -Milliseconds 100
    }
}

function Wait-PendingGone {
    param([long]$Id, [int]$TimeoutMs = 4000)
    if ($Id -le 0) { return $false }
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
    while ($true) {
        $left = @((Get-Pending) | Where-Object { $_.id -eq $Id })
        if ($left.Count -eq 0) { return $true }
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Milliseconds 100
    }
}

function Wait-PendingRuleGone {
    param([int]$RuleId, [int]$TimeoutMs = 4000)
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
    while ($true) {
        $left = @((Get-Pending) | Where-Object { $_.rule_id -eq $RuleId })
        if ($left.Count -eq 0) { return $true }
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Milliseconds 100
    }
}

function Wait-PendingRuleProcessGone {
    param([int]$RuleId, [string]$Process, [int]$TimeoutMs = 4000)
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
    while ($true) {
        $left = @((Get-Pending) | Where-Object { $_.rule_id -eq $RuleId -and $_.process -ieq $Process })
        if ($left.Count -eq 0) { return $true }
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Milliseconds 100
    }
}

# Runs a child process with stdout/stderr captured through pipes (no PowerShell
# NativeCommandError noise). Returns Completed, Exit, Out, Err, Combined.
function Invoke-ProcessCapture {
    param([string]$Exe, [string]$Arguments, [int]$TimeoutMs = 60000)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $ot = $p.StandardOutput.ReadToEndAsync()
    $et = $p.StandardError.ReadToEndAsync()
    $finished = $p.WaitForExit($TimeoutMs)
    if (-not $finished) { try { $p.Kill() } catch { } }
    $out = ''
    $err = ''
    try { $out = $ot.GetAwaiter().GetResult() } catch { }
    try { $err = $et.GetAwaiter().GetResult() } catch { }
    $exit = if ($finished) { $p.ExitCode } else { -1 }
    return @{ Completed = $finished; Exit = $exit; Out = $out.Trim(); Err = $err.Trim(); Combined = (($out + "`n" + $err).Trim()) }
}

function Invoke-PythonClient {
    param([string]$RelativePath)
    $full = Join-Path $script:Root $RelativePath
    $r = Invoke-ProcessCapture -Exe $script:PythonExe -Arguments ("`"$($script:ClientPy)`" `"$full`"") -TimeoutMs 30000
    $parsed = $null
    try { $parsed = $r.Out | ConvertFrom-Json } catch { $parsed = $null }
    return @{ Exit = $r.Exit; Raw = $r.Out; Json = $parsed }
}

function Invoke-NodeEval {
    param([string]$Script, [int]$TimeoutMs = 30000)
    return Invoke-ProcessCapture -Exe $script:NodeExe -Arguments ("-e `"$Script`"") -TimeoutMs $TimeoutMs
}

function Invoke-ChromeDumpDom {
    param([string]$Url, [int]$TimeoutMs = 60000)
    # --do-not-de-elevate keeps Chrome in this elevated process tree; without it
    # Chrome relaunches itself de-elevated and the redirected --dump-dom output is lost.
    $chromeArgs = "--headless=new --disable-gpu --no-first-run --do-not-de-elevate --user-data-dir=`"$($script:ChromeProfile)`" --dump-dom `"$Url`""
    return Invoke-ProcessCapture -Exe $script:ChromeExe -Arguments $chromeArgs -TimeoutMs $TimeoutMs
}

function Invoke-Section {
    param([string]$Title, [scriptblock]$Body)
    Section $Title
    try {
        & $Body
    } catch {
        Add-Result ($Title + ': unexpected script error') $false ($_.Exception.Message + ' (line ' + $_.InvocationInfo.ScriptLineNumber + ')')
    }
}

function Stop-ScenarioProcesses {
    $killed = 0
    try {
        $procs = @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" -ErrorAction SilentlyContinue | Where-Object {
            $_.CommandLine -like '*AskScenario\chrome-profile*' -or $_.CommandLine -like '*AskScenario/chrome-profile*'
        })
        foreach ($pr in $procs) {
            try { Stop-Process -Id $pr.ProcessId -Force -ErrorAction SilentlyContinue; $killed++ } catch { }
        }
    } catch { }
    try {
        $leftovers = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
            ($_.Name -ieq 'python.exe' -or $_.Name -ieq 'node.exe') -and ($_.CommandLine -like '*AskScenario*')
        })
        foreach ($pr in $leftovers) {
            try { Stop-Process -Id $pr.ProcessId -Force -ErrorAction SilentlyContinue; $killed++ } catch { }
        }
    } catch { }
    return $killed
}

# ---- main -------------------------------------------------------------------
Write-Log ('FileGuard ask-scenario run at ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') + ' (user=' + [Security.Principal.WindowsIdentity]::GetCurrent().Name + ', elevated=' + (Test-IsElevated) + ')')

$fatalAbort = $false
try {
    Invoke-Section 'Preflight' {
        $ov = Invoke-Fg -Method 'get_overview'
        $connected = [bool]$ov.driver.connected
        $abi = [int]$ov.driver.abi_version
        Add-Result 'preflight: driver connected, ABI v2, protection enabled' ($connected -and $abi -eq 2 -and $ov.driver.enabled -and $ov.protection_enabled) ("connected=$connected abi_version=$abi driver_enabled=$($ov.driver.enabled) protection_enabled=$($ov.protection_enabled) driver_rules=$($ov.driver.rule_count) total_rules=$($ov.total_rules) pending_total=$(@($ov.pending).Count)")
        if (-not ($connected -and $abi -eq 2)) {
            $script:FatalAbort = $true
            throw 'driver/service not ready (connected and abi_version=2 required)'
        }
        $exeChecks = @(
            @{ Name = 'chrome.exe'; Path = $script:ChromeExe },
            @{ Name = 'python.exe'; Path = $script:PythonExe },
            @{ Name = 'node.exe'; Path = $script:NodeExe }
        )
        $missing = @($exeChecks | Where-Object { -not (Test-Path -LiteralPath $_.Path) } | ForEach-Object { $_.Name })
        Add-Result 'preflight: chrome.exe, python.exe, node.exe present' ($missing.Count -eq 0) ("missing=[$($missing -join ', ')]")
        if ($missing.Count -gt 0) { $script:FatalAbort = $true; throw 'required executables missing' }
    }

    if (-not $script:FatalAbort) {
        Invoke-Section 'Fixture setup' {
            # Cleanup leftovers from a previously aborted run of THIS scenario only.
            try {
                $oldShare = Get-SmbShare -Name $script:ShareName -ErrorAction SilentlyContinue
                if ($oldShare) { Remove-SmbShare -Name $script:ShareName -Force -ErrorAction SilentlyContinue }
            } catch { }
            [void](Stop-ScenarioProcesses)
            Start-Sleep -Milliseconds 300
            if (Test-Path -LiteralPath $script:ChromeProfile) { Remove-Item -LiteralPath $script:ChromeProfile -Recurse -Force -ErrorAction SilentlyContinue }

            foreach ($d in @($script:Root, $script:Important, (Join-Path $script:Important 'sub'), $script:Downloads, (Join-Path $script:Downloads 'logs'), $script:Own, $script:Tools, $script:ChromeProfile)) {
                New-Item -ItemType Directory -Force -Path $d | Out-Null
            }
            $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
            [System.IO.File]::WriteAllText((Join-Path $script:Important 'tokens.txt'), $M.Tokens + "`n", $utf8NoBom)
            [System.IO.File]::WriteAllText((Join-Path $script:Important 'sub\keys.txt'), $M.Keys + "`n", $utf8NoBom)
            [System.IO.File]::WriteAllText((Join-Path $script:Downloads 'dump.log'), $M.Dump + "`n", $utf8NoBom)
            [System.IO.File]::WriteAllText((Join-Path $script:Downloads 'logs\app.log'), $M.App + "`n", $utf8NoBom)
            [System.IO.File]::WriteAllText((Join-Path $script:Own 'own.txt'), $M.Own + "`n", $utf8NoBom)
            $clientSrc = @'
import json
import sys

def main():
    if len(sys.argv) < 2:
        print(json.dumps({"ok": False, "error": "usage: client.py <path>"}))
        return 0
    path = sys.argv[1]
    try:
        with open(path, "rb") as fh:
            data = fh.read()
        text = data.decode("utf-8", "replace").strip()
        print(json.dumps({"ok": True, "bytes": len(data), "marker": text}))
    except OSError as exc:
        print(json.dumps({"ok": False, "error": type(exc).__name__ + ": " + str(exc)}))
    return 0

if __name__ == "__main__":
    sys.exit(main())
'@
            [System.IO.File]::WriteAllText($script:ClientPy, $clientSrc + "`n", $utf8NoBom)

            $paths = @(
                'Important\tokens.txt', 'Important\sub\keys.txt', 'Downloads\dump.log',
                'Downloads\logs\app.log', 'Own\own.txt', 'tools\client.py'
            )
            $missingFiles = @($paths | Where-Object { -not (Test-Path -LiteralPath (Join-Path $script:Root $_)) })
            Add-Result 'setup: fixture files created under C:\FGTest\AskScenario' ($missingFiles.Count -eq 0) ("missing=[$($missingFiles -join ', ')] markers: tokens=$($M.Tokens) keys=$($M.Keys) dump=$($M.Dump) app=$($M.App) own=$($M.Own)")

            # Create the SMB share before any rule is active: creating a share over a
            # folder that is already protected by a minifilter rule can itself be denied.
            $shareOk = $false
            $shareErr = ''
            try {
                $oldShare = Get-SmbShare -Name $script:ShareName -ErrorAction SilentlyContinue
                if ($oldShare) { Remove-SmbShare -Name $script:ShareName -Force -ErrorAction SilentlyContinue }
                $null = New-SmbShare -Name $script:ShareName -Path $script:Downloads -ErrorAction Stop
                $si = Get-SmbShare -Name $script:ShareName -ErrorAction Stop
                $shareOk = ($null -ne $si) -and ($si.Path -ieq $script:Downloads)
            } catch {
                $shareErr = $_.Exception.Message
            }
            Add-Result 'setup: SMB share FGASK created for Downloads before rules are added' $shareOk ("share=$($script:ShareName) path=$($script:Downloads) error='$shareErr'")
        }

        # =====================================================================
        # 1. R1 "Important" immediate block (mode 1)
        # =====================================================================
        Invoke-Section 'R1: Important - immediate block (mode 1 deny all)' {
            $r1 = Add-FgRule -Name 'AskScenario-R1-Important' -Mode 1 -AccessMask 127 -Paths @($script:Important) -Kind folder -Processes @()
            [void]$script:CreatedRuleIds.Add([int]$r1.id)
            Add-Result 'R1: rule created (mode 1, recursive, mask 127, Important folder)' ($r1.id -gt 0 -and $r1.mode -eq 1 -and $r1.recursive -eq $true -and $r1.access_mask -eq 127 -and @($r1.paths).Count -eq 1) ("rule_id=$($r1.id) name='$($r1.name)' path='$($r1.paths[0].path)' recursive=$($r1.recursive) mode=$($r1.mode) mask=$($r1.access_mask) processes=[$(@($r1.processes) -join ';')]")

            # --- Python client on Important\tokens.txt
            $py1 = Invoke-PythonClient 'Important\tokens.txt'
            $py1Denied = ($null -ne $py1.Json) -and ($py1.Json.ok -eq $false) -and ($py1.Json.error -like 'PermissionError*') -and ($py1.Raw -notlike "*$($M.Tokens)*")
            Add-Result 'R1: python client denied for real (PermissionError, no marker)' $py1Denied ("exit=$($py1.Exit) raw='$($py1.Raw)'")
            $evPy1 = Wait-Event -RuleId $r1.id -Process 'python.exe' -Path 'tokens.txt' -Decision 1 -Reason 1 -FlagsBit1 0 -TimeoutMs 4000
            $evPy1Ok = ($null -ne $evPy1) -and $evPy1.decision -eq 1 -and $evPy1.reason -eq 1 -and (($evPy1.flags -band 1) -eq 0) -and $evPy1.rule_id -eq $r1.id -and $evPy1.process -like '*python.exe' -and $evPy1.user_name -eq $script:ExpectedUser -and -not [string]::IsNullOrWhiteSpace($evPy1.user_sid) -and $evPy1.path -like '*tokens.txt'
            Add-Result 'R1: python event decision=1 reason=1(DENY_ALL), no NEEDS_CONFIRMATION, rule R1, python.exe, user+SID' $evPy1Ok (Format-Event $evPy1)

            # --- Python client on recursive subfolder Important\sub\keys.txt
            $pyKeys = Invoke-PythonClient 'Important\sub\keys.txt'
            $pyKeysDenied = ($null -ne $pyKeys.Json) -and ($pyKeys.Json.ok -eq $false) -and ($pyKeys.Json.error -like 'PermissionError*') -and ($pyKeys.Raw -notlike "*$($M.Keys)*")
            Add-Result 'R1: python client denied on recursive subfolder file Important\sub\keys.txt' $pyKeysDenied ("exit=$($pyKeys.Exit) raw='$($pyKeys.Raw)'")
            $evKeys = Wait-Event -RuleId $r1.id -Process 'python.exe' -Path 'keys.txt' -Decision 1 -Reason 1 -FlagsBit1 0 -TimeoutMs 4000
            Add-Result 'R1: recursive event for Important\sub\keys.txt reason=1(DENY_ALL)' (($null -ne $evKeys) -and $evKeys.decision -eq 1 -and $evKeys.reason -eq 1 -and (($evKeys.flags -band 1) -eq 0) -and $evKeys.path -like '*keys.txt') (Format-Event $evKeys)

            # --- PowerShell direct read
            $ps1 = Invoke-Captured { Get-Content -LiteralPath (Join-Path $script:Important 'tokens.txt') -Raw }
            Add-Result 'R1: PowerShell Get-Content denied for real, no marker' ((-not $ps1.Ok) -and ([string]$ps1.Value -notlike "*$($M.Tokens)*")) ("ok=$($ps1.Ok) error='$($ps1.Error)' HR=0x$('{0:X8}' -f $ps1.HResult)")
            $evPs1 = Wait-Event -RuleId $r1.id -Process 'powershell.exe' -Path 'tokens.txt' -Decision 1 -Reason 1 -FlagsBit1 0 -TimeoutMs 4000
            Add-Result 'R1: PowerShell event decision=1 reason=1(DENY_ALL), no NEEDS_CONFIRMATION, user+SID' (($null -ne $evPs1) -and $evPs1.decision -eq 1 -and $evPs1.reason -eq 1 -and (($evPs1.flags -band 1) -eq 0) -and $evPs1.rule_id -eq $r1.id -and $evPs1.process -like '*powershell.exe' -and $evPs1.user_name -eq $script:ExpectedUser -and -not [string]::IsNullOrWhiteSpace($evPs1.user_sid)) (Format-Event $evPs1)

            # --- No pending confirmations for R1
            Start-Sleep -Milliseconds 300
            $pendAll = @(Get-Pending)
            $pendR1 = @($pendAll | Where-Object { $_.rule_id -eq $r1.id })
            $confR1 = Invoke-Fg -Method 'list_events' -Params @{ rule_id = $r1.id; only_confirmations = $true; limit = 50 }
            Add-Result 'R1: no pending confirmations for R1 (flags bit never set)' ($pendR1.Count -eq 0 -and @($confR1.events).Count -eq 0) ("pending_for_R1=$($pendR1.Count) confirmation_events_for_R1=$(@($confR1.events).Count) pending_total_global=$($pendAll.Count)")

            # --- Real Chrome headless: control read of unprotected Own\own.txt
            $chromeCtl = Invoke-ChromeDumpDom 'file:///C:/FGTest/AskScenario/Own/own.txt'
            Add-Result 'R1: Chrome headless control read of unprotected Own\own.txt returns marker' ($chromeCtl.Completed -and ($chromeCtl.Out -like "*$($M.Own)*")) ("completed=$($chromeCtl.Completed) exit=$($chromeCtl.Exit) out_len=$($chromeCtl.Out.Length) has_marker=$($chromeCtl.Out -like "*$($M.Own)*")")

            # --- Real Chrome headless on protected Important\tokens.txt
            $chromeBlk = Invoke-ChromeDumpDom 'file:///C:/FGTest/AskScenario/Important/tokens.txt'
            $chromeLeak = $chromeBlk.Out -like "*$($M.Tokens)*"
            $domFlat = ($chromeBlk.Out -replace '\s+', ' ').Trim()
            if ($domFlat.Length -gt 320) { $domFlat = $domFlat.Substring(0, 320) + '...' }
            $chromeErrFlat = ($chromeBlk.Err -replace '\s+', ' ').Trim()
            if ($chromeErrFlat.Length -gt 260) { $chromeErrFlat = $chromeErrFlat.Substring(0, 260) + '...' }
            Add-Result 'R1: Chrome headless completed, DOM lacks ASK-IMPORTANT-TOKENS marker' ($chromeBlk.Completed -and (-not $chromeLeak)) ("completed=$($chromeBlk.Completed) exit=$($chromeBlk.Exit) out_len=$($chromeBlk.Out.Length) has_marker=$chromeLeak dom='$domFlat' stderr='$chromeErrFlat'")
            $evChrome = Wait-Event -RuleId $r1.id -Process 'chrome.exe' -Path 'tokens.txt' -Decision 1 -Reason 1 -FlagsBit1 0 -TimeoutMs 5000
            Add-Result 'R1: journal has Chrome event decision=1 reason=1(DENY_ALL) rule R1 for tokens.txt, user+SID' (($null -ne $evChrome) -and $evChrome.decision -eq 1 -and $evChrome.reason -eq 1 -and $evChrome.rule_id -eq $r1.id -and $evChrome.process -like '*chrome.exe' -and $evChrome.path -like '*tokens.txt' -and $evChrome.user_name -eq $script:ExpectedUser -and -not [string]::IsNullOrWhiteSpace($evChrome.user_sid)) (Format-Event $evChrome)
            if ($null -eq $evChrome) {
                $allR1 = Invoke-Fg -Method 'list_events' -Params @{ rule_id = $r1.id; limit = 50 }
                foreach ($e in @($allR1.events)) { Write-Log ('[INFO] R1 event seen: ' + (Format-Event $e)) }
            }
        }

        # =====================================================================
        # 2. R2 "Downloads" ask mode (mode 4)
        # =====================================================================
        Invoke-Section 'R2: Downloads - ask mode (mode 4) confirmation workflow' {
            $r2 = Add-FgRule -Name 'AskScenario-R2-Downloads' -Mode 4 -AccessMask 127 -Paths @($script:Downloads) -Kind folder -Processes @()
            [void]$script:CreatedRuleIds.Add([int]$r2.id)
            $script:R2Id = [int]$r2.id
            Add-Result 'R2: rule created (mode 4 ask, recursive, mask 127, processes empty)' ($r2.id -gt 0 -and $r2.mode -eq 4 -and $r2.recursive -eq $true -and $r2.access_mask -eq 127 -and @($r2.processes).Count -eq 0) ("rule_id=$($r2.id) name='$($r2.name)' path='$($r2.paths[0].path)' mode=$($r2.mode) processes=[$(@($r2.processes) -join ';')]")

            # --- 2.1 Non-listed python denied + pending confirmation
            $py2a = Invoke-PythonClient 'Downloads\dump.log'
            Add-Result 'R2.1: python client read denied for real (PermissionError, no marker)' (($null -ne $py2a.Json) -and ($py2a.Json.ok -eq $false) -and ($py2a.Json.error -like 'PermissionError*') -and ($py2a.Raw -notlike "*$($M.Dump)*")) ("exit=$($py2a.Exit) raw='$($py2a.Raw)'")
            $evAsk1 = Wait-Event -RuleId $r2.id -Process 'python.exe' -Path 'dump.log' -Decision 1 -Reason 4 -FlagsBit1 1 -TimeoutMs 4000
            Add-Result 'R2.1: event decision=1 reason=4(ASK), flags&1 != 0, rule R2, python.exe, user+SID' (($null -ne $evAsk1) -and $evAsk1.decision -eq 1 -and $evAsk1.reason -eq 4 -and (($evAsk1.flags -band 1) -ne 0) -and $evAsk1.rule_id -eq $r2.id -and $evAsk1.process -like '*python.exe' -and $evAsk1.path -like '*dump.log' -and $evAsk1.user_name -eq $script:ExpectedUser -and -not [string]::IsNullOrWhiteSpace($evAsk1.user_sid)) (Format-Event $evAsk1)
            $pend1 = if ($null -ne $evAsk1) { Wait-PendingId -Id ([long]$evAsk1.id) -TimeoutMs 4000 } else { $null }
            Add-Result 'R2.1: event appears in get_pending_confirmations with the same id' (($null -ne $pend1) -and ($null -ne $evAsk1) -and $pend1.id -eq $evAsk1.id -and $pend1.rule_id -eq $r2.id -and $pend1.acknowledged -eq 0) (Format-Event $pend1)

            # --- 2.2 "Leave blocked" (ack_confirmation)
            $ack1 = Invoke-Fg -Method 'ack_confirmation' -Params @{ id = [long]$evAsk1.id }
            Add-Result 'R2.2: ack_confirmation returns acknowledged=true' ($ack1.acknowledged -eq $true) ("acknowledged=$($ack1.acknowledged) event_id=$($evAsk1.id)")
            $gone1 = Wait-PendingGone -Id ([long]$evAsk1.id) -TimeoutMs 4000
            $evAsk1After = Get-EventById -RuleId $r2.id -Id ([long]$evAsk1.id)
            Add-Result 'R2.2: acked event has acknowledged=1 and disappeared from pending list' ($gone1 -and ($null -ne $evAsk1After) -and $evAsk1After.acknowledged -eq 1) ("gone_from_pending=$gone1 event_after_ack=$(Format-Event $evAsk1After)")

            $idBefore2b = Get-LatestEventId
            $py2b = Invoke-PythonClient 'Downloads\dump.log'
            Add-Result 'R2.2: retry after "leave blocked" is STILL denied (PermissionError, no marker)' (($null -ne $py2b.Json) -and ($py2b.Json.ok -eq $false) -and ($py2b.Json.error -like 'PermissionError*') -and ($py2b.Raw -notlike "*$($M.Dump)*")) ("exit=$($py2b.Exit) raw='$($py2b.Raw)'")
            $evAsk2 = Wait-Event -RuleId $r2.id -Process 'python.exe' -Path 'dump.log' -Decision 1 -Reason 4 -FlagsBit1 1 -AfterId $idBefore2b -TimeoutMs 4000
            Add-Result 'R2.2: retry created a NEW event with a new id, reason=4(ASK), NEEDS_CONFIRMATION' (($null -ne $evAsk2) -and $evAsk2.id -gt $evAsk1.id -and $evAsk2.decision -eq 1 -and $evAsk2.reason -eq 4 -and (($evAsk2.flags -band 1) -ne 0) -and $evAsk2.rule_id -eq $r2.id) (Format-Event $evAsk2)
            $pend2 = if ($null -ne $evAsk2) { Wait-PendingId -Id ([long]$evAsk2.id) -TimeoutMs 4000 } else { $null }
            Add-Result 'R2.2: the new event becomes pending' (($null -ne $pend2) -and ($null -ne $evAsk2) -and $pend2.id -eq $evAsk2.id -and $pend2.acknowledged -eq 0) (Format-Event $pend2)

            # --- 2.3 "Allow this application" (allow_process)
            if ($null -eq $evAsk2) {
                Add-Result 'R2.3: allow_process workflow skipped (no pending event from R2.2)' $false 'evAsk2 is null'
                return
            }
            $pyProc = [string]$evAsk2.process
            $updPy = Invoke-Fg -Method 'allow_process' -Params @{ rule_id = $r2.id; process = $pyProc }
            $hasPy = @($updPy.processes | Where-Object { $_ -ieq $pyProc }).Count -eq 1
            Add-Result 'R2.3: allow_process adds event.process to R2 processes' ($hasPy -and @($updPy.processes).Count -eq 1 -and $pyProc -like '*python.exe') ("added='$pyProc' processes=[$(@($updPy.processes) -join '; ')]")
            $gone2 = Wait-PendingRuleProcessGone -RuleId $r2.id -Process $pyProc -TimeoutMs 4000
            $evAsk2After = Get-EventById -RuleId $r2.id -Id ([long]$evAsk2.id)
            Add-Result 'R2.3: pending confirmations of R2 for python.exe acknowledged by allow_process' ($gone2 -and ($null -ne $evAsk2After) -and $evAsk2After.acknowledged -eq 1) ("gone_from_pending=$gone2 event_after_allow=$(Format-Event $evAsk2After)")

            $idBefore2c = Get-LatestEventId
            $py2c = Invoke-PythonClient 'Downloads\dump.log'
            $py2cOk = ($null -ne $py2c.Json) -and ($py2c.Json.ok -eq $true) -and ($py2c.Json.marker -eq $M.Dump) -and ($py2c.Json.bytes -gt 0)
            Add-Result 'R2.3: retry python read after allow_process SUCCEEDS with marker' $py2cOk ("exit=$($py2c.Exit) raw='$($py2c.Raw)'")
            $evAllow = Wait-Event -RuleId $r2.id -Process 'python.exe' -Path 'dump.log' -Decision 0 -Reason 0 -AfterId $idBefore2c -TimeoutMs 4000
            Add-Result 'R2.3: journal has allow event decision=0 reason=0 rule R2 process python.exe for dump.log' (($null -ne $evAllow) -and $evAllow.decision -eq 0 -and $evAllow.reason -eq 0 -and $evAllow.rule_id -eq $r2.id -and $evAllow.process -like '*python.exe' -and $evAllow.path -like '*dump.log') (Format-Event $evAllow)
            $pendAfterAllow = @((Get-Pending) | Where-Object { $_.rule_id -eq $r2.id -and $_.process -ieq $pyProc })
            Add-Result 'R2.3: no pending confirmations remain for R2/python.exe' ($pendAfterAllow.Count -eq 0) ("pending_R2_python=$($pendAfterAllow.Count)")

            # --- 2.4 Listed process bypass: add node.exe, it succeeds with no NEEDS_CONFIRMATION
            $nodePath = $script:NodeExe
            $updNode = Invoke-Fg -Method 'allow_process' -Params @{ rule_id = $r2.id; process = $nodePath }
            $hasNode = @($updNode.processes | Where-Object { $_ -ieq $nodePath }).Count -eq 1
            Add-Result 'R2.4: allow_process adds node.exe path to R2' ($hasNode -and @($updNode.processes).Count -eq 2) ("added='$nodePath' processes=[$(@($updNode.processes) -join '; ')]")
            $nodeMaxBefore = Get-LatestEventId
            $nodeScript = "console.log(require('fs').readFileSync('C:/FGTest/AskScenario/Downloads/logs/app.log','utf8'))"
            $nodeOk = Invoke-NodeEval $nodeScript
            Add-Result 'R2.4: listed node.exe reads Downloads\logs\app.log successfully with marker' ($nodeOk.Exit -eq 0 -and ($nodeOk.Out -like "*$($M.App)*")) ("exit=$($nodeOk.Exit) out='$($nodeOk.Out)' err='$($nodeOk.Err)'")
            $evNodeAllow = Wait-Event -RuleId $r2.id -Process 'node.exe' -Path 'app.log' -Decision 0 -Reason 0 -AfterId $nodeMaxBefore -TimeoutMs 4000
            Add-Result 'R2.4: node.exe allow event decision=0 reason=0 rule R2 for app.log' (($null -ne $evNodeAllow) -and $evNodeAllow.decision -eq 0 -and $evNodeAllow.reason -eq 0 -and $evNodeAllow.rule_id -eq $r2.id -and $evNodeAllow.process -like '*node.exe' -and $evNodeAllow.path -like '*app.log') (Format-Event $evNodeAllow)
            Start-Sleep -Milliseconds 500
            $nodeConf = Invoke-Fg -Method 'list_events' -Params @{ rule_id = $r2.id; process = 'node.exe'; only_confirmations = $true; limit = 50 }
            $nodeDeny = Invoke-Fg -Method 'list_events' -Params @{ rule_id = $r2.id; process = 'node.exe'; decision = 1; limit = 50 }
            $nodePend = @((Get-Pending) | Where-Object { $_.rule_id -eq $r2.id -and $_.process -like '*node.exe' })
            Add-Result 'R2.4: no NEEDS_CONFIRMATION/denied/pending events for listed node.exe' (@($nodeConf.events).Count -eq 0 -and @($nodeDeny.events).Count -eq 0 -and $nodePend.Count -eq 0) ("confirmation_events=$(@($nodeConf.events).Count) denied_events=$(@($nodeDeny.events).Count) pending_node=$($nodePend.Count) all_node_events=$($nodeConf.total + @($nodeDeny.events).Count)")

            # --- 2.5 Non-listed PowerShell denied with ASK + pending, then ack
            $ps2 = Invoke-Captured { Get-Content -LiteralPath (Join-Path $script:Downloads 'dump.log') -Raw }
            Add-Result 'R2.5: non-listed PowerShell read denied for real (no marker)' ((-not $ps2.Ok) -and ([string]$ps2.Value -notlike "*$($M.Dump)*")) ("ok=$($ps2.Ok) error='$($ps2.Error)' HR=0x$('{0:X8}' -f $ps2.HResult)")
            $evPsAsk = Wait-Event -RuleId $r2.id -Process 'powershell.exe' -Path 'dump.log' -Decision 1 -Reason 4 -FlagsBit1 1 -TimeoutMs 4000
            Add-Result 'R2.5: PowerShell event decision=1 reason=4(ASK), NEEDS_CONFIRMATION set, rule R2' (($null -ne $evPsAsk) -and $evPsAsk.decision -eq 1 -and $evPsAsk.reason -eq 4 -and (($evPsAsk.flags -band 1) -ne 0) -and $evPsAsk.rule_id -eq $r2.id -and $evPsAsk.process -like '*powershell.exe') (Format-Event $evPsAsk)
            $pendPs = if ($null -ne $evPsAsk) { Wait-PendingId -Id ([long]$evPsAsk.id) -TimeoutMs 4000 } else { $null }
            Add-Result 'R2.5: PowerShell event creates a pending confirmation' (($null -ne $pendPs) -and ($null -ne $evPsAsk) -and $pendPs.id -eq $evPsAsk.id -and $pendPs.rule_id -eq $r2.id) (Format-Event $pendPs)
            $ackPs = Invoke-Fg -Method 'ack_confirmation' -Params @{ id = [long]$evPsAsk.id }
            $gonePs = Wait-PendingGone -Id ([long]$evPsAsk.id) -TimeoutMs 4000
            $evPsAskAfter = Get-EventById -RuleId $r2.id -Id ([long]$evPsAsk.id)
            Add-Result 'R2.5: ack_confirmation clears the PowerShell pending item' ($ackPs.acknowledged -eq $true -and $gonePs -and ($null -ne $evPsAskAfter) -and $evPsAskAfter.acknowledged -eq 1) ("acknowledged=$($ackPs.acknowledged) gone_from_pending=$gonePs event_after_ack=$(Format-Event $evPsAskAfter)")

            # --- 2.6 Remove python/node from R2 via update_rule; ask applies again
            $curR2 = Get-Rule -Id $r2.id
            $curR2.processes = @()
            $updClear = Invoke-Fg -Method 'update_rule' -Params $curR2
            Add-Result 'R2.6: update_rule clears R2 processes (python/node removed)' (@($updClear.processes).Count -eq 0 -and $updClear.mode -eq 4) ("mode=$($updClear.mode) processes=[$(@($updClear.processes) -join '; ')]")
            $idBefore2d = Get-LatestEventId
            $py2d = Invoke-PythonClient 'Downloads\dump.log'
            Add-Result 'R2.6: python denied again after removal (PermissionError, no marker)' (($null -ne $py2d.Json) -and ($py2d.Json.ok -eq $false) -and ($py2d.Json.error -like 'PermissionError*') -and ($py2d.Raw -notlike "*$($M.Dump)*")) ("exit=$($py2d.Exit) raw='$($py2d.Raw)'")
            $evAsk3 = Wait-Event -RuleId $r2.id -Process 'python.exe' -Path 'dump.log' -Decision 1 -Reason 4 -FlagsBit1 1 -AfterId $idBefore2d -TimeoutMs 4000
            $pend3 = if ($null -ne $evAsk3) { Wait-PendingId -Id ([long]$evAsk3.id) -TimeoutMs 4000 } else { $null }
            Add-Result 'R2.6: ask applies again - denied event ASK+NEEDS_CONFIRMATION, pending' (($null -ne $evAsk3) -and ($null -ne $pend3) -and $pend3.id -eq $evAsk3.id -and $evAsk3.decision -eq 1 -and $evAsk3.reason -eq 4 -and (($evAsk3.flags -band 1) -ne 0)) (Format-Event $evAsk3)
            $ack3 = Invoke-Fg -Method 'ack_confirmation' -Params @{ id = [long]$evAsk3.id }
            $gone3 = Wait-PendingRuleGone -RuleId $r2.id -TimeoutMs 4000
            Add-Result 'R2.6: ack clears last R2 pending; no R2 pending confirmations left' ($ack3.acknowledged -eq $true -and $gone3) ("acknowledged=$($ack3.acknowledged) pending_R2_left=$(@((Get-Pending) | Where-Object { $_.rule_id -eq $r2.id }).Count)")
        }

        # =====================================================================
        # 3. R3 "Own" folder - allow only listed (mode 2)
        # =====================================================================
        Invoke-Section 'R3: Own - allow only listed program (mode 2)' {
            $r3 = Add-FgRule -Name 'AskScenario-R3-Own' -Mode 2 -AccessMask 127 -Paths @($script:Own) -Kind folder -Processes @($script:PythonExe)
            [void]$script:CreatedRuleIds.Add([int]$r3.id)
            Add-Result 'R3: rule created (mode 2 allow only listed, recursive, mask 127, python.exe listed)' ($r3.id -gt 0 -and $r3.mode -eq 2 -and $r3.recursive -eq $true -and $r3.access_mask -eq 127 -and @($r3.processes).Count -eq 1 -and $r3.processes[0] -ieq $script:PythonExe) ("rule_id=$($r3.id) name='$($r3.name)' path='$($r3.paths[0].path)' mode=$($r3.mode) processes=[$(@($r3.processes) -join '; ')]")

            $py3 = Invoke-PythonClient 'Own\own.txt'
            Add-Result 'R3: listed python reads Own\own.txt OK with real marker' (($null -ne $py3.Json) -and ($py3.Json.ok -eq $true) -and ($py3.Json.marker -eq $M.Own) -and ($py3.Json.bytes -gt 0)) ("exit=$($py3.Exit) raw='$($py3.Raw)'")
            $evPy3 = Wait-Event -RuleId $r3.id -Process 'python.exe' -Path 'own.txt' -Decision 0 -Reason 0 -TimeoutMs 4000
            Add-Result 'R3: python allow event decision=0 reason=0 rule R3' (($null -ne $evPy3) -and $evPy3.decision -eq 0 -and $evPy3.reason -eq 0 -and $evPy3.rule_id -eq $r3.id -and $evPy3.process -like '*python.exe' -and $evPy3.path -like '*own.txt') (Format-Event $evPy3)

            $ps3 = Invoke-Captured { Get-Content -LiteralPath (Join-Path $script:Own 'own.txt') -Raw }
            Add-Result 'R3: non-listed PowerShell Get-Content denied for real (no marker)' ((-not $ps3.Ok) -and ([string]$ps3.Value -notlike "*$($M.Own)*")) ("ok=$($ps3.Ok) error='$($ps3.Error)' HR=0x$('{0:X8}' -f $ps3.HResult)")
            $evPs3 = Wait-Event -RuleId $r3.id -Process 'powershell.exe' -Path 'own.txt' -Decision 1 -Reason 2 -FlagsBit1 0 -TimeoutMs 4000
            Add-Result 'R3: PowerShell event decision=1 reason=2(NOT_LISTED), no NEEDS_CONFIRMATION' (($null -ne $evPs3) -and $evPs3.decision -eq 1 -and $evPs3.reason -eq 2 -and (($evPs3.flags -band 1) -eq 0) -and $evPs3.rule_id -eq $r3.id -and $evPs3.process -like '*powershell.exe') (Format-Event $evPs3)

            $node3Script = "console.log(require('fs').readFileSync('C:/FGTest/AskScenario/Own/own.txt','utf8'))"
            $node3 = Invoke-NodeEval $node3Script
            $n3Flat = ($node3.Err -replace '\s+', ' ')
            if ($n3Flat.Length -gt 260) { $n3Flat = $n3Flat.Substring(0, 260) + '...' }
            Add-Result 'R3: non-listed node read denied for real (non-zero exit, no marker)' ($node3.Exit -ne 0 -and ($node3.Combined -notlike "*$($M.Own)*") -and $node3.Err.Length -gt 0) ("exit=$($node3.Exit) stderr='$n3Flat'")
            $evNode3 = Wait-Event -RuleId $r3.id -Process 'node.exe' -Path 'own.txt' -Decision 1 -Reason 2 -FlagsBit1 0 -TimeoutMs 4000
            Add-Result 'R3: node event decision=1 reason=2(NOT_LISTED)' (($null -ne $evNode3) -and $evNode3.decision -eq 1 -and $evNode3.reason -eq 2 -and (($evNode3.flags -band 1) -eq 0) -and $evNode3.rule_id -eq $r3.id -and $evNode3.process -like '*node.exe') (Format-Event $evNode3)

            $pendR3 = @((Get-Pending) | Where-Object { $_.rule_id -eq $r3.id })
            Add-Result 'R3: no pending confirmations for R3' ($pendR3.Count -eq 0) ("pending_R3=$($pendR3.Count)")
        }

        # =====================================================================
        # 4. Rule deletion removes pending confirmations
        # =====================================================================
        Invoke-Section 'R4: delete_rule removes pending confirmations' {
            $tempAsk = Join-Path $script:Root 'TempAsk'
            New-Item -ItemType Directory -Force -Path $tempAsk | Out-Null
            [System.IO.File]::WriteAllText((Join-Path $tempAsk 't.txt'), $M.Temp + "`n", (New-Object System.Text.UTF8Encoding($false)))
            $r4 = Add-FgRule -Name 'AskScenario-R4-TempAsk' -Mode 4 -AccessMask 127 -Paths @($tempAsk) -Kind folder -Processes @()
            [void]$script:CreatedRuleIds.Add([int]$r4.id)
            Add-Result 'R4: temporary ask rule created on TempAsk' ($r4.id -gt 0 -and $r4.mode -eq 4) ("rule_id=$($r4.id) path='$($r4.paths[0].path)' mode=$($r4.mode)")

            $node4Script = "console.log(require('fs').readFileSync('C:/FGTest/AskScenario/TempAsk/t.txt','utf8'))"
            $node4 = Invoke-NodeEval $node4Script
            $n4Flat = ($node4.Err -replace '\s+', ' ')
            if ($n4Flat.Length -gt 260) { $n4Flat = $n4Flat.Substring(0, 260) + '...' }
            Add-Result 'R4: node read denied for real (non-zero exit, no marker)' ($node4.Exit -ne 0 -and ($node4.Combined -notlike "*$($M.Temp)*") -and $node4.Err.Length -gt 0) ("exit=$($node4.Exit) stderr='$n4Flat'")
            $evR4 = Wait-Event -RuleId $r4.id -Process 'node.exe' -Path 't.txt' -Decision 1 -Reason 4 -FlagsBit1 1 -TimeoutMs 4000
            $pendR4 = if ($null -ne $evR4) { Wait-PendingId -Id ([long]$evR4.id) -TimeoutMs 4000 } else { $null }
            Add-Result 'R4: denied event reason=4(ASK)+NEEDS_CONFIRMATION is pending' (($null -ne $evR4) -and ($null -ne $pendR4) -and $pendR4.id -eq $evR4.id -and $pendR4.rule_id -eq $r4.id) (Format-Event $evR4)

            $del4 = Invoke-Fg -Method 'delete_rule' -Params @{ id = [int]$r4.id }
            $goneR4 = Wait-PendingGone -Id ([long]$evR4.id) -TimeoutMs 4000
            Add-Result 'R4: delete_rule returns deleted=true and pending list no longer contains event id' ($del4.deleted -eq $true -and $goneR4) ("deleted=$($del4.deleted) gone_from_pending=$goneR4 event_id=$($evR4.id) pending_global_now=$(@(Get-Pending).Count)")

            $node4b = Invoke-NodeEval $node4Script
            Add-Result 'R4: read allowed after rule deletion (marker returned)' ($node4b.Exit -eq 0 -and ($node4b.Out -like "*$($M.Temp)*")) ("exit=$($node4b.Exit) out='$($node4b.Out)'")
            Start-Sleep -Milliseconds 300
            $afterR4 = Invoke-Fg -Method 'list_events' -Params @{ rule_id = $r4.id; limit = 100 }
            $evR4IdForCheck = if ($null -ne $evR4) { [long]$evR4.id } else { [long]0 }
            $newR4 = @($afterR4.events | Where-Object { $_.id -gt $evR4IdForCheck })
            Add-Result 'R4: no new journal events attributed to deleted rule R4 after deletion' ($newR4.Count -eq 0) ("events_after_delete_for_R4=$($newR4.Count) total_events_for_R4=$($afterR4.total)")
        }

        # =====================================================================
        # 5. Network / SMB observation (informational; fail only on content leak)
        # =====================================================================
        Invoke-Section 'R5: SMB/UNC observation (informational; fails only on content leak)' {
            $curR2 = Get-Rule -Id $script:R2Id
            Add-Result 'R5: R2 is in ask mode with empty process list before SMB check' (($null -ne $curR2) -and $curR2.mode -eq 4 -and @($curR2.processes).Count -eq 0) ("rule_id=$($script:R2Id) mode=$($curR2.mode) processes=[$(@($curR2.processes) -join '; ')]")

            $shareInfo = Get-SmbShare -Name $script:ShareName -ErrorAction SilentlyContinue
            if (-not $shareInfo) {
                try {
                    $null = New-SmbShare -Name $script:ShareName -Path $script:Downloads -ErrorAction Stop
                    $shareInfo = Get-SmbShare -Name $script:ShareName -ErrorAction Stop
                } catch {
                    Write-Log ("[INFO] SMB share creation during R5 failed: " + $_.Exception.Message)
                }
            }
            Add-Result 'R5: SMB share FGASK exists for Downloads' (($null -ne $shareInfo) -and ($shareInfo.Path -ieq $script:Downloads)) ("share=$($script:ShareName) path=$($script:Downloads) present=$($null -ne $shareInfo)")
            try {
                $shareAccess = @(Get-SmbShareAccess -Name $script:ShareName | ForEach-Object { "$($_.AccountName):$($_.AccessRight):$($_.AccessControlType)" }) -join ', '
            } catch { $shareAccess = '<unavailable>' }
            Write-Log ("[INFO] SMB share ACL: " + $shareAccess)

            $unc = '\\localhost\FGASK\dump.log'
            $smbMaxBefore = Get-LatestEventId

            $cmdS = Invoke-ProcessCapture -Exe 'cmd.exe' -Arguments ("/c type `"$unc`"") -TimeoutMs 30000
            $cmdCombined = $cmdS.Combined
            $cmdLeak = $cmdCombined -like "*$($M.Dump)*"
            Write-Log ("[INFO] SMB cmd /c type \\localhost\FGASK\dump.log: exit={0} leaked={1} output='{2}'" -f $cmdS.Exit, $cmdLeak, (($cmdCombined -replace '\s+', ' ')))

            $bytesS = $null
            $readErr = ''
            try { $bytesS = [System.IO.File]::ReadAllBytes($unc) } catch { $readErr = $_.Exception.Message }
            $bytesLen = if ($null -ne $bytesS) { $bytesS.Length } else { -1 }
            $bytesLeak = $false
            if ($null -ne $bytesS -and $bytesS.Length -gt 0) {
                $txt = [System.Text.Encoding]::UTF8.GetString($bytesS)
                $bytesLeak = $txt -like "*$($M.Dump)*"
            }
            Write-Log ("[INFO] SMB .NET [IO.File]::ReadAllBytes(\\localhost\FGASK\dump.log): bytes={0} leaked={1} error='{2}'" -f $bytesLen, $bytesLeak, (($readErr -replace '\s+', ' ')))

            Add-Result 'R5: SMB reads denied, content not leaked (cmd type and .NET ReadAllBytes)' ((-not $cmdLeak) -and (-not $bytesLeak) -and ($bytesLen -le 0)) ("cmd_exit=$($cmdS.Exit) cmd_leaked=$cmdLeak readallbytes_len=$bytesLen readallbytes_leaked=$bytesLeak read_error='$(($readErr -replace '\s+', ' '))'")

            # Observe journal events for R2 produced by the UNC access (wait until
            # the worker has drained the driver queue: count must stay stable).
            $smbEvents = @()
            $lastSmbCount = -1
            $stableSince = Get-Date
            $smbDeadline = (Get-Date).AddMilliseconds(6000)
            while ((Get-Date) -lt $smbDeadline) {
                $resSmb = Invoke-Fg -Method 'list_events' -Params @{ rule_id = $script:R2Id; limit = 500 }
                $curSmb = @($resSmb.events | Where-Object { $_.id -gt $smbMaxBefore })
                if ($curSmb.Count -ne $lastSmbCount) { $lastSmbCount = $curSmb.Count; $stableSince = Get-Date }
                $smbEvents = $curSmb
                $quietMs = ((Get-Date) - $stableSince).TotalMilliseconds
                if ($curSmb.Count -gt 0 -and $quietMs -ge 800) { break }
                if ($curSmb.Count -eq 0 -and $quietMs -ge 2000) { break }
                Start-Sleep -Milliseconds 150
            }
            if ($smbEvents.Count -eq 0) {
                Write-Log '[INFO] SMB observation: NO journal events recorded for rule R2 for the UNC access'
            } else {
                Write-Log ("[INFO] SMB observation: {0} journal event(s) for rule R2 from the UNC access" -f $smbEvents.Count)
                $groups = @($smbEvents | Group-Object { "decision=$($_.decision) reason=$($_.reason) flags=$($_.flags) process='$($_.process)' pid=$($_.pid) user='$($_.user_name)' sid='$($_.user_sid)' path='$($_.path)' access_mask=$($_.access_mask) op=$($_.operation)" })
                foreach ($g in $groups) {
                    Write-Log ("[INFO] SMB event group: count={0} id_range={1}..{2} {3}" -f $g.Count, $g.Group[-1].id, $g.Group[0].id, $g.Name)
                }
                Write-Log ('[INFO] SMB event sample: ' + (Format-Event $smbEvents[0]))
            }

            $smbAcked = 0
            for ($pass = 0; $pass -lt 10; $pass++) {
                $smbPend = @((Get-Pending) | Where-Object { $_.rule_id -eq $script:R2Id -and $_.id -gt $smbMaxBefore })
                if ($smbPend.Count -eq 0) { break }
                if ($pass -eq 0) { Write-Log ('[INFO] SMB pending confirmation sample: ' + (Format-Event $smbPend[0])) }
                foreach ($pe in $smbPend) {
                    try {
                        $ackSmb = Invoke-Fg -Method 'ack_confirmation' -Params @{ id = [long]$pe.id }
                        if ($ackSmb.acknowledged) { $smbAcked++ }
                    } catch {
                        Write-Log ("[INFO] ack of SMB pending id={0} failed: {1}" -f $pe.id, $_.Exception.Message)
                    }
                }
                Start-Sleep -Milliseconds 100
            }
            $smbPendLeft = @((Get-Pending) | Where-Object { $_.rule_id -eq $script:R2Id -and $_.id -gt $smbMaxBefore })
            Write-Log ("[INFO] SMB observation: acked {0} pending confirmation(s) created by the UNC access; left={1}" -f $smbAcked, $smbPendLeft.Count)
            $smbSummary = if ($smbEvents.Count -gt 0) {
                "first_event: " + (Format-Event $smbEvents[0])
            } else { 'no events recorded' }
            Add-Result 'R5: SMB observation recorded in journal (informational)' ($true) ("events=$($smbEvents.Count) pending_created=$($smbAcked + $smbPendLeft.Count) pending_acked=$smbAcked $smbSummary")
        }
    }
} catch {
    Add-Result 'unexpected top-level error' $false ($_.Exception.Message + ' (line ' + $_.InvocationInfo.ScriptLineNumber + ')')
} finally {
    Invoke-Section 'Cleanup' {
        # 1. Ack pending confirmations that belong to our rules (before deleting them)
        try {
            $totalAcked = 0
            for ($pass = 0; $pass -lt 20; $pass++) {
                $mine = @((Get-Pending) | Where-Object { $script:CreatedRuleIds -contains [int]$_.rule_id })
                if ($mine.Count -eq 0) { break }
                foreach ($pe in $mine) {
                    try {
                        $ackC = Invoke-Fg -Method 'ack_confirmation' -Params @{ id = [long]$pe.id }
                        if ($ackC.acknowledged) { $totalAcked++ }
                    } catch {
                        Write-Log ("[INFO] cleanup: ack id={0} failed: {1}" -f $pe.id, $_.Exception.Message)
                    }
                }
                Start-Sleep -Milliseconds 100
            }
            Write-Log ("[INFO] cleanup: acked {0} scenario pending confirmation(s)" -f $totalAcked)
        } catch {
            Write-Log ('[INFO] cleanup: pending ack error: ' + $_.Exception.Message)
        }

        # 2. Delete only the rules created by this scenario
        foreach ($id in @($script:CreatedRuleIds | Select-Object -Unique)) {
            try {
                $cur = Get-Rule -Id ([int]$id)
                if ($null -ne $cur) {
                    Invoke-Fg -Method 'delete_rule' -Params @{ id = [int]$id } | Out-Null
                    Write-Log ("[INFO] cleanup: deleted rule id={0} name='{1}'" -f $id, $cur.name)
                } else {
                    Write-Log ("[INFO] cleanup: rule id={0} already absent" -f $id)
                }
            } catch {
                Write-Log ("[INFO] cleanup: delete rule id={0} error: {1}" -f $id, $_.Exception.Message)
            }
        }

        # 3. Remove our SMB share
        try {
            $sh = Get-SmbShare -Name $script:ShareName -ErrorAction SilentlyContinue
            if ($sh) {
                Remove-SmbShare -Name $script:ShareName -Force -ErrorAction SilentlyContinue
                Write-Log ("[INFO] cleanup: removed SMB share {0}" -f $script:ShareName)
            }
        } catch {
            Write-Log ('[INFO] cleanup: share removal error: ' + $_.Exception.Message)
        }

        # 4. Kill chrome processes using our profile and leftover python/node of this scenario
        $killed = Stop-ScenarioProcesses
        Write-Log ("[INFO] cleanup: stopped {0} scenario process(es)" -f $killed)

        # 5. Verify cleanup
        $rulesLeft = @(Invoke-Fg -Method 'list_rules' | Where-Object { $script:CreatedRuleIds -contains [int]$_.id })
        $pendLeft = @((Get-Pending) | Where-Object { $script:CreatedRuleIds -contains [int]$_.rule_id })
        $shareLeft = @(Get-SmbShare -Name $script:ShareName -ErrorAction SilentlyContinue)
        $chromeLeft = @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*AskScenario\chrome-profile*' })
        $procLeft = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { ($_.Name -ieq 'python.exe' -or $_.Name -ieq 'node.exe') -and $_.CommandLine -like '*AskScenario*' })
        Add-Result 'cleanup: scenario rules deleted, no scenario pending, share removed, no scenario processes left' ($rulesLeft.Count -eq 0 -and $pendLeft.Count -eq 0 -and $shareLeft.Count -eq 0 -and $chromeLeft.Count -eq 0 -and $procLeft.Count -eq 0) ("rules_left=$($rulesLeft.Count) pending_left=$($pendLeft.Count) share_left=$($shareLeft.Count) chrome_left=$($chromeLeft.Count) python_node_left=$($procLeft.Count) rule_ids_tracked=[$(@($script:CreatedRuleIds) -join ',')]")
    }
}

$total = @($script:FgResults).Count
$passed = @($script:FgResults | Where-Object { $_.pass }).Count
$failed = $total - $passed
Write-Log ''
Write-Log ("TOTAL {0} PASS {1} FAIL {2}" -f $total, $passed, $failed)
exit $(if ($failed -gt 0) { 1 } else { 0 })
