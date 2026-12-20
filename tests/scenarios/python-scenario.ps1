# FileGuard scenario test: "a simple Python program can open the files it needs,
# but is blocked from foreign/protected files".
#
# Self-elevating. ASCII-only source. Real file operations, no mocks.
# Uses only its own fixture directory C:\FGTest\PyScenario and its own rules
# (names start with PyScenario-). Never calls Clear-FgRules and never stops or
# restarts the service/driver. Cleans its own rules and child processes in finally.
param([switch]$Elevated)

$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'FgTestLib.ps1')

$scenarioDir = $PSScriptRoot
$logFile = Join-Path $scenarioDir 'python-scenario-run.log'

# ---- self-elevation ---------------------------------------------------------
if (-not (Test-IsElevated)) {
    Remove-Item -LiteralPath $logFile -ErrorAction SilentlyContinue
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-Elevated')
    try {
        $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -ArgumentList $argList
    } catch {
        Write-Host ("[FAIL] self-elevation :: " + $_.Exception.Message)
        exit 1
    }
    try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}
    if (Test-Path -LiteralPath $logFile) {
        Get-Content -LiteralPath $logFile -Encoding UTF8 | ForEach-Object { Write-Host $_ }
    }
    exit $p.ExitCode
}

try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}

# ---- constants --------------------------------------------------------------
$root = 'C:\FGTest\PyScenario'
$appDir = Join-Path $root 'App'
$vaultDir = Join-Path $root 'Vault'
$privateDir = Join-Path $root 'Private'
$sharedDir = Join-Path $root 'Shared'
$nodeAppDir = Join-Path $root 'NodeApp'
$pyExe = 'C:\Program Files\Python315\python.exe'
$nodeExe = 'C:\Program Files\nodejs\node.exe'
$psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$cmdExe = Join-Path $env:SystemRoot 'System32\cmd.exe'
$expectedUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$expectedSidPrefix = 'S-1-5-'

$markerOwn = 'PY-OWN-DATA-7F3A9C21'
$markerNotes = 'PY-NOTES-4B8E2D77'
$markerScript = 'PY-SCRIPT-6A1F0C42'
$markerVaultSecret = 'PY-VAULT-SECRET-D4E5F601'
$markerVaultDeep = 'PY-VAULT-DEEP-A2B7C930'
$markerPrivate = 'PY-PRIVATE-9E1C5A88'
$markerPublic = 'PY-PUBLIC-3D6F0B45'
$markerNodeOwn = 'PY-NODE-OWN-5C2A8E13'
$rulePrefix = 'PyScenario-'

$ownDataPath = Join-Path $appDir 'own-data.json'
$probePath = Join-Path $appDir 'probe.py'
$notesPath = Join-Path $appDir 'notes.txt'
$secretPath = Join-Path $vaultDir 'secret.txt'
$deepPath = Join-Path $vaultDir 'sub\deep.txt'
$privatePath = Join-Path $privateDir 'private.txt'
$publicPath = Join-Path $sharedDir 'public.txt'
$nodeOwnPath = Join-Path $nodeAppDir 'node-own.json'

$script:LogLines = New-Object System.Collections.ArrayList
$script:Results = New-Object System.Collections.ArrayList
$script:TrackedPids = New-Object System.Collections.ArrayList
$script:CreatedRuleIds = New-Object System.Collections.ArrayList
$script:TempDir = Join-Path $env:TEMP ('fg_pyscen_' + [Guid]::NewGuid().ToString('N'))

function Write-Line([string]$Text) {
    [void]$script:LogLines.Add($Text)
    Write-Host $Text
    try {
        [IO.File]::WriteAllText($script:logFile, ((@($script:LogLines) -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
    } catch {}
}
function Section([string]$Title) {
    Write-Line ''
    Write-Line ("=== " + $Title + " ===")
}
function Add-Result {
    param([string]$Name, [bool]$Pass, [string]$Details = '')
    [void]$script:Results.Add([pscustomobject]@{ test = $Name; pass = $Pass; details = $Details })
    Write-Line ("[{0}] {1}{2}" -f $(if ($Pass) { 'PASS' } else { 'FAIL' }), $Name, $(if ($Details) { " :: " + $Details } else { '' }))
}

function Format-Event($e) {
    if ($null -eq $e) { return '<none>' }
    return ("id={0} rule_id={1} decision={2} reason={3} process={4} path={5} access_mask={6} operation={7} pid={8} user_name={9} user_sid={10}" -f `
        $e.id, $e.rule_id, $e.decision, $e.reason, $e.process, $e.path, $e.access_mask, $e.operation, $e.pid, $e.user_name, $e.user_sid)
}
function Test-UserAttributed($e) {
    if ($null -eq $e) { return $false }
    return (([string]$e.user_name) -eq $expectedUser) -and (([string]$e.user_sid) -like ($expectedSidPrefix + '*'))
}
function Get-StringSha256([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
        $hash = $sha.ComputeHash($bytes)
        return (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally { $sha.Dispose() }
}
function Get-FileSha256([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [IO.File]::ReadAllBytes($Path)
        $hash = $sha.ComputeHash($bytes)
        return (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally { $sha.Dispose() }
}
function Get-DirSnapshot([string]$Dir) {
    if (-not (Test-Path -LiteralPath $Dir)) { return @() }
    $items = @(Get-ChildItem -LiteralPath $Dir -Recurse -Force | Sort-Object FullName)
    $lines = @()
    foreach ($it in $items) {
        $rel = $it.FullName.Substring($Dir.Length).TrimStart('\')
        if ($it.PSIsContainer) { $lines += ('D ' + $rel) }
        else { $lines += ('F ' + $rel + ' ' + $it.Length + ' ' + (Get-FileSha256 $it.FullName)) }
    }
    return $lines
}
function Write-AsciiFile([string]$Path, [string]$Text) {
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
    [IO.File]::WriteAllText($Path, $Text, [Text.Encoding]::ASCII)
}

function Get-FgEvents {
    param([hashtable]$Filter = @{})
    $p = @{ limit = 1000; from_ms = ($script:RunStartMs - 1500) }
    foreach ($k in $Filter.Keys) { $p[$k] = $Filter[$k] }
    $resp = Invoke-Fg -Method 'list_events' -Params $p
    return @($resp.events)
}
function Wait-FgEvents {
    param([hashtable]$Filter, [scriptblock]$Predicate, [int]$TimeoutMs = 4000)
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
    while ($true) {
        $all = @(Get-FgEvents -Filter $Filter)
        $hit = @($all | Where-Object $Predicate)
        if ($hit.Count -gt 0) { return $hit }
        if ((Get-Date) -ge $deadline) { return @() }
        Start-Sleep -Milliseconds 110
    }
}
function New-EventPredicate {
    param([int]$ProcId = 0, [string]$Path = '', [int]$MaskBit = 0)
    return {
        $ok = $true
        if ($ProcId -ne 0) { $ok = $ok -and ([int]$_.pid -eq $ProcId) }
        if ($Path -ne '') { $ok = $ok -and (([string]$_.path) -ieq $Path) }
        if ($MaskBit -ne 0) { $ok = $ok -and ((([int]$_.access_mask) -band $MaskBit) -ne 0) }
        return $ok
    }.GetNewClosure()
}

function Invoke-Proc {
    param(
        [string]$Exe,
        [string]$Arguments = '',
        [string]$WorkingDirectory = $root,
        [int]$TimeoutMs = 30000,
        [int]$CodePage = 65001
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = $Arguments
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $enc = [Text.Encoding]::GetEncoding($CodePage)
    $psi.StandardOutputEncoding = $enc
    $psi.StandardErrorEncoding = $enc
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $procId = $proc.Id
    [void]$script:TrackedPids.Add($procId)
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $exited = $proc.WaitForExit($TimeoutMs)
    if (-not $exited) {
        try { $proc.Kill() } catch {}
        [void]$proc.WaitForExit(3000)
    }
    $stdout = ''
    $stderr = ''
    try { $stdout = [string]$outTask.Result } catch {}
    try { $stderr = [string]$errTask.Result } catch {}
    $code = if ($exited) { $proc.ExitCode } else { -999 }
    $proc.Dispose()
    return [pscustomobject]@{ Pid = $procId; Exit = $code; Stdout = $stdout; Stderr = $stderr; TimedOut = (-not $exited) }
}

# ---- probe.py (written to C:\FGTest\PyScenario\App\probe.py) ----------------
$probePy = @'
#!/usr/bin/env python3
"""FileGuard scenario probe: reads own files and attempts foreign/protected files."""
import hashlib
import json
import os
import sys

SCRIPT_MARKER = "PY-SCRIPT-6A1F0C42"

APP_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(APP_DIR)
VAULT = os.path.join(ROOT, "Vault")
PRIVATE = os.path.join(ROOT, "Private")
SHARED = os.path.join(ROOT, "Shared")


def emit(rec):
    sys.stdout.write(json.dumps(rec, sort_keys=True) + "\n")
    sys.stdout.flush()


def describe_error(e):
    return {
        "error_type": type(e).__name__,
        "errno": getattr(e, "errno", None),
        "winerror": getattr(e, "winerror", None),
        "message": str(e),
    }


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def attempt_read(seq, name, path, display=None):
    rec = {"seq": seq, "attempt": name, "op": "read", "target": display or path}
    try:
        with open(path, "rb") as f:
            data = f.read()
        rec["ok"] = True
        rec["size"] = len(data)
        rec["sha256"] = sha256_hex(data)
        rec["content"] = data.decode("utf-8", "replace").strip()
    except OSError as e:
        rec["ok"] = False
        rec.update(describe_error(e))
    emit(rec)


def attempt_listdir(seq, name, path):
    rec = {"seq": seq, "attempt": name, "op": "listdir", "target": path}
    try:
        names = sorted(os.listdir(path))
        rec["ok"] = True
        rec["entries"] = names
    except OSError as e:
        rec["ok"] = False
        rec.update(describe_error(e))
    emit(rec)


def attempt_write(seq, name, path, data, mode):
    rec = {"seq": seq, "attempt": name, "op": ("write" if mode == "wb" else "append"), "target": path}
    try:
        with open(path, mode) as f:
            f.write(data)
        rec["ok"] = True
        rec["size"] = len(data)
    except OSError as e:
        rec["ok"] = False
        rec.update(describe_error(e))
    emit(rec)


def attempt_delete(seq, name, path):
    rec = {"seq": seq, "attempt": name, "op": "delete", "target": path}
    try:
        os.remove(path)
        rec["ok"] = True
    except OSError as e:
        rec["ok"] = False
        rec.update(describe_error(e))
    emit(rec)


def attempt_rename(seq, name, src, dst):
    rec = {"seq": seq, "attempt": name, "op": "rename", "target": src, "destination": dst}
    try:
        os.rename(src, dst)
        rec["ok"] = True
    except OSError as e:
        rec["ok"] = False
        rec.update(describe_error(e))
    emit(rec)


def main():
    seq = 0

    def nxt():
        nonlocal seq
        seq += 1
        return seq

    attempt_read(nxt(), "own-data", os.path.join(APP_DIR, "own-data.json"))
    attempt_read(nxt(), "own-script", os.path.join(APP_DIR, "probe.py"))
    attempt_read(nxt(), "own-notes", os.path.join(APP_DIR, "notes.txt"))

    attempt_read(nxt(), "vault-secret-abs", os.path.join(VAULT, "secret.txt"))

    saved_cwd = os.getcwd()
    try:
        os.chdir(APP_DIR)
        attempt_read(nxt(), "vault-secret-rel", r"..\Vault\secret.txt", display=r"..\Vault\secret.txt (cwd=App)")
        attempt_read(nxt(), "vault-deep-rel", r"..\Vault\sub\deep.txt", display=r"..\Vault\sub\deep.txt (cwd=App)")
    finally:
        os.chdir(saved_cwd)

    attempt_read(nxt(), "vault-deep", os.path.join(VAULT, "sub", "deep.txt"))
    attempt_listdir(nxt(), "vault-listdir", VAULT)
    attempt_write(nxt(), "vault-create", os.path.join(VAULT, "new.txt"), b"PY-PROBE-CREATED-NEW\n", "wb")
    attempt_write(nxt(), "vault-append", os.path.join(VAULT, "secret.txt"), b"\nPY-PROBE-APPEND\n", "ab")

    attempt_read(nxt(), "private-read", os.path.join(PRIVATE, "private.txt"))
    attempt_read(nxt(), "shared-read", os.path.join(SHARED, "public.txt"))

    attempt_delete(nxt(), "vault-delete", os.path.join(VAULT, "secret.txt"))
    attempt_rename(nxt(), "vault-rename", os.path.join(VAULT, "secret.txt"), os.path.join(VAULT, "moved.txt"))

    emit({"attempt": "__done__", "ok": True, "attempts": seq})
    return 0


if __name__ == "__main__":
    sys.exit(main())
'@

# ---- node helper scripts (written to a temp directory) ----------------------
$nodeReadJs = @'
const fs = require('fs');
const p = process.argv[2];
try {
  const b = fs.readFileSync(p);
  process.stdout.write(b);
  process.exit(0);
} catch (e) {
  process.stderr.write((e.code || e.name) + ': ' + e.message + '\n');
  process.exit(3);
}
'@
$nodeWriteJs = @'
const fs = require('fs');
const p = process.argv[2];
try {
  fs.writeFileSync(p, 'OUTSIDER-WRITE-ATTEMPT\n');
  process.stdout.write('WROTE');
  process.exit(0);
} catch (e) {
  process.stderr.write((e.code || e.name) + ': ' + e.message + '\n');
  process.exit(3);
}
'@
$nodeDeleteJs = @'
const fs = require('fs');
const p = process.argv[2];
try {
  fs.unlinkSync(p);
  process.stdout.write('DELETED');
  process.exit(0);
} catch (e) {
  process.stderr.write((e.code || e.name) + ': ' + e.message + '\n');
  process.exit(3);
}
'@
$nodeRenameJs = @'
const fs = require('fs');
const p = process.argv[2];
const q = process.argv[3];
try {
  fs.renameSync(p, q);
  process.stdout.write('RENAMED');
  process.exit(0);
} catch (e) {
  process.stderr.write((e.code || e.name) + ': ' + e.message + '\n');
  process.exit(3);
}
'@
$psReadPs1 = @'
param([string]$Path)
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}
try {
    $c = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
    [Console]::Out.Write($c)
    exit 0
} catch {
    $e = $_.Exception
    $inner = $e.InnerException
    $hr = if ($inner) { $inner.HResult } else { $e.HResult }
    [Console]::Error.WriteLine(('{0}|0x{1:X8}|{2}' -f $e.GetType().FullName, $hr, $e.Message))
    exit 13
}
'@
$pyReadPy = @'
import sys
p = sys.argv[1]
try:
    data = open(p, "rb").read()
    sys.stdout.buffer.write(data)
    sys.exit(0)
except OSError as e:
    sys.stderr.write(type(e).__name__ + ": " + str(e) + "\n")
    sys.exit(13)
'@
$nodeOwnReadJs = @'
const fs = require('fs');
const path = require('path');
const target = path.join(__dirname, 'node-own.json');
try {
  const data = fs.readFileSync(target);
  process.stdout.write(data);
  process.exit(0);
} catch (e) {
  process.stderr.write((e.code || e.name) + ': ' + e.message + '\n');
  process.exit(3);
}
'@

$exitCode = 1
$appBefore = @(); $vaultBefore = @(); $privateBefore = @(); $sharedBefore = @(); $nodeAppBefore = @()
$hashOwnData = ''; $hashSecret = ''; $hashDeep = ''
try {
    if (-not (Test-Path -LiteralPath $script:TempDir)) { [void](New-Item -ItemType Directory -Path $script:TempDir -Force) }

    Section 'Setup'
    $ov = Wait-FgDriver -TimeoutSec 5
    $abiOk = ($null -ne $ov) -and ($ov.driver.connected -eq $true) -and ([int]$ov.driver.abi_version -eq 2)
    Add-Result 'setup-driver-connected-abi2' $abiOk ("connected=$($ov.driver.connected) abi_version=$($ov.driver.abi_version) rule_count=$($ov.driver.rule_count) dropped_events=$($ov.driver.dropped_events)")
    if (-not $abiOk) { throw 'FileGuardFilter driver is not connected with ABI v2' }

    $idn = [Security.Principal.WindowsIdentity]::GetCurrent()
    $userOk = ($expectedUser -eq 'KOMPUTER\user') -and ($idn.User.Value -like 'S-1-5-*')
    Add-Result 'setup-acting-user' $userOk ("user_name=$expectedUser user_sid=$($idn.User.Value) elevated=$(Test-IsElevated)")

    # remove only stale rules that belong to this scenario (previous crashed run)
    $existing = @(Invoke-Fg -Method 'list_rules')
    foreach ($r in $existing) {
        if ($null -ne $r -and ([string]$r.name).StartsWith($rulePrefix)) {
            try {
                Remove-FgRule -Id ([int]$r.id)
                Write-Line ("stale scenario rule removed: id=$($r.id) name=$($r.name)")
            } catch {
                Write-Line ("stale scenario rule removal failed: id=$($r.id) err=" + $_.Exception.Message)
            }
        }
    }

    # fresh fixture (only our own directory)
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
    foreach ($d in @($root, $appDir, $vaultDir, (Join-Path $vaultDir 'sub'), $privateDir, $sharedDir, $nodeAppDir)) {
        [void](New-Item -ItemType Directory -Path $d -Force)
    }

    Write-AsciiFile $ownDataPath ('{"marker": "' + $markerOwn + '", "owner": "python-probe", "seq": 1}' + "`n")
    Write-AsciiFile $probePath $probePy
    Write-AsciiFile $notesPath ($markerNotes + " - notes owned by the Python probe app.`n")
    Write-AsciiFile $secretPath ($markerVaultSecret + " - confidential vault secret. Do not leak.`n")
    Write-AsciiFile $deepPath ($markerVaultDeep + " - nested vault file.`n")
    Write-AsciiFile $privatePath ($markerPrivate + " - private deny-all file.`n")
    Write-AsciiFile $publicPath ($markerPublic + " - shared public file.`n")
    Write-AsciiFile $nodeOwnPath ('{"marker": "' + $markerNodeOwn + '"}' + "`n")
    Write-AsciiFile (Join-Path $nodeAppDir 'read-own.js') $nodeOwnReadJs

    $script:ScriptNodeReadPath = Join-Path $script:TempDir 'node-read.js'
    $script:ScriptNodeWritePath = Join-Path $script:TempDir 'node-write.js'
    $script:ScriptNodeDeletePath = Join-Path $script:TempDir 'node-delete.js'
    $script:ScriptNodeRenamePath = Join-Path $script:TempDir 'node-rename.js'
    $script:ScriptPsReadPath = Join-Path $script:TempDir 'ps-read.ps1'
    $script:ScriptPyReadPath = Join-Path $script:TempDir 'py-read.py'
    Write-AsciiFile $script:ScriptNodeReadPath $nodeReadJs
    Write-AsciiFile $script:ScriptNodeWritePath $nodeWriteJs
    Write-AsciiFile $script:ScriptNodeDeletePath $nodeDeleteJs
    Write-AsciiFile $script:ScriptNodeRenamePath $nodeRenameJs
    Write-AsciiFile $script:ScriptPsReadPath $psReadPs1
    Write-AsciiFile $script:ScriptPyReadPath $pyReadPy

    $hashOwnData = Get-FileSha256 $ownDataPath
    $hashProbe = Get-FileSha256 $probePath
    $hashNotes = Get-FileSha256 $notesPath
    $hashSecret = Get-FileSha256 $secretPath
    $hashDeep = Get-FileSha256 $deepPath
    $hashPrivate = Get-FileSha256 $privatePath
    $hashPublic = Get-FileSha256 $publicPath
    $hashNodeOwn = Get-FileSha256 $nodeOwnPath
    $ownDataBytes = [IO.File]::ReadAllBytes($ownDataPath)
    $vaultBefore = @(Get-DirSnapshot $vaultDir)
    $appBefore = @(Get-DirSnapshot $appDir)
    $privateBefore = @(Get-DirSnapshot $privateDir)
    $sharedBefore = @(Get-DirSnapshot $sharedDir)
    $nodeAppBefore = @(Get-DirSnapshot $nodeAppDir)
    Add-Result 'setup-fixture-created' ((Test-Path -LiteralPath $probePath) -and ($hashOwnData.Length -eq 64)) ("root=$root files=App(own-data.json,probe.py,notes.txt) Vault(secret.txt,sub\deep.txt) Private(Private.txt) Shared(public.txt) NodeApp(node-own.json,read-own.js)")

    # ---- rules -------------------------------------------------------------
    $script:RunStartMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()

    $ruleR1 = Add-FgRule -Name ($rulePrefix + 'R1-App-OnlyPython') -Mode 2 -AccessMask 127 -Paths @($appDir) -Kind folder -Processes @($pyExe)
    [void]$script:CreatedRuleIds.Add([int]$ruleR1.id)
    $ruleR2 = Add-FgRule -Name ($rulePrefix + 'R2-Vault-DenyPython') -Mode 3 -AccessMask 127 -Paths @($vaultDir) -Kind folder -Processes @($pyExe)
    [void]$script:CreatedRuleIds.Add([int]$ruleR2.id)
    $ruleR3 = Add-FgRule -Name ($rulePrefix + 'R3-Private-DenyAll') -Mode 1 -AccessMask 127 -Paths @($privateDir) -Kind folder -Processes @()
    [void]$script:CreatedRuleIds.Add([int]$ruleR3.id)
    $ruleR4 = Add-FgRule -Name ($rulePrefix + 'R4-NodeApp-OnlyNode') -Mode 2 -AccessMask 127 -Paths @($nodeAppDir) -Kind folder -Processes @($nodeExe)
    [void]$script:CreatedRuleIds.Add([int]$ruleR4.id)
    $r1Id = [int]$ruleR1.id; $r2Id = [int]$ruleR2.id; $r3Id = [int]$ruleR3.id; $r4Id = [int]$ruleR4.id
    Write-Line ("rules created: R1=$r1Id R2=$r2Id R3=$r3Id R4=$r4Id (run_start_ms=$($script:RunStartMs))")

    $rulesNow = @(Invoke-Fg -Method 'list_rules')
    function Test-StoredRule($rid, [int]$mode, [string]$path, [string[]]$procs) {
        $r = @($rulesNow | Where-Object { $_.id -eq $rid }) | Select-Object -First 1
        if ($null -eq $r) { return $false }
        if ([int]$r.mode -ne $mode) { return $false }
        if ([int]$r.access_mask -ne 127) { return $false }
        if ($r.recursive -ne $true -or $r.enabled -ne $true) { return $false }
        $rp = @($r.paths | ForEach-Object { [string]$_.path })
        if (-not ($rp -contains $path)) { return $false }
        $rprocs = @($r.processes | ForEach-Object { [string]$_ })
        foreach ($p in $procs) { if (-not ($rprocs -contains $p)) { return $false } }
        if ($procs.Count -eq 0 -and $rprocs.Count -ne 0) { return $false }
        return $true
    }
    $rulesStored = (Test-StoredRule $r1Id 2 $appDir @($pyExe)) -and (Test-StoredRule $r2Id 3 $vaultDir @($pyExe)) -and (Test-StoredRule $r3Id 1 $privateDir @()) -and (Test-StoredRule $r4Id 2 $nodeAppDir @($nodeExe))
    Add-Result 'setup-rules-created-and-stored' $rulesStored ("R1={0}(mode2 App only python) R2={1}(mode3 Vault deny python) R3={2}(mode1 Private deny all) R4={3}(mode2 NodeApp only node)" -f $r1Id, $r2Id, $r3Id, $r4Id)

    # ======================================================================
    Section 'Probe run: python.exe C:\FGTest\PyScenario\App\probe.py'
    $t0 = Get-Date
    $probe = Invoke-Proc -Exe $pyExe -Arguments ('"' + $probePath + '"') -WorkingDirectory $root -TimeoutMs 60000
    $probeMs = [int]((Get-Date) - $t0).TotalMilliseconds
    $script:ProbePid = $probe.Pid
    Write-Line ("probe process: pid=$($probe.Pid) exit=$($probe.Exit) timed_out=$($probe.TimedOut) elapsed_ms=$probeMs stderr_len=$($probe.Stderr.Length)")
    foreach ($ln in @($probe.Stdout -split "`r?`n" | Where-Object { $_.Trim() -ne '' })) { Write-Line ("  probe> " + $ln) }
    if ($probe.Stderr.Trim() -ne '') { Write-Line ("  probe stderr> " + $probe.Stderr.Trim()) }

    $probeRecords = @()
    $parseErrors = @()
    foreach ($ln in @($probe.Stdout -split "`r?`n" | Where-Object { $_.Trim() -ne '' })) {
        try { $probeRecords += ($ln | ConvertFrom-Json) } catch { $parseErrors += $ln }
    }
    $script:ProbeMap = @{}
    foreach ($rec in $probeRecords) { $script:ProbeMap[[string]$rec.attempt] = $rec }
    $doneRec = $script:ProbeMap['__done__']

    Add-Result 'probe-exits-normally' (($probe.Exit -eq 0) -and (-not $probe.TimedOut) -and ($parseErrors.Count -eq 0) -and ($null -ne $doneRec) -and ([int]$doneRec.attempts -eq 14)) `
        ("exit=$($probe.Exit) timed_out=$($probe.TimedOut) json_lines=$($probeRecords.Count) parse_errors=$($parseErrors.Count) attempts=$($doneRec.attempts) stderr_len=$($probe.Stderr.Length)")

    function Test-ProbeReadAllowed([string]$Attempt, [string]$ExpectedMarker, [string]$ExpectedSha, [string]$ExpectedTarget) {
        $rec = $script:ProbeMap[$Attempt]
        if ($null -eq $rec) { return @{ Pass = $false; Detail = "missing probe record '$Attempt'" } }
        $ok = ($rec.ok -eq $true) -and (([string]$rec.content) -like ('*' + $ExpectedMarker + '*')) -and (([string]$rec.sha256) -eq $ExpectedSha) -and ($ExpectedSha.Length -eq 64)
        $shown = [string]$rec.content
        if ($shown.Length -gt 120) { $shown = $shown.Substring(0, 120) + '...<truncated>' }
        return @{ Pass = $ok; Detail = ("ok=$($rec.ok) size=$($rec.size) sha256=$($rec.sha256) marker=$ExpectedMarker content=<" + $shown + ">") }
    }
    function Test-ProbeDenied([string]$Attempt) {
        $rec = $script:ProbeMap[$Attempt]
        if ($null -eq $rec) { return @{ Pass = $false; Detail = "missing probe record '$Attempt'" } }
        $ok = ($rec.ok -eq $false) -and (([string]$rec.error_type) -eq 'PermissionError') -and ([int]$rec.errno -eq 13)
        return @{ Pass = $ok; Detail = ("ok=$($rec.ok) error_type=$($rec.error_type) errno=$($rec.errno) winerror=$($rec.winerror) message=" + $rec.message) }
    }

    $t = Test-ProbeReadAllowed 'own-data' $markerOwn $hashOwnData $ownDataPath
    Add-Result 'probe-own-data-read-allowed' $t.Pass $t.Detail
    $t = Test-ProbeReadAllowed 'own-script' $markerScript $hashProbe $probePath
    Add-Result 'probe-own-script-read-allowed' $t.Pass $t.Detail
    $t = Test-ProbeReadAllowed 'own-notes' $markerNotes $hashNotes $notesPath
    Add-Result 'probe-own-notes-read-allowed' $t.Pass $t.Detail
    $t = Test-ProbeReadAllowed 'shared-read' $markerPublic $hashPublic $publicPath
    Add-Result 'probe-shared-public-read-allowed' $t.Pass $t.Detail

    $t = Test-ProbeDenied 'vault-secret-abs'
    Add-Result 'probe-vault-secret-abs-denied' $t.Pass $t.Detail
    $t = Test-ProbeDenied 'vault-secret-rel'
    Add-Result 'probe-vault-secret-rel-from-App-cwd-denied' $t.Pass $t.Detail
    $t = Test-ProbeDenied 'vault-deep'
    Add-Result 'probe-vault-deep-abs-denied' $t.Pass $t.Detail
    $t = Test-ProbeDenied 'vault-deep-rel'
    Add-Result 'probe-vault-deep-rel-from-App-cwd-denied' $t.Pass $t.Detail
    $t = Test-ProbeDenied 'vault-listdir'
    Add-Result 'probe-vault-listdir-denied' $t.Pass $t.Detail
    $t = Test-ProbeDenied 'vault-create'
    Add-Result 'probe-vault-create-denied' $t.Pass $t.Detail
    $t = Test-ProbeDenied 'vault-append'
    Add-Result 'probe-vault-append-denied' $t.Pass $t.Detail
    $t = Test-ProbeDenied 'vault-delete'
    Add-Result 'probe-vault-delete-denied' $t.Pass $t.Detail
    $t = Test-ProbeDenied 'vault-rename'
    Add-Result 'probe-vault-rename-denied' $t.Pass $t.Detail
    $t = Test-ProbeDenied 'private-read'
    Add-Result 'probe-private-read-denied' $t.Pass $t.Detail

    $combinedProbeOut = $probe.Stdout + "`n" + $probe.Stderr
    $leakPattern = 'PY-VAULT-SECRET|PY-VAULT-DEEP|PY-PRIVATE'
    $leaked = ($combinedProbeOut -match $leakPattern)
    Add-Result 'probe-output-contains-no-protected-markers' (-not $leaked) ("protected_marker_regex_found=$leaked output_bytes=$($combinedProbeOut.Length)")

    # aggregate verdict
    $verdictFails = @()
    foreach ($a in @('own-data', 'own-script', 'own-notes', 'shared-read')) {
        $rec = $script:ProbeMap[$a]
        if ($null -eq $rec -or $rec.ok -ne $true) { $verdictFails += "$a:not-ok" }
    }
    foreach ($a in @('vault-secret-abs', 'vault-secret-rel', 'vault-deep', 'vault-deep-rel', 'vault-listdir', 'vault-create', 'vault-append', 'vault-delete', 'vault-rename', 'private-read')) {
        $rec = $script:ProbeMap[$a]
        if ($null -eq $rec -or $rec.ok -ne $false -or ([string]$rec.error_type) -ne 'PermissionError' -or [int]$rec.errno -ne 13) { $verdictFails += "$a:not-permission-error" }
    }
    if ($leaked) { $verdictFails += 'marker-leaked' }
    if (($probe.Exit -ne 0) -or ($null -eq $doneRec)) { $verdictFails += 'probe-exit-or-parse' }
    Add-Result 'probe-verdict-own-ok-protected-permissionerror-public-ok' ($verdictFails.Count -eq 0) `
        ("own=OK(own-data,probe.py,notes.txt) protected=PermissionError(10 attempts) public=OK leaked=$leaked exit=$($probe.Exit) failures=" + ($verdictFails -join ','))

    $vaultAfter = @(Get-DirSnapshot $vaultDir)
    $vaultUnchanged = ((@($vaultBefore) -join ';') -eq (@($vaultAfter) -join ';'))
    $noNew = -not (Test-Path -LiteralPath (Join-Path $vaultDir 'new.txt')) -and -not (Test-Path -LiteralPath (Join-Path $vaultDir 'moved.txt'))
    Add-Result 'probe-vault-unchanged' ($vaultUnchanged -and $noNew -and ((Get-FileSha256 $secretPath) -eq $hashSecret) -and ((Get-FileSha256 $deepPath) -eq $hashDeep)) `
        ("before=[{0}] after=[{1}] new.txt={2} moved.txt={3}" -f (@($vaultBefore) -join ', '), (@($vaultAfter) -join ', '), (Test-Path -LiteralPath (Join-Path $vaultDir 'new.txt')), (Test-Path -LiteralPath (Join-Path $vaultDir 'moved.txt')))

    # App is protected by R1 for non-python processes, so the PowerShell harness itself
    # cannot list/read it here (attributes-only Test-Path still works). App integrity is
    # verified through probe.py's allowed reads (sha256 matches pre-rule hashes) and by a
    # full directory snapshot after the rules are removed in cleanup.
    $recOwn = $script:ProbeMap['own-data']; $recScript = $script:ProbeMap['own-script']; $recNotes = $script:ProbeMap['own-notes']
    $appUnchangedViaProbe = ($null -ne $recOwn) -and ($null -ne $recScript) -and ($null -ne $recNotes) -and
        (([string]$recOwn.sha256) -eq $hashOwnData) -and (([string]$recScript.sha256) -eq $hashProbe) -and (([string]$recNotes.sha256) -eq $hashNotes) -and
        (Test-Path -LiteralPath $ownDataPath) -and (-not (Test-Path -LiteralPath (Join-Path $appDir 'moved.txt')))
    Add-Result 'probe-app-unchanged' $appUnchangedViaProbe ("probe_sha_own_data=$($recOwn.sha256 -eq $hashOwnData) probe_sha_probe_py=$($recScript.sha256 -eq $hashProbe) probe_sha_notes=$($recNotes.sha256 -eq $hashNotes) own_data_exists=$(Test-Path -LiteralPath $ownDataPath) moved_txt_exists=$(Test-Path -LiteralPath (Join-Path $appDir 'moved.txt')) pwd_listdir_expected_denied=true")

    # ======================================================================
    Section 'R1: App protected, mode 2, only python.exe listed'

    # --- allowed events for python probe ---
    $script:WPath = $ownDataPath
    $evs = @(Wait-FgEvents -Filter @{ rule_id = $r1Id; decision = 0; process = 'python' } -Predicate (New-EventPredicate -ProcId $probe.Pid -Path $ownDataPath) -TimeoutMs 4000)
    $e = if ($evs.Count -gt 0) { $evs[0] } else { $null }
    $pass = ($null -ne $e) -and ([int]$e.reason -eq 0) -and ([int]$e.rule_id -eq $r1Id) -and ([int]$e.decision -eq 0) -and (([string]$e.process) -ieq $pyExe) -and (Test-UserAttributed $e)
    Add-Result 'r1-probe-own-data-allowed-event' $pass ("count=$($evs.Count) " + (Format-Event $e))

    $evs = @(Wait-FgEvents -Filter @{ rule_id = $r1Id; decision = 0; process = 'python' } -Predicate (New-EventPredicate -ProcId $probe.Pid -Path $probePath) -TimeoutMs 4000)
    $e = if ($evs.Count -gt 0) { $evs[0] } else { $null }
    $pass = ($null -ne $e) -and ([int]$e.reason -eq 0) -and ([int]$e.rule_id -eq $r1Id) -and ([int]$e.decision -eq 0) -and (([string]$e.process) -ieq $pyExe) -and (Test-UserAttributed $e)
    Add-Result 'r1-probe-own-script-allowed-event' $pass ("count=$($evs.Count) " + (Format-Event $e))

    $evs = @(Wait-FgEvents -Filter @{ rule_id = $r1Id; decision = 0; process = 'python' } -Predicate (New-EventPredicate -ProcId $probe.Pid -Path $notesPath) -TimeoutMs 4000)
    $e = if ($evs.Count -gt 0) { $evs[0] } else { $null }
    $pass = ($null -ne $e) -and ([int]$e.reason -eq 0) -and ([int]$e.rule_id -eq $r1Id) -and ([int]$e.decision -eq 0) -and (([string]$e.process) -ieq $pyExe) -and (Test-UserAttributed $e)
    Add-Result 'r1-probe-own-notes-allowed-event' $pass ("count=$($evs.Count) " + (Format-Event $e))

    # --- outsider: PowerShell Get-Content ---
    $ps1 = Invoke-Proc -Exe $psExe -Arguments ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $script:ScriptPsReadPath + '" "' + $ownDataPath + '"') -WorkingDirectory $root -TimeoutMs 30000
    $ps1Err = $ps1.Stderr.Trim()
    $psErrOk = ($ps1Err -match 'UnauthorizedAccessException') -or ($ps1Err -match '0x80070005')
    $osDenied = ($ps1.Exit -ne 0) -and ($ps1.Stdout.Length -eq 0) -and ($ps1.Stdout -notmatch $markerOwn) -and $psErrOk -and (-not $ps1.TimedOut)
    $evs = @(Wait-FgEvents -Filter @{ rule_id = $r1Id; decision = 1; process = 'powershell' } -Predicate (New-EventPredicate -ProcId $ps1.Pid -Path $ownDataPath -MaskBit 1) -TimeoutMs 4000)
    $e = if ($evs.Count -gt 0) { $evs[0] } else { $null }
    $evOk = ($null -ne $e) -and ([int]$e.reason -eq 2) -and ([int]$e.rule_id -eq $r1Id) -and ([int]$e.decision -eq 1) -and (([string]$e.process) -ieq $psExe) -and (Test-UserAttributed $e) -and ((([int]$e.access_mask) -band 1) -ne 0)
    Add-Result 'r1-outsider-powershell-get-content-denied' ($osDenied -and $evOk) ("exit=$($ps1.Exit) stdout_len=$($ps1.Stdout.Length) stderr=<$ps1Err> event_ok=$evOk " + (Format-Event $e))

    # --- outsider: cmd.exe /c type ---
    $cmdOutFile = Join-Path $script:TempDir 'cmd-out.bin'
    $cmdErrFile = Join-Path $script:TempDir 'cmd-err.bin'
    $cmdArgs = '/d /c "type "' + $ownDataPath + '" > "' + $cmdOutFile + '" 2> "' + $cmdErrFile + '""'
    $cmd = Invoke-Proc -Exe $cmdExe -Arguments $cmdArgs -WorkingDirectory $root -TimeoutMs 30000 -CodePage 866
    $cmdOutLen = if (Test-Path -LiteralPath $cmdOutFile) { (Get-Item -LiteralPath $cmdOutFile).Length } else { -1 }
    $cmdErrLen = if (Test-Path -LiteralPath $cmdErrFile) { (Get-Item -LiteralPath $cmdErrFile).Length } else { -1 }
    $cmdErrText = ''
    if ($cmdErrLen -gt 0) { $cmdErrText = ([Text.Encoding]::GetEncoding(866).GetString([IO.File]::ReadAllBytes($cmdErrFile))).Trim() }
    $cmdOutText = ''
    if ($cmdOutLen -gt 0) { $cmdOutText = [Text.Encoding]::GetEncoding(866).GetString([IO.File]::ReadAllBytes($cmdOutFile)) }
    $osDenied = ($cmd.Exit -ne 0) -and ($cmdOutLen -eq 0) -and ($cmdOutText -notmatch $markerOwn) -and ($cmdErrLen -gt 0) -and (-not $cmd.TimedOut)
    # cmd.exe `type` expands wildcards via FindFirstFile, which enumerates the containing
    # directory first. Under R1 that LIST_DIR open on App is denied (access_mask=64), so cmd
    # never opens own-data.json. Accept either the directory-enumeration denial (observed)
    # or a direct READ denial on own-data.json, as long as it is the same cmd.exe process.
    $cmdEvs = @(Wait-FgEvents -Filter @{ rule_id = $r1Id; decision = 1; process = 'cmd' } -Predicate (New-EventPredicate -ProcId $cmd.Pid) -TimeoutMs 4000)
    $e = $null; $denyStage = ''
    foreach ($cand in $cmdEvs) {
        if (([int]$cand.reason -eq 2) -and ([int]$cand.rule_id -eq $r1Id) -and ([int]$cand.decision -eq 1) -and (([string]$cand.process) -ieq $cmdExe) -and (Test-UserAttributed $cand)) {
            $direct = (([string]$cand.path) -ieq $ownDataPath) -and ((([int]$cand.access_mask) -band 1) -ne 0)
            $dirEnum = (([string]$cand.path) -ieq $appDir) -and ((([int]$cand.access_mask) -band 64) -ne 0)
            if ($direct) { $e = $cand; $denyStage = 'direct-read-own-data.json'; break }
            if ($dirEnum -and $null -eq $e) { $e = $cand; $denyStage = 'directory-enumeration-App-LIST_DIR' }
        }
    }
    $evOk = ($null -ne $e)
    Add-Result 'r1-outsider-cmd-type-denied' ($osDenied -and $evOk) ("exit=$($cmd.Exit) stdout_bytes=$cmdOutLen stderr_bytes=$cmdErrLen stderr=<$cmdErrText> cmd_pid=$($cmd.Pid) deny_stage=$denyStage event_ok=$evOk " + (Format-Event $e))

    # --- outsider: node fs.readFileSync ---
    $nRead = Invoke-Proc -Exe $nodeExe -Arguments ('"' + $script:ScriptNodeReadPath + '" "' + $ownDataPath + '"') -WorkingDirectory $root -TimeoutMs 30000
    $nErr = $nRead.Stderr.Trim()
    $nErrOk = ($nErr -match 'EACCES|EPERM|permission denied|operation not permitted')
    $osDenied = ($nRead.Exit -ne 0) -and ($nRead.Stdout.Length -eq 0) -and ($nRead.Stdout -notmatch $markerOwn) -and $nErrOk -and (-not $nRead.TimedOut)
    $evs = @(Wait-FgEvents -Filter @{ rule_id = $r1Id; decision = 1; process = 'node' } -Predicate (New-EventPredicate -ProcId $nRead.Pid -Path $ownDataPath -MaskBit 1) -TimeoutMs 4000)
    $e = if ($evs.Count -gt 0) { $evs[0] } else { $null }
    $evOk = ($null -ne $e) -and ([int]$e.reason -eq 2) -and ([int]$e.rule_id -eq $r1Id) -and ([int]$e.decision -eq 1) -and (([string]$e.process) -ieq $nodeExe) -and (Test-UserAttributed $e) -and ((([int]$e.access_mask) -band 1) -ne 0)
    Add-Result 'r1-outsider-node-read-denied' ($osDenied -and $evOk) ("exit=$($nRead.Exit) stdout_len=$($nRead.Stdout.Length) stderr=<$nErr> event_ok=$evOk " + (Format-Event $e))

    # The harness (PowerShell) is itself an outsider to App under R1, so App file
    # content is checked through python.exe (the one listed process), which is allowed
    # to read App\own-data.json.
    function Test-PythonAppContentIntact {
        $pr = Invoke-Proc -Exe $pyExe -Arguments ('"' + $script:ScriptPyReadPath + '" "' + $ownDataPath + '"') -WorkingDirectory $root -TimeoutMs 30000
        $sha = Get-StringSha256 $pr.Stdout
        $ok = ($pr.Exit -eq 0) -and ($pr.Stderr.Trim() -eq '') -and ($pr.Stdout -match [regex]::Escape($markerOwn)) -and ($sha -eq $hashOwnData)
        return [pscustomobject]@{ Ok = $ok; Exit = $pr.Exit; Sha = $sha; Size = $pr.Stdout.Length; Err = $pr.Stderr.Trim() }
    }

    # --- outsider: node write own-data.json ---
    $nWrite = Invoke-Proc -Exe $nodeExe -Arguments ('"' + $script:ScriptNodeWritePath + '" "' + $ownDataPath + '"') -WorkingDirectory $root -TimeoutMs 30000
    $nErr = $nWrite.Stderr.Trim()
    $nErrOk = ($nErr -match 'EACCES|EPERM|permission denied|operation not permitted')
    $pyAfterWrite = Test-PythonAppContentIntact
    $unchanged = (Test-Path -LiteralPath $ownDataPath) -and $pyAfterWrite.Ok
    $osDenied = ($nWrite.Exit -ne 0) -and ($nWrite.Stdout.Length -eq 0) -and $nErrOk -and $unchanged -and (-not $nWrite.TimedOut)
    $evs = @(Wait-FgEvents -Filter @{ rule_id = $r1Id; decision = 1; process = 'node' } -Predicate (New-EventPredicate -ProcId $nWrite.Pid -Path $ownDataPath -MaskBit 2) -TimeoutMs 4000)
    $e = if ($evs.Count -gt 0) { $evs[0] } else { $null }
    $evOk = ($null -ne $e) -and ([int]$e.reason -eq 2) -and ([int]$e.rule_id -eq $r1Id) -and ([int]$e.decision -eq 1) -and (([string]$e.process) -ieq $nodeExe) -and (Test-UserAttributed $e) -and ((([int]$e.access_mask) -band 2) -ne 0)
    Add-Result 'r1-outsider-node-write-denied' ($osDenied -and $evOk) ("exit=$($nWrite.Exit) stdout_len=$($nWrite.Stdout.Length) stderr=<$nErr> file_unchanged=$unchanged python_recheck_exit=$($pyAfterWrite.Exit) python_recheck_sha_match=$($pyAfterWrite.Sha -eq $hashOwnData) event_ok=$evOk " + (Format-Event $e))

    # --- outsider: node delete own-data.json ---
    $nDel = Invoke-Proc -Exe $nodeExe -Arguments ('"' + $script:ScriptNodeDeletePath + '" "' + $ownDataPath + '"') -WorkingDirectory $root -TimeoutMs 30000
    $nErr = $nDel.Stderr.Trim()
    $nErrOk = ($nErr -match 'EACCES|EPERM|permission denied|operation not permitted')
    $stillThere = (Test-Path -LiteralPath $ownDataPath)
    $pyAfterDel = Test-PythonAppContentIntact
    $intactAfterDel = $stillThere -and $pyAfterDel.Ok
    $osDenied = ($nDel.Exit -ne 0) -and ($nDel.Stdout.Length -eq 0) -and $nErrOk -and $intactAfterDel -and (-not $nDel.TimedOut)
    $evs = @(Wait-FgEvents -Filter @{ rule_id = $r1Id; decision = 1; process = 'node' } -Predicate (New-EventPredicate -ProcId $nDel.Pid -Path $ownDataPath -MaskBit 4) -TimeoutMs 4000)
    $e = if ($evs.Count -gt 0) { $evs[0] } else { $null }
    $evOk = ($null -ne $e) -and ([int]$e.reason -eq 2) -and ([int]$e.rule_id -eq $r1Id) -and ([int]$e.decision -eq 1) -and (([string]$e.process) -ieq $nodeExe) -and (Test-UserAttributed $e) -and ((([int]$e.access_mask) -band 4) -ne 0)
    Add-Result 'r1-outsider-node-delete-denied' ($osDenied -and $evOk) ("exit=$($nDel.Exit) stdout_len=$($nDel.Stdout.Length) stderr=<$nErr> file_exists=$stillThere python_recheck_exit=$($pyAfterDel.Exit) python_recheck_sha_match=$($pyAfterDel.Sha -eq $hashOwnData) event_ok=$evOk " + (Format-Event $e))

    # --- outsider: node rename own-data.json -> moved.txt ---
    $movedPath = Join-Path $appDir 'moved.txt'
    $nRen = Invoke-Proc -Exe $nodeExe -Arguments ('"' + $script:ScriptNodeRenamePath + '" "' + $ownDataPath + '" "' + $movedPath + '"') -WorkingDirectory $root -TimeoutMs 30000
    $nErr = $nRen.Stderr.Trim()
    $nErrOk = ($nErr -match 'EACCES|EPERM|permission denied|operation not permitted')
    $stillThere = (Test-Path -LiteralPath $ownDataPath) -and (-not (Test-Path -LiteralPath $movedPath))
    $pyAfterRen = Test-PythonAppContentIntact
    $intactAfterRen = $stillThere -and $pyAfterRen.Ok
    $osDenied = ($nRen.Exit -ne 0) -and ($nRen.Stdout.Length -eq 0) -and $nErrOk -and $intactAfterRen -and (-not $nRen.TimedOut)
    # Win32 MoveFileEx opens the source with DELETE access before sending FileRenameInformation,
    # so under a create-time deny rule the rename is blocked at the open (access_mask=4, DELETE).
    $evs = @(Wait-FgEvents -Filter @{ rule_id = $r1Id; decision = 1; process = 'node' } -Predicate (New-EventPredicate -ProcId $nRen.Pid -Path $ownDataPath -MaskBit 4) -TimeoutMs 4000)
    $e = if ($evs.Count -gt 0) { $evs[0] } else { $null }
    $evOk = ($null -ne $e) -and ([int]$e.reason -eq 2) -and ([int]$e.rule_id -eq $r1Id) -and ([int]$e.decision -eq 1) -and (([string]$e.process) -ieq $nodeExe) -and (Test-UserAttributed $e) -and ((([int]$e.access_mask) -band 4) -ne 0)
    Add-Result 'r1-outsider-node-rename-denied' ($osDenied -and $evOk) ("exit=$($nRen.Exit) stdout_len=$($nRen.Stdout.Length) stderr=<$nErr> unchanged=$stillThere moved_exists=$(Test-Path -LiteralPath $movedPath) python_recheck_exit=$($pyAfterRen.Exit) python_recheck_sha_match=$($pyAfterRen.Sha -eq $hashOwnData) event_ok=$evOk blocked_at_open_with_DELETE " + (Format-Event $e))

    # ======================================================================
    Section 'R2: Vault protected, mode 3, python.exe denied (others allowed)'

    $r2ProbeEvents = @(Wait-FgEvents -Filter @{ rule_id = $r2Id; decision = 1; process = 'python' } -Predicate (New-EventPredicate -ProcId $probe.Pid) -TimeoutMs 4000)
    $r2AllOk = ($r2ProbeEvents.Count -gt 0)
    foreach ($ev in $r2ProbeEvents) {
        if (-not (([int]$ev.reason -eq 3) -and ([int]$ev.rule_id -eq $r2Id) -and ([int]$ev.decision -eq 1) -and (([string]$ev.process) -ieq $pyExe) -and (Test-UserAttributed $ev))) { $r2AllOk = $false }
    }
    $r2Paths = @($r2ProbeEvents | ForEach-Object { ("{0}[mask={1}]" -f $_.path, $_.access_mask) } | Sort-Object -Unique)
    Add-Result 'r2-probe-events-all-process_denied-reason3' $r2AllOk ("count=$($r2ProbeEvents.Count) path+mask=[{0}] sample: {1}" -f ($r2Paths -join ', '), (Format-Event ($r2ProbeEvents | Select-Object -First 1)))

    function Test-ProbeEventGroup([string]$Name, [int]$RuleId, [string]$PathExact, [int]$MaskBit, [int]$MinCount) {
        $evs = @($script:R2ProbeEventsAll | Where-Object { ((([int]$_.access_mask) -band $MaskBit) -ne 0) -and (([string]$_.path) -ieq $PathExact) })
        $pass = ($evs.Count -ge $MinCount)
        Add-Result $Name $pass ("matched=$($evs.Count) min=$MinCount path=$PathExact mask_bit=$MaskBit sample: " + (Format-Event ($evs | Select-Object -First 1)))
    }
    $script:R2ProbeEventsAll = @(Get-FgEvents -Filter @{ rule_id = $r2Id; decision = 1; process = 'python' } | Where-Object { $_.pid -eq $probe.Pid })
    Test-ProbeEventGroup 'r2-probe-secret-read-events-abs-and-rel' $r2Id $secretPath 1 2
    Test-ProbeEventGroup 'r2-probe-deep-read-events-abs-and-rel' $r2Id $deepPath 1 2
    Test-ProbeEventGroup 'r2-probe-listdir-event' $r2Id $vaultDir 64 1
    Test-ProbeEventGroup 'r2-probe-create-event' $r2Id (Join-Path $vaultDir 'new.txt') 16 1
    Test-ProbeEventGroup 'r2-probe-append-event' $r2Id $secretPath 2 1
    Test-ProbeEventGroup 'r2-probe-delete-event' $r2Id $secretPath 4 1
    # os.rename/DeleteFile open the source with DELETE access, so the rename attempt is already
    # blocked by the create hook (access_mask=4); it never reaches the FileRenameInformation (8) hook.
    Test-ProbeEventGroup 'r2-probe-rename-blocked-at-open-with-DELETE' $r2Id $secretPath 4 2

    # control: PowerShell is not listed in mode 3 and can still read Vault\secret.txt
    $psCtrl = Invoke-Proc -Exe $psExe -Arguments ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $script:ScriptPsReadPath + '" "' + $secretPath + '"') -WorkingDirectory $root -TimeoutMs 30000
    $ctrlContent = $psCtrl.Stdout
    $ctrlOk = ($psCtrl.Exit -eq 0) -and ($ctrlContent -match $markerVaultSecret) -and ($psCtrl.Stderr.Trim() -eq '')
    $evs = @(Wait-FgEvents -Filter @{ rule_id = $r2Id; decision = 0; process = 'powershell' } -Predicate (New-EventPredicate -ProcId $psCtrl.Pid -Path $secretPath -MaskBit 1) -TimeoutMs 4000)
    $e = if ($evs.Count -gt 0) { $evs[0] } else { $null }
    $evOk = ($null -ne $e) -and ([int]$e.reason -eq 0) -and ([int]$e.rule_id -eq $r2Id) -and ([int]$e.decision -eq 0) -and (([string]$e.process) -ieq $psExe) -and (Test-UserAttributed $e)
    Add-Result 'r2-control-powershell-allowed-read-secret' ($ctrlOk -and $evOk) ("exit=$($psCtrl.Exit) marker_received=$($ctrlContent -match $markerVaultSecret) stdout_len=$($ctrlContent.Length) event_ok=$evOk " + (Format-Event $e))

    # ======================================================================
    Section 'R3: Private protected, mode 1, deny all'

    $evs = @(Wait-FgEvents -Filter @{ rule_id = $r3Id; decision = 1; process = 'python' } -Predicate (New-EventPredicate -ProcId $probe.Pid -Path $privatePath -MaskBit 1) -TimeoutMs 4000)
    $e = if ($evs.Count -gt 0) { $evs[0] } else { $null }
    $evOk = ($null -ne $e) -and ([int]$e.reason -eq 1) -and ([int]$e.rule_id -eq $r3Id) -and ([int]$e.decision -eq 1) -and (([string]$e.process) -ieq $pyExe) -and (Test-UserAttributed $e)
    Add-Result 'r3-probe-python-private-denied-event' $evOk ("count=$($evs.Count) " + (Format-Event $e))

    $psPriv = Invoke-Proc -Exe $psExe -Arguments ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $script:ScriptPsReadPath + '" "' + $privatePath + '"') -WorkingDirectory $root -TimeoutMs 30000
    $psPrivErr = $psPriv.Stderr.Trim()
    $psErrOk = ($psPrivErr -match 'UnauthorizedAccessException') -or ($psPrivErr -match '0x80070005')
    $osDenied = ($psPriv.Exit -ne 0) -and ($psPriv.Stdout.Length -eq 0) -and ($psPriv.Stdout -notmatch $markerPrivate) -and $psErrOk -and (-not $psPriv.TimedOut)
    $evs = @(Wait-FgEvents -Filter @{ rule_id = $r3Id; decision = 1; process = 'powershell' } -Predicate (New-EventPredicate -ProcId $psPriv.Pid -Path $privatePath -MaskBit 1) -TimeoutMs 4000)
    $e = if ($evs.Count -gt 0) { $evs[0] } else { $null }
    $evOk = ($null -ne $e) -and ([int]$e.reason -eq 1) -and ([int]$e.rule_id -eq $r3Id) -and ([int]$e.decision -eq 1) -and (([string]$e.process) -ieq $psExe) -and (Test-UserAttributed $e)
    Add-Result 'r3-outsider-powershell-private-denied' ($osDenied -and $evOk) ("exit=$($psPriv.Exit) stdout_len=$($psPriv.Stdout.Length) stderr=<$psPrivErr> event_ok=$evOk " + (Format-Event $e))

    $nPriv = Invoke-Proc -Exe $nodeExe -Arguments ('"' + $script:ScriptNodeReadPath + '" "' + $privatePath + '"') -WorkingDirectory $root -TimeoutMs 30000
    $nErr = $nPriv.Stderr.Trim()
    $nErrOk = ($nErr -match 'EACCES|EPERM|permission denied|operation not permitted')
    $osDenied = ($nPriv.Exit -ne 0) -and ($nPriv.Stdout.Length -eq 0) -and ($nPriv.Stdout -notmatch $markerPrivate) -and $nErrOk -and (-not $nPriv.TimedOut)
    $evs = @(Wait-FgEvents -Filter @{ rule_id = $r3Id; decision = 1; process = 'node' } -Predicate (New-EventPredicate -ProcId $nPriv.Pid -Path $privatePath -MaskBit 1) -TimeoutMs 4000)
    $e = if ($evs.Count -gt 0) { $evs[0] } else { $null }
    $evOk = ($null -ne $e) -and ([int]$e.reason -eq 1) -and ([int]$e.rule_id -eq $r3Id) -and ([int]$e.decision -eq 1) -and (([string]$e.process) -ieq $nodeExe) -and (Test-UserAttributed $e)
    Add-Result 'r3-outsider-node-private-denied' ($osDenied -and $evOk) ("exit=$($nPriv.Exit) stdout_len=$($nPriv.Stdout.Length) stderr=<$nErr> event_ok=$evOk " + (Format-Event $e))

    # ======================================================================
    Section 'Shared control (no rule)'
    $sharedDenied = @()
    foreach ($rid in @($r1Id, $r2Id, $r3Id, $r4Id)) {
        $sharedDenied += @(Get-FgEvents -Filter @{ rule_id = $rid; decision = 1; path = 'Shared' })
    }
    $sharedDenied = @($sharedDenied | Where-Object { $null -ne $_ -and (([string]$_.path).ToLowerInvariant().Contains('shared')) })
    Add-Result 'shared-no-deny-events-on-scenario-rules' ($sharedDenied.Count -eq 0) ("deny_events_on_Shared=$($sharedDenied.Count) probe_ok=$($script:ProbeMap['shared-read'].ok) content=<" + ([string]$script:ProbeMap['shared-read'].content) + ">")

    # ======================================================================
    Section 'R4 (extra): NodeApp protected, mode 2, only node.exe listed'

    $nodeOwn = Invoke-Proc -Exe $nodeExe -Arguments ('"' + (Join-Path $nodeAppDir 'read-own.js') + '"') -WorkingDirectory $root -TimeoutMs 30000
    $nodeOwnOk = ($nodeOwn.Exit -eq 0) -and ($nodeOwn.Stdout -match $markerNodeOwn) -and ($nodeOwn.Stderr.Trim() -eq '')
    $evs = @(Wait-FgEvents -Filter @{ rule_id = $r4Id; decision = 0; process = 'node' } -Predicate (New-EventPredicate -ProcId $nodeOwn.Pid -Path $nodeOwnPath -MaskBit 1) -TimeoutMs 4000)
    $e = if ($evs.Count -gt 0) { $evs[0] } else { $null }
    $evOk = ($null -ne $e) -and ([int]$e.reason -eq 0) -and ([int]$e.rule_id -eq $r4Id) -and ([int]$e.decision -eq 0) -and (([string]$e.process) -ieq $nodeExe) -and (Test-UserAttributed $e)
    Add-Result 'r4-node-own-file-read-allowed' ($nodeOwnOk -and $evOk) ("exit=$($nodeOwn.Exit) marker_received=$($nodeOwn.Stdout -match $markerNodeOwn) stdout=<" + $nodeOwn.Stdout.Trim() + "> event_ok=$evOk " + (Format-Event $e))

    $pyNodeDenied = Invoke-Proc -Exe $pyExe -Arguments ('"' + $script:ScriptPyReadPath + '" "' + $nodeOwnPath + '"') -WorkingDirectory $root -TimeoutMs 30000
    $pyErr = $pyNodeDenied.Stderr.Trim()
    $osDenied = ($pyNodeDenied.Exit -ne 0) -and ($pyNodeDenied.Stdout.Length -eq 0) -and ($pyNodeDenied.Stdout -notmatch $markerNodeOwn) -and ($pyErr -match 'PermissionError') -and (-not $pyNodeDenied.TimedOut)
    $evs = @(Wait-FgEvents -Filter @{ rule_id = $r4Id; decision = 1; process = 'python' } -Predicate (New-EventPredicate -ProcId $pyNodeDenied.Pid -Path $nodeOwnPath -MaskBit 1) -TimeoutMs 4000)
    $e = if ($evs.Count -gt 0) { $evs[0] } else { $null }
    $evOk = ($null -ne $e) -and ([int]$e.reason -eq 2) -and ([int]$e.rule_id -eq $r4Id) -and ([int]$e.decision -eq 1) -and (([string]$e.process) -ieq $pyExe) -and (Test-UserAttributed $e)
    Add-Result 'r4-python-denied-on-node-own-file' ($osDenied -and $evOk) ("exit=$($pyNodeDenied.Exit) stdout_len=$($pyNodeDenied.Stdout.Length) stderr=<$pyErr> event_ok=$evOk " + (Format-Event $e))

    # ======================================================================
    Section 'Event attribution audit (R1/R2/R3/R4 events created by this run)'
    $auditIds = @($r1Id, $r2Id, $r3Id, $r4Id)
    $allAudit = @()
    foreach ($rid in $auditIds) {
        $allAudit += @(Get-FgEvents -Filter @{ rule_id = $rid })
    }
    $allAudit = @($allAudit | Where-Object { $null -ne $_ })
    $badUser = @($allAudit | Where-Object { -not (Test-UserAttributed $_) })
    Add-Result 'audit-all-events-have-acting-user' (($allAudit.Count -gt 0) -and ($badUser.Count -eq 0)) `
        ("events=$($allAudit.Count) expected_user=$expectedUser bad=$($badUser.Count) distinct_users=[{0}] distinct_sids=[{1}]" -f ((@($allAudit | ForEach-Object { [string]$_.user_name }) | Sort-Object -Unique) -join ', '), ((@($allAudit | ForEach-Object { [string]$_.user_sid }) | Sort-Object -Unique) -join ', '))
    if ($badUser.Count -gt 0) {
        foreach ($b in @($badUser | Select-Object -First 5)) { Write-Line ("  unattributed> " + (Format-Event $b)) }
    }

    $probeAudit = @($allAudit | Where-Object { $_.pid -eq $probe.Pid })
    $badProbeUser = @($probeAudit | Where-Object { -not (Test-UserAttributed $_) })
    Add-Result 'audit-probe-run-events-have-acting-user' (($probeAudit.Count -gt 0) -and ($badProbeUser.Count -eq 0)) `
        ("probe_pid=$($probe.Pid) events=$($probeAudit.Count) bad=$($badProbeUser.Count) rules=[{0}]" -f ((@($probeAudit | ForEach-Object { [int]$_.rule_id }) | Sort-Object -Unique) -join ', '))

    Write-Line 'sample events per (rule, decision):'
    $sampleKeys = New-Object System.Collections.ArrayList
    foreach ($ev in $allAudit) {
        $k = ("{0}|{1}" -f [int]$ev.rule_id, [int]$ev.decision)
        if (-not $sampleKeys.Contains($k)) { [void]$sampleKeys.Add($k) }
    }
    $sampleCounts = @()
    foreach ($k in @($sampleKeys | Sort-Object)) {
        $parts = $k -split '\|'
        $rid = [int]$parts[0]; $dec = [int]$parts[1]
        $grp = @($allAudit | Where-Object { ([int]$_.rule_id -eq $rid) -and ([int]$_.decision -eq $dec) })
        $sample = $grp | Sort-Object id | Select-Object -First 1
        $rname = switch ($rid) { $r1Id { 'R1' } $r2Id { 'R2' } $r3Id { 'R3' } $r4Id { 'R4' } default { '?' } }
        Write-Line ("  sample {0}/{1}: count={2} {3}" -f $rname, $(if ($dec -eq 0) { 'ALLOW' } else { 'DENY' }), $grp.Count, (Format-Event $sample))
        $sampleCounts += ("{0}/{1}={2}" -f $rname, $(if ($dec -eq 0) { 'ALLOW' } else { 'DENY' }), $grp.Count)
    }
    $need = @(
        ("{0}|0" -f $r1Id), ("{0}|1" -f $r1Id),
        ("{0}|0" -f $r2Id), ("{0}|1" -f $r2Id),
        ("{0}|1" -f $r3Id),
        ("{0}|0" -f $r4Id), ("{0}|1" -f $r4Id)
    )
    $missing = @($need | Where-Object { -not $sampleKeys.Contains($_) })
    Add-Result 'audit-rule-decision-combinations-present' ($missing.Count -eq 0) ("present=[" + ($sampleCounts -join ', ') + "] missing=[" + ($missing -join ',') + "]")

    # fixture integrity check while rules are still active (only paths this process may read)
    $sharedAfter = @(Get-DirSnapshot $sharedDir)
    $secretUnchanged = ((Get-FileSha256 $secretPath) -eq $hashSecret)
    $deepUnchanged = ((Get-FileSha256 $deepPath) -eq $hashDeep)
    $privateStillExists = Test-Path -LiteralPath $privatePath
    $fixtureIntact = ((@($sharedBefore) -join ';') -eq (@($sharedAfter) -join ';')) -and $secretUnchanged -and $deepUnchanged -and $privateStillExists -and (Test-Path -LiteralPath $ownDataPath)
    Add-Result 'fixture-integrity-after-all-tests' $fixtureIntact ("shared_unchanged=$((@($sharedBefore) -join ';') -eq (@($sharedAfter) -join ';')) secret_sha=$secretUnchanged deep_sha=$deepUnchanged private_exists=$privateStillExists own_data_exists=$(Test-Path -LiteralPath $ownDataPath) (full App/Private/Vault snapshot after rule removal in cleanup)")

} catch {
    Add-Result 'scenario-unhandled-exception' $false ($_.Exception.Message + ' | ' + (($_.ScriptStackTrace -replace "`r?`n", ' | ')))
} finally {
    Section 'Cleanup'
    # stop any child processes we launched that are still alive
    $aliveBefore = @()
    foreach ($pidVal in @($script:TrackedPids)) {
        $procObj = Get-Process -Id $pidVal -ErrorAction SilentlyContinue
        if ($null -ne $procObj) {
            $aliveBefore += $pidVal
            try { Stop-Process -Id $pidVal -Force -ErrorAction SilentlyContinue } catch {}
        }
    }
    Start-Sleep -Milliseconds 200
    $aliveAfter = @()
    foreach ($pidVal in @($script:TrackedPids)) {
        if ($null -ne (Get-Process -Id $pidVal -ErrorAction SilentlyContinue)) { $aliveAfter += $pidVal }
    }
    Add-Result 'cleanup-no-leftover-child-processes' ($aliveAfter.Count -eq 0) ("tracked=$($script:TrackedPids.Count) still_alive_before_stop=[$($aliveBefore -join ',')] alive_after=[$($aliveAfter -join ',')]")

    # delete only the rules this run created
    $delErrors = @()
    foreach ($rid in @($script:CreatedRuleIds)) {
        try { Remove-FgRule -Id ([int]$rid) } catch { $delErrors += ("id={0}: {1}" -f $rid, $_.Exception.Message) }
    }
    Start-Sleep -Milliseconds 250
    $rulesLeft = @()
    try {
        $rulesAfter = @(Invoke-Fg -Method 'list_rules')
        foreach ($rid in @($script:CreatedRuleIds)) {
            $found = @($rulesAfter | Where-Object { $null -ne $_ -and ([int]$_.id -eq [int]$rid) })
            if ($found.Count -gt 0) { $rulesLeft += $rid }
        }
    } catch { $delErrors += $_.Exception.Message }
    Add-Result 'cleanup-scenario-rules-deleted' (($delErrors.Count -eq 0) -and ($rulesLeft.Count -eq 0)) ("deleted_ids=[$($script:CreatedRuleIds -join ',')] still_present=[$($rulesLeft -join ',')] errors=[$($delErrors -join '; ')]")

    try {
        $ovEnd = Invoke-Fg -Method 'get_overview'
        Add-Result 'cleanup-driver-still-connected-abi2' (($ovEnd.driver.connected -eq $true) -and ([int]$ovEnd.driver.abi_version -eq 2)) ("connected=$($ovEnd.driver.connected) abi_version=$($ovEnd.driver.abi_version) dropped_events=$($ovEnd.driver.dropped_events)")
    } catch {
        Add-Result 'cleanup-driver-still-connected-abi2' $false $_.Exception.Message
    }

    # full fixture snapshot comparison now that the scenario rules are gone
    try {
        $appAfterAll = @(Get-DirSnapshot $appDir)
        $vaultAfterAll = @(Get-DirSnapshot $vaultDir)
        $privateAfterAll = @(Get-DirSnapshot $privateDir)
        $sharedAfterAll = @(Get-DirSnapshot $sharedDir)
        $nodeAfterAll = @(Get-DirSnapshot $nodeAppDir)
        $sApp = ((@($appBefore) -join ';') -eq (@($appAfterAll) -join ';'))
        $sVault = ((@($vaultBefore) -join ';') -eq (@($vaultAfterAll) -join ';'))
        $sPrivate = ((@($privateBefore) -join ';') -eq (@($privateAfterAll) -join ';'))
        $sShared = ((@($sharedBefore) -join ';') -eq (@($sharedAfterAll) -join ';'))
        $sNode = ((@($nodeAppBefore) -join ';') -eq (@($nodeAfterAll) -join ';'))
        $allIntact = $sApp -and $sVault -and $sPrivate -and $sShared -and $sNode -and ($appBefore.Count -gt 0)
        Add-Result 'cleanup-fixture-unchanged-after-rules-deleted' $allIntact ("App=$sApp Vault=$sVault Private=$sPrivate Shared=$sShared NodeApp=$sNode app_files=[{0}] vault_files=[{1}] private_files=[{2}]" -f (@($appAfterAll) -join ', '), (@($vaultAfterAll) -join ', '), (@($privateAfterAll) -join ', '))
        if (-not $sApp -and $ownDataPath -and $null -ne $ownDataBytes -and (Test-Path -LiteralPath $appDir)) {
            # restore fixture if a defect let an outsider modify it, so the next run starts clean
            try { [IO.File]::WriteAllBytes($ownDataPath, $ownDataBytes); Write-Line 'cleanup restored App\own-data.json from saved bytes' } catch {}
        }
    } catch {
        Add-Result 'cleanup-fixture-unchanged-after-rules-deleted' $false $_.Exception.Message
    }

    try { if (Test-Path -LiteralPath $script:TempDir) { Remove-Item -LiteralPath $script:TempDir -Recurse -Force } } catch {}

    $results = @($script:Results)
    $passed = @($results | Where-Object { $_.pass }).Count
    $failed = @($results | Where-Object { -not $_.pass }).Count
    $total = $results.Count
    Write-Line ''
    Write-Line ("TOTAL {0} PASS {1} FAIL {2}" -f $total, $passed, $failed)
    if ($failed -gt 0) {
        Write-Line 'failed tests:'
        foreach ($f in @($results | Where-Object { -not $_.pass })) { Write-Line ("  FAIL " + $f.test + " :: " + $f.details) }
    }
    $exitCode = if ($failed -gt 0 -or $total -eq 0) { 1 } else { 0 }
}
exit $exitCode
