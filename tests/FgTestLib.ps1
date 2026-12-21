# FileGuard test library: named-pipe RPC client and assertion helpers.
# Dot-source from test scripts:  . "$PSScriptRoot\FgTestLib.ps1"

$script:FgPipeName = 'FileGuardControl'

function Invoke-FgRpc {
    param(
        [Parameter(Mandatory = $true)][string]$Method,
        $Params = @{}
    )
    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', $script:FgPipeName, [System.IO.Pipes.PipeDirection]::InOut)
    try {
        $pipe.Connect(4000)
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        $w = New-Object System.IO.StreamWriter($pipe, $utf8)
        $w.AutoFlush = $true
        $r = New-Object System.IO.StreamReader($pipe, [System.Text.Encoding]::UTF8)
        $req = @{ id = 1; method = $Method; params = $Params }
        $w.WriteLine(($req | ConvertTo-Json -Depth 20 -Compress))
        $line = $r.ReadLine()
        if (-not $line) { throw "Служба закрыла канал без ответа на метод $Method" }
        return ($line | ConvertFrom-Json)
    } finally {
        $pipe.Dispose()
    }
}

# Returns ->result on success, throws on error response.
function Invoke-Fg {
    param([Parameter(Mandatory = $true)][string]$Method, $Params = @{})
    $resp = Invoke-FgRpc -Method $Method -Params $Params
    if (-not $resp.ok) { throw "RPC $Method failed: $($resp.error)" }
    return $resp.result
}

function Test-IsElevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Wait-FgDriver {
    param([int]$TimeoutSec = 10, [switch]$RequireConnected)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $resp = Invoke-FgRpc -Method 'get_overview'
        if ($resp.ok -and $resp.result.driver.connected) { return $resp.result }
        Start-Sleep -Milliseconds 150
    }
    if ($RequireConnected) { throw 'Драйвер FileGuardFilter не подключён к службе' }
    return $null
}

function Clear-FgRules {
    $rules = Invoke-Fg -Method 'list_rules'
    foreach ($r in @($rules)) {
        if ($null -ne $r -and $r.id) { Invoke-Fg -Method 'delete_rule' -Params @{ id = [int]$r.id } | Out-Null }
    }
    # wait until the driver reflects the removal
    $deadline = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $deadline) {
        $ov = Invoke-Fg -Method 'get_overview'
        if ($ov.driver.rule_count -eq 0 -and $ov.total_rules -eq 0) { return }
        Start-Sleep -Milliseconds 100
    }
}

function Add-FgRule {
    param(
        [string]$Name,
        [int]$Mode,
        [int]$AccessMask = 127,
        [switch]$NoRecursive,
        [string[]]$Paths,
        [string]$Kind = 'folder',
        [string[]]$Processes = @(),
        [string[]]$ProcessesDeny = @(),
        [object[]]$Exceptions = @(),
        [switch]$Disabled
    )
    $pathObjs = @()
    foreach ($p in $Paths) {
        $pathObjs += @{ path = $p; kind = $(if ($p -match '^[A-Za-z]:\\$') { 'disk' } else { $Kind }) }
    }
    $rule = @{
        name           = $Name
        mode           = $Mode
        access_mask    = $AccessMask
        recursive      = (-not $NoRecursive)
        enabled        = (-not $Disabled)
        paths          = $pathObjs
        processes      = @($Processes)
        processes_deny = @($ProcessesDeny)
        exceptions     = @($Exceptions)
    }
    $stored = Invoke-Fg -Method 'add_rule' -Params $rule
    # let the worker apply it in the driver (push is synchronous in add_rule)
    return $stored
}

function Remove-FgRule {
    param([int]$Id)
    Invoke-Fg -Method 'delete_rule' -Params @{ id = $Id } | Out-Null
}

# Runs a scriptblock and returns @{ Ok = $true/$false; Value; Error; HResult }.
function Invoke-Captured {
    param([Parameter(Mandatory = $true)][scriptblock]$Block)
    try {
        $v = & $Block
        return @{ Ok = $true; Value = $v; Error = ''; HResult = 0 }
    } catch {
        $e = $_.Exception
        $inner = $e.InnerException
        $hr = if ($inner) { $inner.HResult } else { $e.HResult }
        return @{ Ok = $false; Value = $null; Error = ($e.Message -split "`n")[0].Trim(); HResult = $hr }
    }
}

function Test-Denied {
    param([Parameter(Mandatory = $true)][scriptblock]$Block, [string]$Because = '')
    $r = Invoke-Captured $Block
    return (-not $r.Ok)
}

$script:FgResults = New-Object System.Collections.ArrayList

function Add-Result {
    param([string]$Name, [bool]$Pass, [string]$Details = '')
    [void]$script:FgResults.Add([pscustomobject]@{ test = $Name; pass = $Pass; details = $Details })
    $tag = if ($Pass) { 'PASS' } else { 'FAIL' }
    Write-Host ("[{0}] {1}{2}" -f $tag, $Name, $(if ($Details) { " :: $Details" } else { '' }))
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
