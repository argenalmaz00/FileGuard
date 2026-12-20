# FileGuard: checks executed from a NON-elevated PowerShell.
#
# Verifies that an unprivileged user:
#   * can use the read-only part of the control channel (monitoring UI),
#   * cannot change rules / settings / whitelist a program (allow_process),
#     blacklist it, or change protection (admin token required),
#   * cannot acknowledge arbitrary events or pre-approve paths as an
#     "ask user" reply: only active pending confirmations of an ask-mode
#     rule can be answered (the GUI allows that for ordinary users),
#   * cannot stop the driver, unload it, stop the service or kill it,
#   * cannot read or modify the service database, log or data directory ACL.
#
# Usage (from a regular, non-elevated console):
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests\nonadmin-checks.ps1
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\FgTestLib.ps1"

$logFile = Join-Path $PSScriptRoot 'nonadmin-last-run.log'
$jsonFile = Join-Path $PSScriptRoot 'nonadmin-last-run.json'
$script:LogLines = New-Object System.Collections.ArrayList

function Write-Line([string]$Text) {
    [void]$script:LogLines.Add($Text)
    Write-Host $Text
    [System.IO.File]::WriteAllText($logFile, ($script:LogLines -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
}
function Section([string]$Title) { Write-Line ''; Write-Line ("=== " + $Title + " ===") }
function Add-Result {
    param([string]$Name, [bool]$Pass, [string]$Details = '')
    [void]$script:FgResults.Add([pscustomobject]@{ test = $Name; pass = $Pass; details = $Details })
    Write-Line ("[{0}] {1}{2}" -f $(if ($Pass) { 'PASS' } else { 'FAIL' }), $Name, $(if ($Details) { " :: $Details" } else { '' }))
}
function Assert-True { param([string]$Name, $Condition, [string]$Details = '') Add-Result $Name ([bool]$Condition) $Details }

$exitCode = 0
try {
    if (Test-IsElevated) {
        Add-Result 'скрипт запущен без прав администратора' $false 'запустите из обычной (неповышенной) консоли'
    } else {
        Add-Result 'скрипт запущен без прав администратора' $true ("user=" + [Security.Principal.WindowsIdentity]::GetCurrent().Name)
    }

    # ------------------------------------------------------------- read-only
    Section '1. Чтение состояния через IPC без прав администратора'
    $ping = Invoke-Fg -Method 'ping'
    Assert-True 'ping: доступен' ($ping.pong -eq $true) ("version=$($ping.version)")
    $ov = Invoke-Fg -Method 'get_overview'
    Assert-True 'get_overview: доступен' ($ov.driver.connected -eq $true -and $ov.total_rules -ge 0) ("connected=$($ov.driver.connected) rules=$($ov.total_rules)")
    $info = Invoke-Fg -Method 'get_service_info'
    Assert-True 'get_service_info: доступен' ($info.version -and $info.db_path) ("db=$($info.db_path)")
    $rulesResp = Invoke-FgRpc -Method 'list_rules'
    Assert-True 'list_rules: доступен' ($rulesResp.ok -eq $true)
    $events = Invoke-Fg -Method 'list_events' -Params @{ limit = 5 }
    Assert-True 'list_events: доступен' ($null -ne $events.events -and $events.total -ge 0) ("total=$($events.total)")
    $stats = Invoke-Fg -Method 'get_stats' -Params @{}
    Assert-True 'get_stats: доступен' ($stats.total -eq ($stats.allowed + $stats.blocked)) ("total=$($stats.total)")
    $audit = Invoke-Fg -Method 'list_audit' -Params @{ limit = 5 }
    Assert-True 'list_audit: доступен' ($null -ne $audit)
    $settings = Invoke-Fg -Method 'get_settings'
    Assert-True 'get_settings: доступен' ($null -ne $settings.retention_days)
    $pendResp = Invoke-FgRpc -Method 'get_pending_confirmations'
    Assert-True 'get_pending_confirmations: доступен' ($pendResp.ok -eq $true)

    # ------------------------------------------------------------- mutations
    Section '2. Изменяющие методы IPC отклоняются для непривилегированного пользователя'
    $mutations = @(
        @{ name = 'add_rule'; params = @{ name = 'hack'; mode = 1; access_mask = 127; recursive = $true; enabled = $true; paths = @(@{ path = 'C:\FGTest\Public'; kind = 'folder' }); processes = @() } },
        @{ name = 'update_rule'; params = @{ id = 1; name = 'hack'; mode = 1; access_mask = 127; recursive = $true; enabled = $true; paths = @(@{ path = 'C:\FGTest\Public'; kind = 'folder' }); processes = @() } },
        @{ name = 'delete_rule'; params = @{ id = 1 } },
        @{ name = 'set_rule_enabled'; params = @{ id = 1; enabled = $false } },
        @{ name = 'allow_process'; params = @{ rule_id = 1; process = 'cmd.exe' } },
        @{ name = 'blacklist_process'; params = @{ rule_id = 1; process = 'cmd.exe' } },
        @{ name = 'set_protection_enabled'; params = @{ enabled = $false } },
        @{ name = 'update_settings'; params = @{ protection_enabled = $false; retention_days = 1 } }
    )
    foreach ($m in $mutations) {
        $resp = Invoke-FgRpc -Method $m.name -Params $m.params
        $rejected = ($resp.ok -eq $false) -and ($resp.error -match 'администратор')
        Add-Result ("$($m.name): отклонён с требованием прав администратора") $rejected ("ok=$($resp.ok) error=$($resp.error)")
    }

    # "Ask user" replies are the only mutations an ordinary user may send,
    # and only for an active pending confirmation (checked by the service).
    $r = Invoke-FgRpc -Method 'ack_confirmation' -Params @{ id = 999999999 }
    Assert-True 'ack_confirmation несуществующего запроса: отклонён' (($r.ok -eq $false) -and ($r.error -match 'не найден')) ("ok=$($r.ok) error=$($r.error)")
    $r2 = Invoke-FgRpc -Method 'allow_paths' -Params @{ rule_id = 999999; process = 'C:\Windows\System32\cmd.exe'; paths = @('C:\FGTest\Public'); ack_ids = @() }
    Assert-True 'allow_paths без правила/подтверждения: отклонён' (($r2.ok -eq $false) -and ($r2.error -match 'не найдено|администратор|подтвержден')) ("ok=$($r2.ok) error=$($r2.error)")
    $r3 = Invoke-FgRpc -Method 'allow_paths' -Params @{ rule_id = 1; process = 'C:\Windows\System32\cmd.exe'; paths = @('C:\FGTest\Public'); ack_ids = @() }
    Assert-True 'allow_paths без ожидающего подтверждения: отклонён' ($r3.ok -eq $false) ("ok=$($r3.ok) error=$($r3.error)")

    $ov2 = Invoke-Fg -Method 'get_overview'
    Assert-True 'состояние защиты не изменилось после попыток изменения' ($ov2.total_rules -eq $ov.total_rules -and $ov2.protection_enabled -eq $ov.protection_enabled -and $ov2.driver.connected -eq $true) ("rules=$($ov2.total_rules) protection=$($ov2.protection_enabled)")

    # ------------------------------------------------------------- driver/service
    Section '3. Остановка драйвера и службы без прав администратора'
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        & sc.exe stop FileGuardFilter 2>&1 | Out-Null
        $stopCode = $LASTEXITCODE
        & fltmc.exe unload FileGuardFilter 2>&1 | Out-Null
        $unloadCode = $LASTEXITCODE
        & sc.exe delete FileGuardFilter 2>&1 | Out-Null
        $deleteCode = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    Assert-True 'sc stop FileGuardFilter: отказ (код 5)' ($stopCode -ne 0) ("exit=$stopCode")
    Assert-True 'fltmc unload FileGuardFilter: отказ' ($unloadCode -ne 0) ("exit=$unloadCode")
    Assert-True 'sc delete FileGuardFilter: отказ' ($deleteCode -ne 0) ("exit=$deleteCode")
    $drv = Get-Service FileGuardFilter -ErrorAction SilentlyContinue
    Assert-True 'драйвер FileGuardFilter продолжает работать' ($drv -and $drv.Status -eq 'Running') ("status=$($drv.Status)")

    $svcProc = Get-Process fileguard-service -ErrorAction SilentlyContinue | Select-Object -First 1
    Assert-True 'процесс службы fileguard-service запущен' ($null -ne $svcProc) ("pid=$($svcProc.Id)")
    $killOk = $true; $killErr = ''
    try { Stop-Process -Id $svcProc.Id -Force -ErrorAction Stop } catch { $killOk = $false; $killErr = ($_.Exception.Message -split "`n")[0].Trim() }
    Assert-True 'Stop-Process fileguard-service: отказ' (-not $killOk) ("err=$killErr")
    Start-Sleep -Milliseconds 300
    $svcStill = Get-Process -Id $svcProc.Id -ErrorAction SilentlyContinue
    Assert-True 'процесс службы не завершён' ($null -ne $svcStill) ("pid=$($svcProc.Id)")

    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        & taskkill.exe /F /PID $svcProc.Id 2>&1 | Out-Null
        $tkCode = $LASTEXITCODE
        & sc.exe stop FileGuardService 2>&1 | Out-Null
        $svcStopCode = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    Assert-True 'taskkill /F процесса службы: отказ' ($tkCode -ne 0) ("exit=$tkCode")
    $installed = Get-Service FileGuardService -ErrorAction SilentlyContinue
    if ($installed) {
        Assert-True 'sc stop FileGuardService: отказ' ($svcStopCode -ne 0 -and (Get-Service FileGuardService).Status -eq 'Running') ("exit=$svcStopCode status=$((Get-Service FileGuardService).Status)")
    } else {
        Write-Line '[SKIP] служба FileGuardService ещё не установлена (консольный запуск) — проверка sc stop пропущена'
    }
    $ov3 = Invoke-Fg -Method 'get_overview'
    Assert-True 'защита работает после попыток остановки' ($ov3.driver.connected -eq $true -and $ov3.driver.enabled -eq $true)

    # ------------------------------------------------------------- data files
    Section '4. Хранилище конфигурации и журнал защищены ACL'
    $dataDir = 'C:\ProgramData\FileGuard'
    $deniedRead = $false; $err = ''
    try { $fs = [System.IO.File]::Open("$dataDir\fileguard.db", 'Open', 'Read', 'ReadWrite'); $fs.Close() } catch { $deniedRead = $true; $err = ($_.Exception.Message -split "`n")[0].Trim() }
    Assert-True 'fileguard.db: чтение без прав администратора запрещено' $deniedRead ("err=$err")
    $deniedWrite = $false
    try { $fs = [System.IO.File]::Open("$dataDir\fileguard.db", 'Open', 'ReadWrite', 'None'); $fs.Close() } catch { $deniedWrite = $true }
    Assert-True 'fileguard.db: запись без прав администратора запрещена' $deniedWrite
    $deniedLog = $false
    try { $fs = [System.IO.File]::Open("$dataDir\service.log", 'Open', 'Read', 'ReadWrite'); $fs.Close() } catch { $deniedLog = $true }
    Assert-True 'service.log: чтение без прав администратора запрещено' $deniedLog
    $deniedNew = $false
    try { [System.IO.File]::WriteAllText("$dataDir\evil.txt", 'x') } catch { $deniedNew = $true }
    Assert-True 'создание файла в каталоге данных запрещено' $deniedNew
    $deniedList = $false
    try { $null = [System.IO.Directory]::GetFiles($dataDir) } catch { $deniedList = $true }
    Assert-True 'листинг каталога данных запрещён' $deniedList
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        & icacls.exe "$dataDir\fileguard.db" /grant '*S-1-1-0:(F)' 2>&1 | Out-Null
        $icaclsCode = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    Assert-True 'icacls: изменение ACL базы без прав администратора запрещено' ($icaclsCode -ne 0) ("exit=$icaclsCode")
    try {
        $acl = Get-Acl "$dataDir\fileguard.db"
        $bad = @($acl.Access | Where-Object { $_.IdentityReference -notmatch '^(BUILTIN\\)?(Administrators|Администраторы)$|^NT AUTHORITY\\SYSTEM$|^СИСТЕМА$|^NT AUTHORITY\\SYSTEM$' -or $_.IsInherited })
        Assert-True 'ACL базы: только SYSTEM и Администраторы, наследование отключено' ($acl.AreAccessRulesProtected -and $bad.Count -eq 0) ("protected=$($acl.AreAccessRulesProtected) rules=$(@($acl.Access | ForEach-Object { "$($_.IdentityReference):$($_.FileSystemRights):$($_.AccessControlType):inh=$($_.IsInherited)" }) -join '; ')")
    } catch {
        Write-Line ("[INFO] Get-Acl без прав администратора: " + $_.Exception.Message.Split([char]10)[0])
    }
} catch {
    Add-Result ('ИСКЛЮЧЕНИЕ: ' + $_.Exception.Message) $false ($_.ScriptStackTrace -replace "`r?`n", ' | ')
} finally {
    $results = @($script:FgResults)
    $passed = @($results | Where-Object { $_.pass }).Count
    $failed = @($results | Where-Object { -not $_.pass }).Count
    Write-Line ''
    Write-Line ("ИТОГО: пройдено $passed, провалено $failed, всего $($results.Count)")
    [System.IO.File]::WriteAllText($jsonFile, ($results | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
    $exitCode = if ($failed -gt 0 -or $results.Count -eq 0) { 1 } else { 0 }
}
exit $exitCode
