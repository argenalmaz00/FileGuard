# FileGuard scenario report: "ask user" / "block important zone" / "allow program's own zone"

- **Date of verified run:** 2026-12-20 15:02:43 (final clean run; see `tests/scenarios/ask-scenario-run.log`)
- **Script:** `tests/scenarios/ask-scenario.ps1` (self-elevating, ASCII-only, idempotent, cleans its own rules/share/processes in `finally`)
- **Environment:** driver `FileGuardFilter` connected, ABI v2, protection enabled, Windows 11 Pro (26H2), shell elevated as `KOMPUTER\user`; real minifilter, real OS calls, no mocks.
- **Result of final run:** `TOTAL 60 PASS 60 FAIL 0` (exit code 0)
- **Fixtures:** `C:\FGTest\AskScenario\` (`Important\tokens.txt`, `Important\sub\keys.txt`, `Downloads\dump.log`, `Downloads\logs\app.log`, `Own\own.txt`, `TempAsk\t.txt`, `tools\client.py`, `chrome-profile\`), SMB share `FGASK` -> `Downloads`.
- **Programs:** Chrome `C:\Program Files\Google\Chrome\Application\chrome.exe` (headless), Python `C:\Program Files\Python315\python.exe`, Node `C:\Program Files\nodejs\node.exe`.
- **Test rules created and removed in this run:** R1 `#136` (Important, mode 1), R2 `#137` (Downloads, mode 4), R3 `#138` (Own, mode 2), R4 `#139` (TempAsk, mode 4, deleted during test).

## 1. Summary table

| # | Test | Assertions | Result | Key evidence |
|---|---|---|---|---|
| 0 | Preflight + fixture setup | 4 | PASS | driver connected=True, abi_version=2, protection_enabled=True; fixture files + SMB share `FGASK` created |
| 1 | **R1 "Important" immediate block (mode 1, deny all)** | 11 | PASS | Python `PermissionError: [Errno 13] Permission denied` (tokens.txt and sub\keys.txt); PowerShell `Отказано в доступе по пути ...` HR=0x80070005; Chrome control read returns `ASK-OWN-ALLOWED-7C2E8A42`, Chrome on tokens.txt gets `net::ERR_ACCESS_DENIED`, 0 output bytes, journal event `#9144` `decision=1 reason=1 flags=0 process=chrome.exe`; no pending confirmation for R1 |
| 2 | **R2 "Downloads" ask mode (mode 4) + confirmation workflow** | 26 | PASS | Event `#9145` denied ASK+NEEDS_CONFIRMATION pending -> `ack_confirmation` acknowledged=true, `acknowledged=1`, removed from pending, retry still denied with new event `#9146` -> `allow_process` adds `C:\Program Files\Python315\python.exe`, acks `#9146`, retry returns marker `ASK-DUMP-LOG-5A8E6C19` with allow event `#9149 decision=0 reason=0`; node listed -> succeeds, allow event `#9152`, zero confirmation/denied events; non-listed PowerShell denied ASK event `#9153` pending -> acked; clearing processes via `update_rule` -> denied ASK event `#9154` pending -> acked |
| 3 | **R3 "Own" folder (mode 2, allow only listed)** | 8 | PASS | Listed python reads `Own\own.txt` -> marker `ASK-OWN-ALLOWED-7C2E8A42`, event `#9157 decision=0 reason=0`; PowerShell denied `reason=2 (NOT_LISTED)` event `#9158`; node denied `Error: EPERM` event `#9159 reason=2`; no pending |
| 4 | **R4 rule deletion removes pending confirmations** | 6 | PASS | Node denied ASK event `#9160` pending -> `delete_rule` `deleted=true`, event disappears from pending, retry returns `ASK-TEMP-ASK-6E2B9D10`, no new events attributed to R4 |
| 5 | **R5 SMB/UNC observation (informational)** | 4 | PASS (no leak) | `cmd /c type \\localhost\FGASK\dump.log` exit 1 `Устройство не готово.`; `[IO.File]::ReadAllBytes` throws same; 48 denied events `#9161..#9208` `reason=4 flags=1 process='' pid=4 user='NT AUTHORITY\СИСТЕМА' sid='S-1-5-18' path='C:\FGTest\AskScenario\Downloads' access_mask=64 op=1`; 48 pending created, 48 acked, 0 content bytes |
| 6 | Cleanup | 1 | PASS | rules `#136..#139` deleted, pending_left=0, share removed, no leftover chrome/python/node, no scenario processes left |

**Total: 60 assertions, 60 PASS, 0 FAIL.**

## 2. Detailed evidence

### R1 — "Important" immediate block (rule `#136`, mode 1, recursive, mask 127, paths `C:\FGTest\AskScenario\Important`)

- Python client (`python.exe tools\client.py Important\tokens.txt`), exit 0 with machine-readable JSON:
  `{"ok": false, "error": "PermissionError: [Errno 13] Permission denied: 'C:\\\\FGTest\\\\AskScenario\\\\Important\\\\tokens.txt'"}`
  Journal event: `id=9141 rule_id=136 rule_name='AskScenario-R1-Important' decision=1 reason=1 flags=0 ack=0 process='C:\Program Files\Python315\python.exe' path='C:\FGTest\AskScenario\Important\tokens.txt' access_mask=1 op=1 pid=11460 user='KOMPUTER\user' sid='S-1-5-21-2727928648-2048554530-527058577-1001'`
- Recursive subfolder `Important\sub\keys.txt` also denied by Python (`PermissionError`), event `#9142` `decision=1 reason=1 flags=0 path='C:\FGTest\AskScenario\Important\sub\keys.txt'`.
- PowerShell `Get-Content` direct read denied: `ok=False error='Отказано в доступе по пути "C:\FGTest\AskScenario\Important\tokens.txt".' HR=0x80070005`; event `#9143 decision=1 reason=1 flags=0 process='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' pid=12180 user='KOMPUTER\user' sid='S-1-5-21-2727928648-2048554530-527058577-1001'`.
- No pending confirmation: `pending_for_R1=0 confirmation_events_for_R1=0 pending_total_global=0`; all R1 events have `flags=0` (NEEDS_CONFIRMATION bit clear).
- Real Chrome headless (`--headless=new --disable-gpu --no-first-run --do-not-de-elevate --user-data-dir=C:\FGTest\AskScenario\chrome-profile --dump-dom <url>`):
  - Control read `file:///C:/FGTest/AskScenario/Own/own.txt` (unprotected at this point): `completed=True exit=0 out_len=177 has_marker=True` (DOM contains `ASK-OWN-ALLOWED-7C2E8A42`).
  - Protected `file:///C:/FGTest/AskScenario/Important/tokens.txt`: `completed=True exit=0 out_len=0 has_marker=False dom=''`; Chrome stderr: `[11840:4648:1220/150247.729:ERROR:components\headless\command_handler\headless_command_handler.cc:403] Page load failed: net::ERR_ACCESS_DENIED`.
  - Journal event: `id=9144 rule_id=136 decision=1 reason=1 flags=0 ack=0 process='C:\Program Files\Google\Chrome\Application\chrome.exe' path='C:\FGTest\AskScenario\Important\tokens.txt' access_mask=1 op=1 pid=11840 user='KOMPUTER\user' sid='S-1-5-21-2727928648-2048554530-527058577-1001'`.

### R2 — "Downloads" ask mode (rule `#137`, mode 4, recursive, mask 127, paths `C:\FGTest\AskScenario\Downloads`, processes `[]` initially)

| Step | Action | Result / journal |
|---|---|---|
| 2.1 | Python reads `Downloads\dump.log` | Real deny: `{"ok": false, "error": "PermissionError: [Errno 13] Permission denied: 'C:\\\\FGTest\\\\AskScenario\\\\Downloads\\\\dump.log'"}`. Event `#9145`: `decision=1 reason=4 flags=1 ack=0 process='C:\Program Files\Python315\python.exe' path='...\Downloads\dump.log' access_mask=1 op=1 pid=9736 user='KOMPUTER\user' sid='S-1-5-21-...-1001'`. `get_pending_confirmations` contains the same id `#9145` with `acknowledged=0`. |
| 2.2 | "Оставить блокировку" (`ack_confirmation {id:9145}`) | Response `{acknowledged: true}`. Event `#9145` now `acknowledged=1`, disappeared from `get_pending_confirmations`. Retry Python read is STILL denied (`PermissionError`) and creates a NEW event `#9146` (`decision=1 reason=4 flags=1 ack=0`, new pid 3548), which becomes pending (`acknowledged=0`). |
| 2.3 | "Разрешить этому приложению" (`allow_process {rule_id:137, process:'C:\Program Files\Python315\python.exe'}`) | Returned rule processes = `[C:\Program Files\Python315\python.exe]`. Event `#9146` marked `acknowledged=1`; no pending confirmations remain for R2/python.exe. Retry Python read SUCCEEDS: `{"ok": true, "bytes": 22, "marker": "ASK-DUMP-LOG-5A8E6C19"}`. Journal allow event `#9149`: `decision=0 reason=0 flags=0 process='C:\Program Files\Python315\python.exe' path='...\Downloads\dump.log' access_mask=1 op=2 pid=8972 user='KOMPUTER\user' sid='S-1-5-21-...-1001'`. |
| 2.4 | Listed-process bypass: `allow_process {rule_id:137, process:'C:\Program Files\nodejs\node.exe'}` then node reads `Downloads\logs\app.log` | Rule processes = `[C:\Program Files\Python315\python.exe; C:\Program Files\nodejs\node.exe]`. Node exits 0, stdout `ASK-APP-LOG-1D9F4B73`. Journal allow event `#9152 decision=0 reason=0 process='C:\Program Files\nodejs\node.exe' path='...\Downloads\logs\app.log' access_mask=1 op=2`. Zero confirmation events, zero denied events, zero pending events for node.exe under R2 (`confirmation_events=0 denied_events=0 pending_node=0`). |
| 2.5 | Non-listed PowerShell reads `Downloads\dump.log` | Real deny `Отказано в доступе по пути "C:\FGTest\AskScenario\Downloads\dump.log".` HR=0x80070005. Event `#9153 decision=1 reason=4 flags=1 ack=0 process='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' pid=12180`. It becomes pending; `ack_confirmation {id:9153}` -> `acknowledged=true`, event `acknowledged=1`, gone from pending. |
| 2.6 | Remove python/node from R2 (`update_rule` with full rule JSON, `processes=[]`) | Rule mode still 4, processes `[]`. Python denied again (`PermissionError`); new event `#9154 decision=1 reason=4 flags=1 ack=0 process='C:\Program Files\Python315\python.exe' pid=10996`; pending with same id; `ack_confirmation {id:9154}` -> `acknowledged=true`, `pending_R2_left=0`. |

### R3 — "Own" folder (rule `#138`, mode 2, recursive, mask 127, paths `C:\FGTest\AskScenario\Own`, processes `[C:\Program Files\Python315\python.exe]`)

- Listed Python: `{"ok": true, "bytes": 25, "marker": "ASK-OWN-ALLOWED-7C2E8A42"}`; allow event `#9157 decision=0 reason=0 flags=0 process='C:\Program Files\Python315\python.exe' path='C:\FGTest\AskScenario\Own\own.txt' access_mask=1 op=2 pid=9504`.
- Non-listed PowerShell: denied `Отказано в доступе по пути "C:\FGTest\AskScenario\Own\own.txt".` HR=0x80070005; event `#9158 decision=1 reason=2 (NOT_LISTED) flags=0 process='...powershell.exe' pid=12180`.
- Non-listed Node: exit 1, stderr `Error: EPERM: operation not permitted, open 'C:\FGTest\AskScenario\Own\own.txt'` (errno -4048), no marker; event `#9159 decision=1 reason=2 (NOT_LISTED) flags=0 process='C:\Program Files\nodejs\node.exe' pid=2248`.
- No pending confirmations for R3 (`pending_R3=0`).

### R4 — Rule deletion removes pending confirmations (rule `#139`, mode 4, paths `C:\FGTest\AskScenario\TempAsk`)

- Node read of `TempAsk\t.txt` denied for real: exit 1, `Error: EPERM: operation not permitted, open 'C:\FGTest\AskScenario\TempAsk\t.txt'`; event `#9160 decision=1 reason=4 flags=1 ack=0 process='C:\Program Files\nodejs\node.exe' path='...\TempAsk\t.txt' pid=1892`; pending with same id.
- `delete_rule {id:139}` -> `deleted=true`; pending list no longer contains `#9160` (`pending_global_now=0`).
- Retry node read: exit 0, stdout `ASK-TEMP-ASK-6E2B9D10` (allowed, no rule).
- No new journal events attributed to R4 after deletion (`events_after_delete_for_R4=0 total_events_for_R4=0`; the allowed read produced no rule event).

### R5 — SMB/UNC observation (R2 active, mode 4, processes `[]`; share `FGASK` -> `C:\FGTest\AskScenario\Downloads`, share ACL `Все:Read:Allow` = Everyone:Read)

- `cmd /c type "\\localhost\FGASK\dump.log"`: `exit=1`, output `Устройство не готово.` ("The device is not ready."), `leaked=False`.
- `[System.IO.File]::ReadAllBytes('\\localhost\FGASK\dump.log')`: threw `Исключение при вызове "ReadAllBytes" с "1" аргументами: "Устройство не готово. "` -> `bytes=-1`, `leaked=False`.
- Journal: **48 events** (`id=9161..9208`), all identical in shape:
  `decision=1 reason=4(ASK) flags=1(NEEDS_CONFIRMATION) ack=0 process='' (empty) pid=4 user='NT AUTHORITY\СИСТЕМА' sid='S-1-5-18' path='C:\FGTest\AskScenario\Downloads' access_mask=64(LIST_DIR) op=1`
  Sample: `id=9208 rule_id=137 rule_name='AskScenario-R2-Downloads' decision=1 reason=4 flags=1 ack=0 process='' path='C:\FGTest\AskScenario\Downloads' access_mask=64 op=1 pid=4 user='NT AUTHORITY\СИСТЕМА' sid='S-1-5-18'`
- Pending: all 48 events entered `get_pending_confirmations`; because the API returns at most 32 at once, clearing them took 2 passes; all 48 were acknowledged via `ack_confirmation` (`pending_acked=48`, left=0).
- **Observation:** the SMB/UNC access is blocked for real (no content bytes), but:
  1. User attribution is `NT AUTHORITY\СИСТЕМА` / `S-1-5-18` (SMB server kernel path, PID 4), **not** the impersonated requesting user `KOMPUTER\user`.
  2. `process` is an empty string (image not resolvable for PID 4), so `allow_process` ("allow this application") cannot target this request; the only GUI action is acknowledge/leave blocked.
  3. The recorded `path` is the protected folder itself (`...\Downloads`, directory listing, `access_mask=64`), not `dump.log`; the file open is never reached, and the SMB client surfaces `ERROR_NOT_READY` ("Устройство не готово.") rather than "access denied".
  4. One logical UNC read attempt produces a burst of confirmation events (48 events for the two read calls: `cmd type` + `ReadAllBytes`), which would flood the pending queue in the GUI.

## 3. Defects, limitations and test-harness notes

1. **Chrome elevation / output capture (test harness note, not a product defect):** when Chrome is started from an elevated PowerShell, `chrome.exe` relaunches itself de-elevated and the redirected `--dump-dom` stdout is lost (observed: exit 0, 0 output bytes, ~0.9-1.7 s, even though the profile was initialized; non-elevated control run produced the DOM). Adding `--do-not-de-elevate` keeps Chrome in the elevated process tree and makes `--dump-dom` output available; it also makes the blocked navigation produce the explicit `Page load failed: net::ERR_ACCESS_DENIED`. In normal (non-elevated) browser use the flag is not needed.
2. **Chrome blocked DOM is empty:** for the blocked file URL Chrome printed no HTML at all (0 stdout bytes, only stderr `ERR_ACCESS_DENIED`), so "DOM lacks marker" is satisfied vacuously; the positive proof of blocking is the Chrome error + empty output + journal event `#9144` (DENY_ALL) and the control read returning the marker.
3. **SMB/UNC ask-mode behavior (product limitation, informational):** see R5 observations — denied without leak, but attribution is SYSTEM (`S-1-5-18`) with empty process, path is the folder with LIST_DIR access, error is `ERROR_NOT_READY`, and a single UNC access generates dozens of pending confirmations that cannot be resolved via `allow_process` (empty process). `ack_confirmation` does clear them one by one.
4. **Creating an SMB share over an already-protected folder (side observation):** in the first script version, `New-SmbShare -Name FGASK -Path C:\FGTest\AskScenario\Downloads` was called while R2 (mode 4, ask) was active and failed with `Отказано в доступе.` (Access denied); a separate probe with no rule covering that folder succeeded. The scenario therefore creates the share in fixture setup before adding rules, and removes it in `finally`. This suggests share creation over a protected folder can itself be blocked by the minifilter while a rule is active.
5. **Ask mode is post-hoc notification, not an interactive kernel wait:** non-listed processes are denied immediately (PermissionError / EPERM / HRESULT 0x80070005) and the confirmation appears asynchronously in `get_pending_confirmations`; acknowledging only dismisses the prompt (access stays denied and each retry creates a new event id); allowing calls `allow_process` with the exact `event.process` full path, which adds that string to the rule and acknowledges the pending events for that rule+process, after which the retry is allowed. Confirmed end-to-end.
6. **Known attributes-only limitation:** not contradicted by this run; all content reads (Python, PowerShell `Get-Content`, Node `readFileSync`, Chrome `--dump-dom`) failed without returning any marker bytes.
7. **Cleanup verified after run:** no rules named `AskScenario-*` remain (`rules_total=1` belonged to another tester at the post-run check; `mine_left=0`), `pending_global=0`, share `FGASK` absent, no chrome/python/node processes with `AskScenario` in the command line, `C:\FGTest\AskScenario\chrome-probe` (from an earlier manual probe) removed.

## 4. Files

- `D:\opencode\FileGuard\tests\scenarios\ask-scenario.ps1` — repeatable scenario (ASCII-only, self-elevating; re-run with `powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\opencode\FileGuard\tests\scenarios\ask-scenario.ps1`).
- `D:\opencode\FileGuard\tests\scenarios\ask-scenario-run.log` — full log of the verified final run (`TOTAL 60 PASS 60 FAIL 0`).
- `D:\opencode\FileGuard\tests\scenarios\ask-scenario-report.md` — this report.
