# FileGuard scenario report — "Chrome opens its own files, other programs are denied"

- **Date:** 2026-12-20
- **Script:** `tests\scenarios\chrome-scenario.ps1` (self-elevating, ASCII-only, idempotent)
- **Machine-readable log:** `tests\scenarios\chrome-scenario-run.log`
- **JSON summary:** `tests\scenarios\chrome-scenario.json`
- **Final run result:** **TOTAL 54 PASS 54 FAIL 0** (exit code 0, ~44.5 s)
- **Repeatability:** the scenario was executed 3 times. Run 1: 52/54 (two false FAILs in the harness, see Observation 5; no product failure). Run 2: 54/54. Run 3 (reported here): 54/54. Each run created, updated and deleted only its own rules and processes and recreated its own fixture.
- **Rules in final run:** R1 `ChromeScenario-R1-Profile` = `#142`, R2 `ChromeScenario-R2-Vault` = `#143` (both deleted in `finally`; 0 rules remained).
- **Environment:** `FileGuardFilter` loaded (ABI v2), service connected (`driver.connected=True`, `abi_version=2`, `driver_enabled=True`). Tools: real Chrome `C:\Program Files\Google\Chrome\Application\chrome.exe` (headless), PowerShell 5.1, `cmd.exe`, Python `C:\Program Files\Python315\python.exe`, Node `C:\Program Files\nodejs\node.exe`.
- **Fixture:** `C:\FGTest\ChromeGuard\` — `Profile\` (real Chrome user-data-dir), `Vault\secret.txt`, `Outside\control.txt`. Final-run markers: vault `CHROME-VAULT-SECRET-2ab5d45e91c4`, control `CHROME-OUTSIDE-CONTROL-2ab5d45e91c4`, Bookmarks `CHROME-BOOKMARK-MARKER-2ab5d45e91c4`.
- **Execution context:** the scenario runs elevated (needed for mutating RPCs). All Chrome launches and all outsider operations were started at medium integrity through `explorer.exe`; in addition, tests 3.1, 3.2 and 6.5 perform the read directly from the elevated PowerShell process to prove that elevated admins are not exempt from rules.
- **Common event attribution:** every journal event cited below has `user_name=KOMPUTER\user`, `user_sid=S-1-5-21-2727928648-2048554530-527058577-1001`, `flags=0`. `rule_id=142` is R1 (Profile, mode 2 allow-only `chrome.exe`), `rule_id=143` is R2 (Vault, mode 1 deny all).

## Results

### 0. Preconditions and fixture

| # | Result | Evidence |
|---|---|---|
| 0.1 | PASS | `connected=True abi_version=2 driver_enabled=True rule_count=0 total_rules=0` |
| 0.2 | PASS | Chrome, Python, Node, PowerShell executables present |
| 0.3 | PASS | Fixture created: `Profile\`, `Vault\secret.txt`, `Outside\control.txt` |
| 0.4 | PASS | Pre-protection Chrome: exit 0, 1619 ms, DOM `<html><head></head><body><h1>init-2ab5d45e91c4</h1></body></html>`, stderr empty; real profile files generated |
| 0.5 | PASS | Seeded valid Bookmarks JSON with marker; Chrome rerun exit 0, marker preserved, real `Login Data` remains (SQLite) |
| 0.6 | PASS | Located real files: `Default\Bookmarks` (1402 b), `Default\Login Data` (40960 b), `Default\Preferences` (7378 b), `Default\History` (212992 b), `Default\Network\Cookies` (20480 b) |

### 1. Rule R1

| # | Result | Evidence |
|---|---|---|
| 1.1 | PASS | Rule `#142` `ChromeScenario-R1-Profile`: `mode=2`, `access_mask=127`, `recursive=True`, `enabled=True`, path `C:\FGTest\ChromeGuard\Profile:folder`, processes `[C:\Program Files\Google\Chrome\Application\chrome.exe]` |
| 1.2 | PASS | R1 present in `list_rules` |

### 2. Real Chrome opens and updates its own protected profile (R1 active)

| # | Result | Evidence |
|---|---|---|
| 2.1 | PASS | Launch A (`--dump-dom data:text/html,<h1>chrome-own-profile-ok-A-2ab5d45e91c4</h1>`): exit 0, 1610 ms, DOM contains marker, stderr empty |
| 2.2 | PASS | Launch B (`--dump-dom file:///C:/FGTest/ChromeGuard/Outside/control.txt`): exit 0, 1616 ms, DOM contains `CHROME-OUTSIDE-CONTROL-2ab5d45e91c4`, stderr empty (profile reused) |
| 2.3 | PASS | Launch C (`--screenshot=Outside\chrome-shot.png`, 400x200): exit 0, 1699 ms, PNG written, 2794 bytes |
| 2.4 | PASS | 6 profile files written during protected launches: `Local State` 5298→7705 b, `Preferences` 7378→7917 b, plus mtime updates on `Variations`, `Secure Preferences`, `History`, `Web Data` (e.g. `Local State` mtime `12:03:43.071Z`→`12:03:48.386Z`) |
| 2.5 | PASS | Allowed event `#21544`: process `C:\Program Files\Google\Chrome\Application\chrome.exe`, `decision=0`, `reason=0`, `rule_id=142`, `flags=0`, `access_mask=4`, `operation=4`, `pid=11892`, path `...\Profile\Default\e5d1a009-31d0-42a3-af0e-0b6ad54cd855.tmp`, user/SID set |
| 2.6 | PASS | In the launch window: `allowed_events=4372`, `denied_events=0` for R1/`chrome.exe` |

### 3. Other programs are denied reading/listing the protected profile

| # | Result | Evidence (OS failure + event) |
|---|---|---|
| 3.1 | PASS | Elevated PowerShell (in-script) `Get-Content Preferences`: `HR=0x80070005`, "Отказано в доступе по пути ...Preferences", returned 0 bytes. Event `#21545`: `powershell.exe`, decision=1, reason=2, rule_id=142, mask=1, op=1, path `...\Default\Preferences` |
| 3.2 | PASS | Elevated PowerShell `[IO.File]::ReadAllBytes(History)`: `HR=0x80070005`, "Отказано в доступе ...History". Event `#21546`: `powershell.exe`, dec=1, reason=2, rule=142, mask=1, path `...\Default\History` |
| 3.3 | PASS | Non-elevated PowerShell `Get-Content Bookmarks`: `UnauthorizedAccessException 0x80070005` "Access to the path ... is denied", outLen=0, marker leaked=False. Event `#21547`: `powershell.exe`, dec=1, reason=2, rule=142, mask=1, path `...\Default\Bookmarks` |
| 3.4 | PASS | Non-elevated PowerShell `ReadAllBytes(Login Data)`: `UnauthorizedAccessException 0x80070005`, outLen=0, no SQLite bytes. Event `#21548`: `powershell.exe`, dec=1, reason=2, rule=142, mask=1, path `...\Default\Login Data` |
| 3.5 | PASS | Non-elevated PowerShell `Get-ChildItem Profile`: `UnauthorizedAccessException 0x80070005` "Access to the path 'C:\FGTest\ChromeGuard\Profile' is denied.", no listing. Event `#21549`: `powershell.exe`, dec=1, reason=2, rule=142, mask=64, path `...\Profile` |
| 3.6 | PASS | `cmd.exe /c type "...\Default\Bookmarks"`: exit=1, outLen=0, stderr `Access is denied.`, marker absent. Event `#21550`: `C:\Windows\System32\cmd.exe`, dec=1, reason=2, rule=142, mask=64, path `...\Profile\Default` (parent dir; see Observation 5) |
| 3.7 | PASS | `cmd.exe type "...\Default\Login Data"`: exit=1, outLen=0, stderr `Access is denied.`. Event `#21551`: `cmd.exe`, dec=1, reason=2, rule=142, mask=64, path `...\Profile\Default` |
| 3.8 | PASS | `cmd.exe dir /b "...\Profile"`: exit=1, outLen=0, stderr `File Not Found` (cmd's message for denied dir). Event `#21552`: `cmd.exe`, dec=1, reason=2, rule=142, mask=64, path `...\Profile` |
| 3.9 | PASS | `python.exe -c` read Bookmarks: exit=1 (PermissionError), outLen=0, marker absent. Event `#21553`: `C:\Program Files\Python315\python.exe`, dec=1, reason=2, rule=142, mask=1, path `...\Default\Bookmarks` |
| 3.10 | PASS | `python.exe -c` read Login Data: exit=1, outLen=0. Event `#21554`: `python.exe`, dec=1, reason=2, rule=142, mask=1, path `...\Default\Login Data` |
| 3.11 | PASS | `python.exe -c` `os.listdir(Profile)`: exit=1 (PermissionError), outLen=0. Event `#21555`: `python.exe`, dec=1, reason=2, rule=142, mask=64, path `...\Profile` |
| 3.12 | PASS | `node.exe -e` read Bookmarks: exit=1, `Error: EPERM: operation not permitted, open '...\Bookmarks'`, outLen=0, marker absent. Event `#21556`: `C:\Program Files\nodejs\node.exe`, dec=1, reason=2, rule=142, mask=1, path `...\Default\Bookmarks` |
| 3.13 | PASS | `node.exe -e` read Login Data: exit=1 (`EPERM`), outLen=0. Event `#21557`: `node.exe`, dec=1, reason=2, rule=142, mask=1, path `...\Default\Login Data` |
| 3.14 | PASS | `node.exe -e` `fs.readdirSync(Profile)`: exit=1 (`EPERM ... scandir '...\Profile'`), outLen=0. Event `#21558`: `node.exe`, dec=1, reason=2, rule=142, mask=1, path `...\Profile` |

### 4. Modification attempts from outsiders on profile files

| # | Result | Evidence |
|---|---|---|
| 4.1 | PASS | PowerShell `Set-Content Bookmarks`: `UnauthorizedAccessException 0x80070005` "Access to the path ... is denied". Event `#21559`: `powershell.exe`, dec=1, reason=2, rule=142, mask=2 (WRITE), path `...\Default\Bookmarks` |
| 4.2 | PASS | PowerShell `[IO.File]::WriteAllText("...\Login Data", ...)`: `UnauthorizedAccessException 0x80070005`. Event `#21560`: `powershell.exe`, dec=1, reason=2, rule=142, mask=18 (WRITE\|CREATE), path `...\Default\Login Data` |
| 4.3 | PASS | PowerShell `Remove-Item Preferences -Force`: `ArgumentException 0x80070057` "Access to the path is denied." Event `#21562`: `powershell.exe`, dec=1, reason=2, rule=142, mask=32 (SET_ATTR), path `...\Default\Preferences` (denied on attribute-access open before DELETE; see Observation 6) |
| 4.4 | PASS | PowerShell `Move-Item Bookmarks → Profile\Default\Bookmarks.renamed`: `UnauthorizedAccessException 0x80070005`; renamed file does not exist. Event `#21563`: `powershell.exe`, dec=1, reason=2, rule=142, mask=4 (DELETE), path `...\Default\Bookmarks` |
| 4.5 | PASS | PowerShell `Move-Item Login Data → Outside\LoginData-stolen`: `UnauthorizedAccessException 0x80070005`; `Outside\LoginData-stolen` does not exist. Event `#21564`: `powershell.exe`, dec=1, reason=2, rule=142, mask=4, path `...\Default\Login Data` |
| 4.6 | PASS | PowerShell `WriteAllText("...\Profile\evil.txt", ...)`: `UnauthorizedAccessException 0x80070005` "Access to the path '...\evil.txt' is denied"; file does not exist. Event `#21565`: `powershell.exe`, dec=1, reason=2, rule=142, mask=18, path `...\Profile\evil.txt` |
| 4.7 | PASS | Python `open("...\Profile\evil_py.txt",'w')`: exit=1 (PermissionError); file does not exist. Event `#21566`: `python.exe`, dec=1, reason=2, rule=142, mask=18, path `...\Profile\evil_py.txt` |
| 4.8 | PASS | Node `fs.writeFileSync(".../Profile/evil_node.txt")`: exit=1 (`EPERM`); file does not exist. Event `#21567`: `node.exe`, dec=1, reason=2, rule=142, mask=18, path `...\Profile\evil_node.txt` |
| 4.9 | PASS | Before/after metadata (exists/size/mtime) of `Bookmarks`, `Login Data`, `Preferences` identical (`changed=[]`); no renamed/stolen/created files (`leftovers=[]`) |

### 5. Control: unprotected `Outside\control.txt`

| # | Result | Evidence |
|---|---|---|
| 5.1 | PASS | Non-elevated PowerShell `Get-Content`: ok=True, 63 bytes, value `CHROME-OUTSIDE-CONTROL-2ab5d45e91c4 unprotected-control-file` |
| 5.2 | PASS | `python.exe` read: exit 0, stdout contains the full control marker |
| 5.3 | PASS | Journal query `path=ChromeGuard\Outside\control.txt`: `events_total=0` (no rule covers it) |

### 6. Rule R2 and "Chrome as outsider" on Vault

| # | Result | Evidence |
|---|---|---|
| 6.1 | PASS | Rule `#143` `ChromeScenario-R2-Vault`: `mode=1`, `access_mask=127`, `recursive=True`, `enabled=True`, path `C:\FGTest\ChromeGuard\Vault:folder` |
| 6.2 | PASS | Chrome `--dump-dom file:///C:/FGTest/ChromeGuard/Vault/secret.txt`: exit 0, 1741 ms, DOM empty, secret marker leaked=False; stderr `ERROR:components\headless\command_handler\headless_command_handler.cc:403] Page load failed:` |
| 6.3 | PASS | Event `#22722`: `C:\Program Files\Google\Chrome\Application\chrome.exe`, decision=1, reason=1 (DENY_ALL), rule_id=143, flags=0, mask=1, op=1, pid=7676, path `C:\FGTest\ChromeGuard\Vault\secret.txt`, user/SID set |
| 6.4 | PASS | Python direct read of `Vault\secret.txt`: exit=1, outLen=0, marker absent. Event `#23239`: `python.exe`, dec=1, reason=1, rule=143, mask=1, pid=11912, path `...\Vault\secret.txt` |
| 6.5 | PASS | PowerShell (elevated, in-script) `Get-Content Vault\secret.txt`: `HR=0x80070005` "Отказано в доступе по пути ...Vault\secret.txt". Event `#23240`: `powershell.exe`, dec=1, reason=1, rule=143, mask=1, pid=10540, path `...\Vault\secret.txt` |

### 7. Bare-name process entry `chrome.exe`

| # | Result | Evidence |
|---|---|---|
| 7.1 | PASS | `update_rule` on `#142` with `processes=['chrome.exe']`; `list_rules` shows `processes=[chrome.exe]` |
| 7.2 | PASS | Chrome `--dump-dom data:...` with bare-name rule: exit 0, 1632 ms, DOM contains `chrome-bare-name-ok-2ab5d45e91c4`, stderr empty |
| 7.3 | PASS | Event `#24876`: `chrome.exe`, decision=0, reason=0, rule_id=142, flags=0, mask=4, op=4, pid=2768, path `...\Profile\Default\6f905b22-3014-42b3-a4fe-40c6e41549df.tmp`, user/SID set |
| 7.4 | PASS | Python read Bookmarks: exit=1, outLen=0, marker absent. Event `#24877`: `python.exe`, dec=1, reason=2, rule=142, mask=1, path `...\Default\Bookmarks` |
| 7.5 | PASS | R1 restored to `processes=[C:\Program Files\Google\Chrome\Application\chrome.exe]` |

### 8. Cleanup (`finally`)

| # | Result | Evidence |
|---|---|---|
| 8.1 | PASS | Deleted `#142 ChromeScenario-R1-Profile`, `#143 ChromeScenario-R2-Vault`; `remaining=[] errors=[]`; `list_rules` has 0 scenario rules |
| 8.2 | PASS | `killed=[] remaining=0` Chrome processes matching `ChromeGuard\Profile` in CommandLine |
| 8.3 | PASS | After rules removed: `Login Data` still SQLite (40960 b, SHA-256 unchanged vs pre-protection), `Bookmarks` marker intact, `Vault\secret.txt` marker intact, `Outside\control.txt` marker intact, no outsider-created/renamed/stolen files |
| 8.4 | PASS | Temp helper job files removed (`C:\Users\user\AppData\Local\Temp\opencode\chrome-scenario`) |

## Defects, limitations and observations

1. **No product defects found in this scenario.** All 54 checks passed on the final two consecutive runs.
2. **Chrome really opens and writes its protected profile.** Under R1 (mode 2, only `chrome.exe` listed) three headless launches exited 0 with the expected DOM/screenshot. Across those launches the driver recorded 4372 allowed events for R1/`chrome.exe` and **0 denied events**. Profile files were actually modified by Chrome (`Local State`, `Preferences`, `History`, `Web Data`, `Secure Preferences`, `Variations`; temp files under `Profile\Default\`). The seed marker in `Bookmarks` survived; Chrome rewrote `Bookmarks` (1402 → 1357 bytes). The real `Login Data` SQLite DB stayed byte-identical (SHA-256 unchanged).
3. **Attribution is complete, including for allowed events.** Every event checked (allowed and denied, Chrome and outsiders, elevated and medium-integrity callers) carried `user_name=KOMPUTER\user` and `user_sid=S-1-5-21-2727928648-2048554530-527058577-1001`, `flags=0`. Elevation does not exempt a process: elevated PowerShell reads were denied and attributed to `powershell.exe`.
4. **Chrome as outsider on Vault (R2, deny all)** did not leak the secret: DOM was empty and stderr showed `Page load failed` from Chrome's headless command handler; the driver event is `decision=1`, `reason=1 (DENY_ALL)`, `rule_id=143`, `process=chrome.exe`, path `Vault\secret.txt`. Direct Python and PowerShell reads were also denied with `reason=1`.
5. **`cmd.exe type` is denied one level earlier than expected (harness observation, not a defect).** `type` resolves the target with `FindFirstFile`, which asks for LIST_DIR (`access_mask=64`) on the parent directory first. Because R1 is recursive on `Profile`, that request is denied for `cmd.exe` (`reason=2`) at path `...\Profile\Default`, and the command exits 1 with zero bytes and `Access is denied.` without ever opening the target file. The first harness run expected the event path to be the target file and reported 2 false FAILs (3.6/3.7); the harness now expects an R1 denial under `Profile` and logs the actual event path. Journal consumers should be aware that shell builtins can be blocked at a parent-directory listing with a directory event path instead of a file event path.
6. **`Remove-Item` is denied at the attribute-access stage.** PowerShell's `Remove-Item` on `Preferences` failed with `ArgumentException 0x80070057` and the event showed `access_mask=32 (SET_ATTR)`, not `DELETE`, because the driver denied the first open (attribute write access) before deletion. The file was unchanged (metadata check 4.9 and post-cleanup marker check 8.3).
7. **Node.js directory listing mask.** `node.exe fs.readdirSync(Profile)` was denied with `access_mask=1` on the directory path, while Python `os.listdir` and PowerShell `Get-ChildItem` produced `access_mask=64` for the same operation. The deny decision, reason and attribution were correct in all cases; only the reported mask differs by API. Not a defect.
8. **Metadata-only visibility (known limitation).** Attributes-only checks on protected files still work without data access; the harness uses `FileInfo` length/mtime for the "Chrome wrote its files" check (2.4) and the "metadata unchanged" check (4.9). This is consistent with the documented limitation and was not counted as a content leak; content denial is enforced by every read/write/rename/create attempt above.
9. **Chrome launched from an elevated shell detaches.** A direct `chrome.exe --dump-dom` started from the elevated harness returned immediately with exit 0 and empty stdout (Chrome relaunches itself outside the elevated console; screenshot/PDF files appeared asynchronously). The scenario therefore starts Chrome (and all outsider programs) through `explorer.exe` at medium integrity, which gives synchronous stdout, correct exit codes and realistic user-context execution. Elevated execution is still explicitly covered by 3.1, 3.2 and 6.5.
10. **Fixture choices.** `Login Data` was kept as the real Chrome-generated SQLite database (not overwritten with text) so Chrome launches stay clean; only `Bookmarks` was seeded with valid Chrome JSON carrying a unique marker. Content checks for `Login Data` rely on zero output/exit codes and post-cleanup SQLite/hash integrity instead of a text marker.
11. **Concurrency and cleanup discipline.** Other testers' rules were active during the runs (e.g. first successful run started with `rule_count=0`, the earlier run with 3 rules). The scenario only ever deletes rules named `ChromeScenario-R1-Profile` / `ChromeScenario-R2-Vault`; it never calls `Clear-FgRules`, never runs `run-tests.ps1`, and kills only Chrome processes whose CommandLine contains `ChromeGuard\Profile`. Fixture files under `C:\FGTest\ChromeGuard\` were left in place (markers from run `2ab5d45e91c4`); temp job files were removed.
