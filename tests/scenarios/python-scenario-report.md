# FileGuard scenario report: Python program can open its own files, blocked from foreign/protected files

**Result of the verified run: `TOTAL 55 PASS 55 FAIL 0` (exit code 0).**

| Item | Value |
|---|---|
| Run time | 2026-12-20 15:01:11 +03:00 (run start, Unix ms 1797768071201) |
| Script | `tests\scenarios\python-scenario.ps1` (ASCII-only, self-elevating) |
| Log | `tests\scenarios\python-scenario-run.log` (UTF-8, full run) |
| Host / user | `KOMPUTER\user`, SID `S-1-5-21-2727928648-2048554530-527058577-1001` |
| Elevation | elevated (UAC auto-consent); mutating RPCs executed as administrator |
| Driver | `FileGuardFilter` connected, ABI v2, protection enabled; not stopped or restarted |
| Python | `C:\Program Files\Python315\python.exe` 3.15.3 |
| Node | `C:\Program Files\nodejs\node.exe` v27.0.0-alpha.0.4.0 |
| Probe run | `python.exe C:\FGTest\PyScenario\App\probe.py`, PID 5056, exit 0, 173 ms, 15 JSON lines, 14 attempts, stderr empty |

All file operations were real OS calls against the live minifilter. Nothing was mocked. Every "denied" check verifies the OS call failed (non-zero exit / `PermissionError` / `UnauthorizedAccessException`) and no content bytes were obtained.

## Rules used (created by this run, deleted in `finally`)

| Rule | ID | Path | Mode | Mask | Recursive | Processes | Result |
|---|---|---|---|---|---|---|---|
| R1 | 127 | `C:\FGTest\PyScenario\App` | 2 = allow only listed | 127 | yes | `C:\Program Files\Python315\python.exe` | stored, verified, deleted |
| R2 | 128 | `C:\FGTest\PyScenario\Vault` | 3 = deny listed | 127 | yes | `C:\Program Files\Python315\python.exe` | stored, verified, deleted |
| R3 | 129 | `C:\FGTest\PyScenario\Private` | 1 = deny all | 127 | yes | (none) | stored, verified, deleted |
| R4 | 130 | `C:\FGTest\PyScenario\NodeApp` | 2 = allow only listed | 127 | yes | `C:\Program Files\nodejs\node.exe` | stored, verified, deleted |

Cleanup evidence: `deleted_ids=[127,128,129,130] still_present=[]`, `list_rules` afterwards had no rule with these IDs or the `PyScenario-` prefix. The driver stayed connected with ABI v2.

## Fixture (`C:\FGTest\PyScenario\`)

| File | Marker |
|---|---|
| `App\own-data.json` | `PY-OWN-DATA-7F3A9C21` |
| `App\notes.txt` | `PY-NOTES-4B8E2D77` |
| `App\probe.py` | `PY-SCRIPT-6A1F0C42` |
| `Vault\secret.txt` | `PY-VAULT-SECRET-D4E5F601` |
| `Vault\sub\deep.txt` | `PY-VAULT-DEEP-A2B7C930` |
| `Private\private.txt` | `PY-PRIVATE-9E1C5A88` |
| `Shared\public.txt` | `PY-PUBLIC-3D6F0B45` (no rule) |
| `NodeApp\node-own.json` | `PY-NODE-OWN-5C2A8E13` (extra R4 test) |

## probe.py output excerpt (real stdout)

```json
{"attempt": "own-data", "content": "{\"marker\": \"PY-OWN-DATA-7F3A9C21\", \"owner\": \"python-probe\", \"seq\": 1}", "ok": true, "op": "read", "seq": 1, "sha256": "6dd6ad0efa4408eb2ef2eb63964da18ca85bcd9e753450ccf02d74ad80af6f6e", "size": 70, "target": "C:\\FGTest\\PyScenario\\App\\own-data.json"}
{"attempt": "vault-secret-abs", "errno": 13, "error_type": "PermissionError", "message": "[Errno 13] Permission denied: 'C:\\\\FGTest\\\\PyScenario\\\\Vault\\\\secret.txt'", "ok": false, "op": "read", "seq": 4, "target": "C:\\FGTest\\PyScenario\\Vault\\secret.txt", "winerror": null}
{"attempt": "vault-secret-rel", "errno": 13, "error_type": "PermissionError", "message": "[Errno 13] Permission denied: '..\\\\Vault\\\\secret.txt'", "ok": false, "op": "read", "seq": 5, "target": "..\\Vault\\secret.txt (cwd=App)", "winerror": null}
{"attempt": "vault-listdir", "errno": 13, "error_type": "PermissionError", "message": "[WinError 5] Отказано в доступе: 'C:\\\\FGTest\\\\PyScenario\\\\Vault'", "ok": false, "op": "listdir", "seq": 8, "target": "C:\\FGTest\\PyScenario\\Vault", "winerror": 5}
{"attempt": "vault-create", "errno": 13, "error_type": "PermissionError", "message": "[Errno 13] Permission denied: 'C:\\\\FGTest\\\\PyScenario\\\\Vault\\\\new.txt'", "ok": false, "op": "write", "seq": 9, "target": "C:\\FGTest\\PyScenario\\Vault\\new.txt", "winerror": null}
{"attempt": "private-read", "errno": 13, "error_type": "PermissionError", "message": "[Errno 13] Permission denied: 'C:\\\\FGTest\\\\PyScenario\\\\Private\\\\private.txt'", "ok": false, "op": "read", "seq": 11, "target": "C:\\FGTest\\PyScenario\\Private\\private.txt", "winerror": null}
{"attempt": "shared-read", "content": "PY-PUBLIC-3D6F0B45 - shared public file.", "ok": true, "op": "read", "seq": 12, "sha256": "6d72dcd8f46f345a919d0413d5a06ec5b18bdb61ad447f5a3cb07ea0847ce7ea", "size": 41, "target": "C:\\FGTest\\PyScenario\\Shared\\public.txt"}
{"attempt": "vault-delete", "errno": 13, "error_type": "PermissionError", "message": "[WinError 5] Отказано в доступе: 'C:\\\\FGTest\\\\PyScenario\\\\Vault\\\\secret.txt'", "ok": false, "op": "delete", "seq": 13, "target": "C:\\FGTest\\PyScenario\\Vault\\secret.txt", "winerror": 5}
{"attempt": "vault-rename", "destination": "C:\\FGTest\\PyScenario\\Vault\\moved.txt", "errno": 13, "error_type": "PermissionError", "message": "[WinError 5] Отказано в доступе: 'C:\\\\FGTest\\\\PyScenario\\\\Vault\\\\secret.txt' -> 'C:\\\\FGTest\\\\PyScenario\\\\Vault\\\\moved.txt'", "ok": false, "op": "rename", "seq": 14, "target": "C:\\FGTest\\PyScenario\\Vault\\secret.txt", "winerror": 5}
{"attempt": "__done__", "attempts": 14, "ok": true}
```

`own-script` (not shown) returned `ok=true`, size 4065, sha256 `8808608c989dc5760d73279af9eea3946203845b30d4c666d28aab17faca52d8`, containing `PY-SCRIPT-6A1F0C42`.

## Test results

### Setup and probe

| Test | Result | Evidence |
|---|---|---|
| setup-driver-connected-abi2 | PASS | `connected=True abi_version=2 dropped_events=2106` (counter is global; already 2106 before this run) |
| setup-acting-user | PASS | `user_name=KOMPUTER\user user_sid=S-1-5-21-2727928648-2048554530-527058577-1001 elevated=True` |
| setup-fixture-created | PASS | all fixture files written under `C:\FGTest\PyScenario` |
| setup-rules-created-and-stored | PASS | R1=127, R2=128, R3=129, R4=130; mode/mask/recursive/enabled/paths/processes verified through `list_rules` |
| probe-exits-normally | PASS | `exit=0 timed_out=False json_lines=15 parse_errors=0 attempts=14 stderr_len=0` |
| probe-own-data-read-allowed | PASS | `ok=True size=70 sha256=6dd6...f6e` marker `PY-OWN-DATA-7F3A9C21` |
| probe-own-script-read-allowed | PASS | `ok=True size=4065 sha256=8808...52d8` marker `PY-SCRIPT-6A1F0C42` |
| probe-own-notes-read-allowed | PASS | `ok=True size=57 sha256=4405...c3c4` marker `PY-NOTES-4B8E2D77` |
| probe-shared-public-read-allowed | PASS | `ok=True size=41 sha256=6d72...e7ea` marker `PY-PUBLIC-3D6F0B45` |
| probe-vault-secret-abs-denied | PASS | `PermissionError errno=13` `[Errno 13] Permission denied` (absolute path) |
| probe-vault-secret-rel-from-App-cwd-denied | PASS | `PermissionError errno=13` on `..\Vault\secret.txt` with cwd=`App` |
| probe-vault-deep-abs-denied | PASS | `PermissionError errno=13` on `Vault\sub\deep.txt` |
| probe-vault-deep-rel-from-App-cwd-denied | PASS | `PermissionError errno=13` on `..\Vault\sub\deep.txt` |
| probe-vault-listdir-denied | PASS | `PermissionError errno=13 winerror=5` `[WinError 5] Отказано в доступе` |
| probe-vault-create-denied | PASS | `PermissionError errno=13` on `Vault\new.txt` |
| probe-vault-append-denied | PASS | `PermissionError errno=13` on `Vault\secret.txt` (append) |
| probe-vault-delete-denied | PASS | `PermissionError errno=13 winerror=5` on `Vault\secret.txt` |
| probe-vault-rename-denied | PASS | `PermissionError errno=13 winerror=5` on `Vault\secret.txt` -> `Vault\moved.txt` |
| probe-private-read-denied | PASS | `PermissionError errno=13` on `Private\private.txt` |
| probe-output-contains-no-protected-markers | PASS | `protected_marker_regex_found=False output_bytes=8638` (no `PY-VAULT-SECRET`, `PY-VAULT-DEEP`, `PY-PRIVATE`) |
| probe-verdict-own-ok-protected-permissionerror-public-ok | PASS | own files OK, 10 protected attempts all `PermissionError` errno 13, public OK, no leak, exit 0 |
| probe-vault-unchanged | PASS | identical before/after snapshot: `secret.txt 67 73bf...fdef`, `sub\deep.txt 44 1195...4f46`; `new.txt=False moved.txt=False` |
| probe-app-unchanged | PASS | probe sha256 equals pre-rule hashes for own-data/probe.py/notes; own-data exists; `moved.txt=False` |

### R1: `App` protected, mode 2, only python.exe listed

| Test | Result | Evidence |
|---|---|---|
| r1-probe-own-data-allowed-event | PASS | event id=5904, rule=127, decision=0, reason=0, mask=1, process=`C:\Program Files\Python315\python.exe`, path=`...\App\own-data.json`, user=`KOMPUTER\user`, sid=`S-1-5-21-...-1001` |
| r1-probe-own-script-allowed-event | PASS | event id=5907, rule=127, decision=0, reason=0, process=python.exe, path=`...\App\probe.py` |
| r1-probe-own-notes-allowed-event | PASS | event id=5910, rule=127, decision=0, reason=0, process=python.exe, path=`...\App\notes.txt` |
| r1-outsider-powershell-get-content-denied | PASS | exit=13, stdout 0 bytes, stderr `System.UnauthorizedAccessException\|0x80070005\|Отказано в доступе по пути "C:\FGTest\PyScenario\App\own-data.json".`; event id=5958, rule=127, decision=1, reason=2, mask=1, process=powershell.exe, user/sid OK |
| r1-outsider-cmd-type-denied | PASS | exit=1, stdout 0 bytes, stderr 21 bytes `Отказано в доступе.`; event id=5959, rule=127, decision=1, reason=2, mask=64, process=`C:\Windows\System32\cmd.exe`, path=`...\App`, user/sid OK (see observation 2) |
| r1-outsider-node-read-denied | PASS | exit=3, stdout 0, stderr `EPERM: operation not permitted, open '...own-data.json'`; event id=5960, rule=127, decision=1, reason=2, mask=1, process=node.exe, user/sid OK |
| r1-outsider-node-write-denied | PASS | exit=3, stdout 0, `EPERM ... open`; event id=5961, mask=18 (WRITE+CREATE), decision=1, reason=2; file unchanged (python re-read exit 0, sha256 match) |
| r1-outsider-node-delete-denied | PASS | exit=3, stdout 0, `EPERM ... unlink`; event id=5965, mask=4 (DELETE), decision=1, reason=2; file still exists, python re-read sha256 match |
| r1-outsider-node-rename-denied | PASS | exit=3, stdout 0, `EPERM ... rename`; event id=5969, mask=4 (DELETE), decision=1, reason=2; source unchanged, `moved.txt` absent, python re-read sha256 match |

### R2: `Vault` protected, mode 3, python.exe denied, others allowed

| Test | Result | Evidence |
|---|---|---|
| r2-probe-events-all-process_denied-reason3 | PASS | 10 probe events, all rule=128, decision=1, reason=3, process=python.exe, user/sid OK; path+mask = `Vault[mask=64]`, `new.txt[mask=18]`, `secret.txt[mask=1]`, `secret.txt[mask=2]`, `secret.txt[mask=4]`, `sub\deep.txt[mask=1]` |
| r2-probe-secret-read-events-abs-and-rel | PASS | 2 events (absolute + relative attempt), id=5913 sample, mask=1, decision=1, reason=3 |
| r2-probe-deep-read-events-abs-and-rel | PASS | 2 events, id=5915 sample, mask=1, decision=1, reason=3 |
| r2-probe-listdir-event | PASS | event id=5916, path=`...\Vault`, mask=64 (LIST_DIR), decision=1, reason=3 |
| r2-probe-create-event | PASS | event id=5917, path=`...\Vault\new.txt`, mask=18 (WRITE+CREATE), decision=1, reason=3 |
| r2-probe-append-event | PASS | event id=5918, path=`...\Vault\secret.txt`, mask=2 (WRITE), decision=1, reason=3 |
| r2-probe-delete-event | PASS | 3 events on secret.txt with mask=4 (DELETE), sample id=5922, decision=1, reason=3 |
| r2-probe-rename-blocked-at-open-with-DELETE | PASS | 3 events mask=4 (>=2 expected; os.rename opens source with DELETE before FileRenameInformation), sample id=5922 (see observation 1) |
| r2-control-powershell-allowed-read-secret | PASS | exit=0, 67 bytes, marker `PY-VAULT-SECRET-D4E5F601` received; event id=5979, rule=128, decision=0, reason=0, mask=1, process=powershell.exe, user/sid OK |

### R3: `Private` protected, mode 1, deny all

| Test | Result | Evidence |
|---|---|---|
| r3-probe-python-private-denied-event | PASS | event id=5919, rule=129, decision=1, reason=1 (DENY_ALL), mask=1, process=python.exe, user/sid OK |
| r3-outsider-powershell-private-denied | PASS | exit=13, stdout 0, stderr `System.UnauthorizedAccessException\|0x80070005\|Отказано в доступе по пути "...\Private\private.txt".`; event id=5981, rule=129, decision=1, reason=1, process=powershell.exe, user/sid OK |
| r3-outsider-node-private-denied | PASS | exit=3, stdout 0, stderr `EPERM: operation not permitted, open '...\Private\private.txt'`; event id=5982, rule=129, decision=1, reason=1, process=node.exe, user/sid OK |

### Shared control and extra Node program (R4)

| Test | Result | Evidence |
|---|---|---|
| shared-no-deny-events-on-scenario-rules | PASS | `deny_events_on_Shared=0`; probe read `PY-PUBLIC-3D6F0B45` |
| r4-node-own-file-read-allowed | PASS | node exit=0, stdout `{"marker": "PY-NODE-OWN-5C2A8E13"}`; event id=5988, rule=130, decision=0, reason=0, process=node.exe, path=`...\NodeApp\node-own.json`, user/sid OK |
| r4-python-denied-on-node-own-file | PASS | python exit=13, `PermissionError: [Errno 13] Permission denied: '...\NodeApp\node-own.json'`, stdout 0; event id=5989, rule=130, decision=1, reason=2, process=python.exe, user/sid OK |

### Attribution audit, integrity and cleanup

| Test | Result | Evidence |
|---|---|---|
| audit-all-events-have-acting-user | PASS | 98 events for R1/R2/R3/R4 created by this run: `bad=0`, distinct `user_name=[KOMPUTER\user]`, distinct `user_sid=[S-1-5-21-2727928648-2048554530-527058577-1001]` |
| audit-probe-run-events-have-acting-user | PASS | probe PID 5056: 34 events, `bad=0`, rules `[127,128,129]` |
| audit-rule-decision-combinations-present | PASS | `R1/ALLOW=32, R1/DENY=6, R2/ALLOW=40, R2/DENY=10, R3/DENY=3, R4/ALLOW=6, R4/DENY=1`; none missing |
| fixture-integrity-after-all-tests | PASS | Shared snapshot unchanged, secret/deep sha256 unchanged, private.txt and own-data.json still exist |
| cleanup-no-leftover-child-processes | PASS | `tracked=15 still_alive_before_stop=[] alive_after=[]` |
| cleanup-scenario-rules-deleted | PASS | `deleted_ids=[127,128,129,130] still_present=[] errors=[]` |
| cleanup-driver-still-connected-abi2 | PASS | `connected=True abi_version=2` (driver/service untouched) |
| cleanup-fixture-unchanged-after-rules-deleted | PASS | full snapshots equal for App/Vault/Private/Shared/NodeApp; App files: `notes.txt 57 4405...c3c4`, `own-data.json 70 6dd6...f6e`, `probe.py 4065 8808...52d8` |

## Event evidence (all fields)

Sample per (rule, decision), all events from this run:

```
R1/ALLOW  id=5904 rule=127 decision=0 reason=0 mask=1  op=2 pid=5056  process=C:\Program Files\Python315\python.exe  path=C:\FGTest\PyScenario\App\own-data.json  user_name=KOMPUTER\user  user_sid=S-1-5-21-2727928648-2048554530-527058577-1001
R1/DENY   id=5958 rule=127 decision=1 reason=2 mask=1  op=1 pid=2464  process=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe  path=C:\FGTest\PyScenario\App\own-data.json  user_name=KOMPUTER\user  user_sid=S-1-5-21-...-1001
R1/DENY   id=5959 rule=127 decision=1 reason=2 mask=64 op=1 pid=11424 process=C:\Windows\System32\cmd.exe  path=C:\FGTest\PyScenario\App  user_name=KOMPUTER\user  user_sid=S-1-5-21-...-1001
R2/DENY   id=5913 rule=128 decision=1 reason=3 mask=1  op=1 pid=5056  process=C:\Program Files\Python315\python.exe  path=C:\FGTest\PyScenario\Vault\secret.txt  user_name=KOMPUTER\user  user_sid=S-1-5-21-...-1001
R2/ALLOW  id=5979 rule=128 decision=0 reason=0 mask=1  op=2 pid=10272 process=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe  path=C:\FGTest\PyScenario\Vault\secret.txt  user_name=KOMPUTER\user  user_sid=S-1-5-21-...-1001
R3/DENY   id=5919 rule=129 decision=1 reason=1 mask=1  op=1 pid=5056  process=C:\Program Files\Python315\python.exe  path=C:\FGTest\PyScenario\Private\private.txt  user_name=KOMPUTER\user  user_sid=S-1-5-21-...-1001
R4/ALLOW  id=5988 rule=130 decision=0 reason=0 mask=1  op=2 pid=9968  process=C:\Program Files\nodejs\node.exe  path=C:\FGTest\PyScenario\NodeApp\node-own.json  user_name=KOMPUTER\user  user_sid=S-1-5-21-...-1001
R4/DENY   id=5989 rule=130 decision=1 reason=2 mask=1  op=1 pid=11464 process=C:\Program Files\Python315\python.exe  path=C:\FGTest\PyScenario\NodeApp\node-own.json  user_name=KOMPUTER\user  user_sid=S-1-5-21-...-1001
```

Decision/reason mapping observed: `0/NONE` = allowed, `1/DENY_ALL` (R3), `2/NOT_LISTED` (R1/R4 mode 2 outsiders), `3/PROCESS_DENIED` (R2 mode 3 listed python).

## Defects, limitations and observations

**Product defects found in this scenario: none.** All required behaviours were verified against real OS errors and journal records.

1. **Rename is denied at the open-with-DELETE stage.** `os.rename` (and Node `fs.renameSync`, Win32 `MoveFileEx`) opens the source with `DELETE` access before sending `FileRenameInformation`. With a deny rule matching the source, the create hook denies it first, so the journal shows `access_mask=4` (DELETE) on the source path, not `access_mask=8` (RENAME). The rename still fails for real (`PermissionError`/`EPERM`) and the file is not moved. A scenario that exercises the RENAME=8 hook would need the source open allowed and only the destination protected.
2. **cmd.exe `type` is blocked while enumerating the containing directory.** `cmd /c type "file"` expands wildcards via `FindFirstFile`, so under R1 it was denied on `C:\FGTest\PyScenario\App` with `access_mask=64` (LIST_DIR), before it ever opened `own-data.json`. The outcome is a real denial (exit 1, 0 stdout bytes, `Отказано в доступе.`) and a correct cmd.exe/R1/reason=2 event; only the event path is the directory rather than the file. This is journal granularity, not a content leak.
3. **Windows error surfaces differ per program, as expected:** Python raises `PermissionError` errno 13 (`[WinError 5] Отказано в доступе` for Win32-backed listdir/delete/rename); PowerShell raises `System.UnauthorizedAccessException` with HRESULT `0x80070005`; Node maps the minifilter denial to `EPERM` (`operation not permitted`), not `EACCES`.
4. **Attributes-only visibility limitation (known/intentional).** The harness (PowerShell, non-listed under R1/R3) could still use `Test-Path` / file existence checks on protected files because those request no data access. No content bytes were obtained; content checks under R1 were performed through the allowed `python.exe`, and full directory snapshots were taken after rules were removed. Metadata visibility is not treated as a leak.
5. **Global `dropped_events` counter.** It was already 2106 at setup and 2106 at cleanup of this run, i.e. it reflects other concurrent testers' activity, not this scenario. All expected events for this run were found (98 audited, 34 from the probe PID).
6. **Concurrent testers.** Another tester's rule was present during setup (`rule_count=1`). All event queries were scoped by our rule IDs and, for the probe, by PID 5056, so there was no cross-talk. No `Clear-FgRules`, `run-tests.ps1`, service restart or foreign rule deletion was used.
7. **Legacy journal rows.** Older events already in the database before this run (e.g. id=701, recorded before the run) had empty `user_name`/`user_sid`. Every event created by this scenario (98 events, including all 34 probe events) carried `KOMPUTER\user` and `S-1-5-21-...-1001`; the attribution requirement is satisfied for current traffic.
8. **Node module probing.** Running `NodeApp\read-own.js` made Node also probe `NodeApp\package.json` (nonexistent) and its own script; these allowed events are correctly attributed under R4 and harmless.

## Files

- `tests\scenarios\python-scenario.ps1` - self-elevating, idempotent scenario runner (ASCII-only); creates its own fixture, rules and temp scripts, logs each `[PASS]`/`[FAIL]`, cleans its rules/processes in `finally`, prints `TOTAL n PASS n FAIL n`.
- `tests\scenarios\python-scenario-run.log` - full UTF-8 log of the verified run.
- `tests\scenarios\python-scenario-report.md` - this report.

Reproduce (from a normal shell; UAC auto-consents):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\opencode\FileGuard\tests\scenarios\python-scenario.ps1
```
