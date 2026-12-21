# Драйвер FileGuardFilter (MiniFilter)

Исходники: `driver\FileGuardFilter\`

| Файл | Содержимое |
|---|---|
| `FileGuardFilter.c` | точка входа `DriverEntry`, `FltRegisterFilter`, pre-callbacks (`FgPreCreate`, `FgPreReadWrite`, `FgPreSetInformation`, `FgPreDirectoryControl`), фильтрация paging I/O, завершение запроса с `STATUS_ACCESS_DENIED` |
| `policy.c` | таблица правил и процессов, выбор правила, вычисление решения, кольцевой буфер событий, захват SID пользователя |
| `comm.c` | порт связи `\FileGuardFilterPort`, проверка `FG_CONNECT_MAGIC`, DACL, обработка команд `FilterSendMessage` |
| `fg_abi.h` | общий ABI v5 (синхронизирован с `crates\fileguard-protocol\src\abi.rs`) |
| `fg.h` | внутренние структуры и прототипы |
| `FileGuardFilter.inf` | INF-описание для установки (класс ActivityMonitor, высота 370030) |

## Загрузка и регистрация

- Тип службы: файловая система (`Type = 2`), группа `FSFilter Activity Monitor`, высота `370030` (инстанс `FileGuard Instance`, `Flags = 0`), `ErrorControl = normal`.
- `DriverEntry` вызывает `FltRegisterFilter` и `FltStartFiltering`, создаёт порт связи. Порт принимает только SYSTEM/Administrators (DACL) и только одного клиента; подключение без `FG_CONNECT_MAGIC = 0x46545054 ('FTPT')` отклоняется.
- Команды порта: `PING`, `SET_ENABLED`, `CLEAR_ALL`, `SET_RULE`, `DEL_RULE`, `SET_RULE_PROCS`, `SET_DENY_PROCS` (v3, явный чёрный список правила), `CLEAR_EXCEPTIONS` и `ADD_EXCEPTION` (v4, точечные исключения), `GET_EVENTS`, `GET_STATS`. Команды выполняются синхронно в контексте `FilterSendMessage` вызывающего потока (службы), не в файловых callback-ах.

## Перехватываемые операции

| Callback | IRP | Что делает |
|---|---|---|
| `FgPreCreate` | `IRP_MJ_CREATE` | Классифицирует `DesiredAccess` и `CreateDisposition` в биты `WRITE`, `DELETE`, `RENAME`, `CREATE`, `SET_ATTR`, `READ`, `LIST_DIR`; вычисляет решение по правилу (для каталога `FILE_READ_DATA`/`FILE_EXECUTE` даёт `LIST_DIR`, а `READ` в маске правила покрывает и `LIST_DIR`) |
| `FgPreReadWrite` | `IRP_MJ_READ`, `IRP_MJ_WRITE` | Проверяет чтение/запись по уже открытому объекту (например, для дескрипторов, открытых до включения правила или для memory-mapped I/O) |
| `FgPreSetInformation` | `IRP_MJ_SET_INFORMATION` | `Disposition`/`DispositionEx` → `DELETE`; `Rename`/`RenameEx`/`Link` → `RENAME` (проверяются источник, назначение и запрет переименования предка защищённого пути, v5; неразрешимое назначение → запрет); `Basic`/`ShortName` → `SET_ATTR`; `EndOfFile`/`Allocation`/`ValidDataLength` → `WRITE` |
| `FgPreDirectoryControl` | `IRP_MJ_DIRECTORY_CONTROL` | Листинг каталога → `LIST_DIR` |

`FgCanInspect` пропускает запрос только если:
- защита активна (`FgIsActive()`);
- `KeGetCurrentIrql() <= APC_LEVEL`;
- запрос не является paging I/O (`IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO`).

`FgDecideAndComplete` дополнительно пропускает запросы без процесса (`proc == NULL` или `PID == 0`). Остальные ядерные запросы (включая SMB-сервер `srv2.sys` в процессе `System`) **проверяются**. Это принципиально: без проверки ядерных запросов доступ через сетевые шары/UNC обходил бы правила.

## Классификация доступа (`IRP_MJ_CREATE`)

- `FILE_WRITE_DATA | FILE_APPEND_DATA` → `WRITE`;
- `DELETE` (`DELETE` бит `DesiredAccess`) → `DELETE`; удаление также по `CreateDisposition = FILE_DELETE_ON_CLOSE`/`FILE_SUPERSEDE` и через `FileDispositionInformation`;
- `FILE_WRITE_ATTRIBUTES` → `SET_ATTR` только если не запрошены `WRITE`/`APPEND` (иначе это обычное открытие на запись). Изменение атрибутов через `FileBasicInformation` дополнительно ловится в `FgPreSetInformation`;
- `FILE_READ_DATA` → `READ`; `FILE_LIST_DIRECTORY` (для каталога) → `LIST_DIR`;
- создание нового файла/каталога → `CREATE`;
- `READ_CONTROL`/`SYNCHRONIZE`/открытие только атрибутов дают маску 0 → правило не применяется (метаданные не защищаются от `Test-Path`/`Get-Item .Length` — см. SECURITY.md).

## Правила и выбор

- В таблице до 256 правил (`FG_MAX_RULES`), до 8 путей в правиле (`FG_MAX_RULE_PATHS`), до 2048 записей процессов (`FG_MAX_PROCS`, включая обычные списки и явные чёрные списки), до 16 приложений на правило, до 512 точечных исключений (`FG_MAX_EXCEPTIONS`), включая заранее заданные профили доступа.
- Правило: `Id`, `Mode` (1..5), `AccessMask` (биты операций), `Flags` (`ENABLED = 1`, `RECURSIVE = 2`), набор путей в NT-форме (`\Device\HarddiskVolumeN\...`).
- Выбор правила (`FgFindRuleLocked`): перебираются включённые правила, у которых `(AccessMask & EffectiveMask) != 0`, где `EffectiveMask` — маска запроса, дополненная битом `READ` при запросе `LIST_DIR`: листинг каталога (`DIR_CTRL` / `FILE_LIST_DIRECTORY`) считается чтением, поэтому правило с одной операцией «Чтение и просмотр папок» (`READ`) распространяется и на просмотр содержимого папки. Устаревшие правила с одним битом `LIST_DIR` продолжают работать; из совпавших путей выбирается **самый длинный**; соответствующее правило побеждает (вложенное правило перекрывает родительское). Та же логика продублирована в `fileguard-core` (`policy::find_rule`/`effective_mask`).
- Совпадение пути (`FgPathMatches`): без учёта регистра; точное совпадение объекта или (при `RECURSIVE`) потомок через `\`; для точного объекта допускается ADS-суффикс (`:stream`).
- Приоритет правил принятия решения (`FgEvaluateRuleLocked`):
  1. если процесс в явном чёрном списке правила (`SET_DENY_PROCS`) → **запретить** (`PROCESS_DENIED`) — чёрный список перекрывает исключения и все режимы;
  2. иначе если для процесса из образа запроса есть точечное исключение на целевой путь (сравнение процесса как в списках правила, путь — с учётом рекурсии) → **разрешить**; исключения действуют во всех режимах, включая «Запретить всем» (режим 1);
  3. иначе решение по матрице режима и обычному списку процессов правила.
- **Самопропуск процессов FileGuard** (`FgIsSelfProcess`/`FgPathEndsWithCI`): если путь образа процесса заканчивается на `\FileGuard\bin\fileguard-gui.exe` или `\FileGuard\bin\fileguard-service.exe` (без учёта регистра, `/` трактуется как `\`, поэтому подходят и DOS-, и NT-пути), доступ **разрешается** (`ALLOW`, `rule 0`) до проверки правил, чёрного списка и исключений — как в `FgEvaluateAccess` (сразу после `FgGetProcessImagePath`), так и в `FgEvaluateProtectedRename` (переименование предков защищённых путей). Такие обращения не пишутся в кольцевой буфер событий и не меняют счётчики. Та же логика продублирована в `fileguard-core::policy::is_self_process`/`evaluate`.

## Защита от переименования предков (ABI v5)

- `FileRenameInformation*`/`FileLinkInformation*` перемещают исходный каталог вместе со всем содержимым. Если исходный путь является **строгим предком** пути включённого правила, у которого в `AccessMask` есть `FG_ACCESS_RENAME` (8), запрос запрещается с `STATUS_ACCESS_DENIED` и причиной `FG_REASON_PROTECTED_ANCESTOR = 6`.
- Проверка (`FgEvaluateProtectedRename`/`FgPathIsStrictAncestor`): путь правила `P` — строгий потомок исходного пути `S`, если `S` (без завершающих `\`) — регистронезависимый префикс `P` и следующий символ `P` равен `\`. Например, при защите `D:\out\data\folder` запрещено переименование `D:\out\data` и `D:\out`; защищённый объект `D:\out\data\folder` проверяется обычным правилом по источнику, а назначение — отдельно. Переименование посторонних папок и объектов внутри защищённой папки не затрагивается.
- Запрет действует для всех режимов, списков процессов и точечных исключений (профилей): исключение не может разрешить перенос защищённого объекта через переименование предка. Событие (`FG_OP_SET_INFO`, маска `RENAME`, путь — переименовываемый предок) пишется в кольцевой буфер с причиной 6.
- Исключения (в т.ч. заранее заданные в правиле профили) — это те же тройки `(rule, process, path)` в таблице ядра; отдельных команд ABI для профилей не требуется: служба сохраняет их в `rule_exceptions` и отправляет `CLEAR_EXCEPTIONS` + `ADD_EXCEPTION`. В `AccessMask` правила по-прежнему до 8 путей (`FG_MAX_RULE_PATHS`).

## Точечные исключения (ABI v4)

- Структура `FG_ADD_EXCEPTION`: `RuleId`, `Process[520]`, `Path[520]` (UTF-16); `FG_CLEAR_EXCEPTIONS`: `RuleId` (0 — очистить все). Исключения хранятся в невыгружаемой памяти ядра (до 512; при переполнении `ADD_EXCEPTION` возвращает ошибку).
- Добавление идемпотентно: повторная пара «правило + процесс + путь» (без учёта регистра) обновляет существующую запись; лимит 512 контролируется и службой (`allow_paths`).
- `DEL_RULE` удаляет исключения правила; `CLEAR_ALL` и `SET_ENABLED(FALSE)` очищают/не применяют проверки штатно; после перезапуска служба заново загружает исключения из SQLite (`rule_exceptions`) в драйвер.
- Исключение действует только на точный путь (или потомков, если путь исключения — каталог, проверка идёт с рекурсией) и только для указанного процесса; исключения работают во всех режимах, включая «Запретить всем» (режим 1), и уступают только явному чёрному списку процесса.

## Матрица режимов

| Режим | Приложение в списке правила | Приложение не в списке / неизвестно |
|---|---|---|
| 1 `DENY_ALL` | запрет (`DENY_ALL`) | запрет (`DENY_ALL`) |
| 2 `ALLOW_LISTED` | разрешено | запрет (`NOT_LISTED`), в т.ч. если образ не разрешён |
| 3 `DENY_LISTED` | запрет (`PROCESS_DENIED`) | разрешено; если образ процесса не разрешён — запрет (`NOT_TRUSTED`, fail-closed) |
| 4 `ASK` | разрешено | запрет (`ASK` + флаг `NEEDS_CONFIRMATION`); ядро не ждёт GUI |
| 5 `TRUSTED_ONLY` | разрешено | запрет (`NOT_TRUSTED`), вкл. неизвестный образ |

Примечания: явный чёрный список правила (v3) перекрывает любую строку матрицы и точечные исключения; точечное исключение (v4) перекрывает решение любого режима (1–5) для конкретной пары «процесс + путь», но уступает чёрному списку. Режим 5 (`TRUSTED_ONLY`, «Только доверенные») сохранён для совместимости со старыми правилами и в редакторе показывается как «Разрешить только приложениям из списка». В режиме 4 разрешённые списком процессы проходят без запроса; для остальных создаётся pending-подтверждение (`NEEDS_CONFIRMATION`), которое пользователь может закрыть через «Оставить блокировку», «Разрешить выбранные объекты» (точечные исключения) или «В чёрный список».

Сопоставление приложения: полный путь к образу (NT-путь, без учёта регистра) либо «голое» имя без разделителей (`chrome.exe`) — сравнивается последний компонент пути образа. Административные/повышенные процессы исключений не имеют.

Образ процесса определяется всегда (даже для режима 1), чтобы журнал содержал процесс и путь к нему: `FgGetProcessImagePath` использует `ObOpenObjectByPointer` + `ZwQueryInformationProcess(ProcessImageFileName)` на `PASSIVE_LEVEL`; для процесса `System` возвращается путь `ntoskrnl.exe`.

## Кольцевой буфер событий

- 512 фиксированных записей `FG_EVENT` (2200 байт) в невыгружаемой памяти; запись под `g_EventLock` (push-lock). При переполнении старые записи не вытесняют очередь: новые события не попадают в журнал и учитываются в `DroppedEvents` (общие счётчики `TotalAllowed`/`TotalBlocked` продолжают расти, блокировки не зависят от буфера).
- Каждое событие, совпавшее с правилом (allow или deny), журналируется; если буфер переполнен, инкрементируется `DroppedEvents`, а общие счётчики `TotalAllowed`/`TotalBlocked` продолжают расти.
- `GET_EVENTS` копирует до `MaxEvents` записей из хвоста очереди; служба забирает их пачками каждые ~80 мс.

## Атрибуция пользователя (ABI v2+)

- `FG_EVENT` дополнен полями `UserSidLength` (смещение 2128) и `UserSid[68]` (смещение 2132); размер структуры — 2200 байт, текущая версия ABI — 5 (`FG_ABI_VERSION = 5`, v2 добавила SID, v3 — чёрные списки, v4 — исключения, v5 — защиту от переименования предков и причину `PROTECTED_ANCESTOR = 6`).
- В `FgRecordEvent` (до взятия `g_EventLock`) вызывается `FgCaptureUserSid`:
  - только при `KeGetCurrentIrql() == PASSIVE_LEVEL` (иначе SID пустой);
  - `SeCaptureSubjectContext(&subject)` — тот же контекст субъекта, который использует I/O Manager для проверки доступа;
  - выбирается `subject.ClientToken`, если он не NULL (поток имперсонирует другого пользователя, например SMB-сервер, обслуживающий сетевого клиента), иначе `subject.PrimaryToken` (обычный процесс — пользователь процесса);
  - `SeQueryInformationToken(token, TokenUser)` → `RtlValidSid`/`RtlLengthSid` → копия SID (не более `SECURITY_MAX_SID_SIZE = 68`);
  - `SeReleaseSubjectContext`, освобождение буфера токена.
- Если SID не получен, `UserSidLength = 0`; служба отображает такого пользователя как «не определён».

## Ограничения

- Paging I/O и запросы с PID 0 не проверяются (иначе возможны взаимоблокировки и падение системы на критичных путях).
- Наследованные дескрипторы, открытые до загрузки правила, не переоткрываются: `IRP_MJ_READ/WRITE` всё равно проверяются по маске правила, но уже загруженные в память страницы (memory-mapped файл) могут оставаться доступными до следующего обращения к диску.
- При отключённой службе таблица правил остаётся в ядре и защита продолжает работать; новые события ограничены кольцом 512 (при переполнении — `DroppedEvents`, без потери блокировок).
- Драйвер не защищает от администратора системы (он может остановить службу, выгрузить драйвер, изменить правила).
- Точечные исключения и чёрные списки живут в памяти ядра и восстанавливаются службой из SQLite при подключении; если служба не запущена, действует последняя загруженная в драйвер конфигурация.

## Сборка и установка

Сборка (MSBuild + WDK 10.0.28000):

```powershell
& 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\MSBuild\Current\Bin\amd64\MSBuild.exe' `
  driver\FileGuardFilter\FileGuardFilter.vcxproj /p:Configuration=Debug /p:Platform=x64 /m /nologo /v:minimal
```

Результат: `driver\FileGuardFilter\build\Debug\FileGuardFilter.sys` (подписан тестовым сертификатом WDK, рядом `.cer`).

Установка/обновление (от имени администратора, при включённом `testsigning`):

```powershell
installer\install-driver.ps1 -SysPath driver\FileGuardFilter\build\Debug\FileGuardFilter.sys -Startup system
installer\install-driver.ps1 -Uninstall
```

Для обновления уже загруженного драйвера: остановить службу `FileGuardService` (или процесс `fileguard-service --console`), `sc stop FileGuardFilter` (или `fltmc unload FileGuardFilter`), скопировать новый `.sys` в `C:\Windows\System32\drivers\`, запустить службу драйвера.
