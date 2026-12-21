# Сборка и тестирование FileGuard

## Требования

- Windows 11 x64 (тестировалось на сборке 26300), включённый тестовый режим подписи: `bcdedit /set testsigning on` + перезагрузка, `Secure Boot` отключён. Без этого тестово подписанный драйвер не загрузится.
- Visual Studio Build Tools 2026 + WDK 10.0.28000 (подробности в `docs\ENVIRONMENT.md`).
- Rust stable (MSVC) 1.98+, Node.js, Python 3.15 (для интеграционных сценариев), Inno Setup 6 (`C:\Program Files (x86)\Inno Setup 6\ISCC.exe`).

## Сборка драйвера

```powershell
& 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\MSBuild\Current\Bin\amd64\MSBuild.exe' `
  driver\FileGuardFilter\FileGuardFilter.vcxproj /p:Configuration=Debug /p:Platform=x64 /m /nologo /v:minimal
```

Результат: `driver\FileGuardFilter\build\Debug\FileGuardFilter.sys` и `FileGuardFilter.cer` (тестовый сертификат WDK, которым подписан драйвер). Для Release-сборки замените `Configuration=Debug` на `Release`.

## Сборка Rust-компонентов

```powershell
cargo build --workspace                 # отладочная сборка (target\debug)
cargo build --release -p fileguard-service -p fileguard-gui
cargo test -p fileguard-protocol -p fileguard-core
```

Бинарники: `target\debug\fileguard-service.exe`, `target\debug\fileguard-gui.exe` (или `target\release\...`).

### Vendored eframe patch

`Cargo.toml` подключает локальную копию `eframe 0.38.1` из `vendor\eframe` через `[patch.crates-io]`. Патч минимальный: `EpiIntegration::post_rendering` получает флаг `make_visible`, и в `glow_integration.rs` / `wgpu_integration.rs` окно принудительно показывается после первого отрисованного кадра только если `ViewportBuilder.visible != Some(false)`. Сам eframe перед созданием окна всегда добавляет `with_visible(false)` (защита от белой вспышки), поэтому патч дополнительно запоминает исходный запрос приложения и возвращает его в сохранённый `ViewportBuilder`: обычный запуск показывает окно после первого кадра, а `--autostart` остаётся скрытым. Без этого upstream eframe игнорирует `with_visible(false)` и окно на мгновение появляется на экране при скрытом запуске `--autostart` (мигание при входе в систему). При обновлении eframe копию `vendor\eframe` нужно заменить исходниками новой версии и повторить патч (места помечены комментарием `FileGuard local patch`).

### Значок приложения и ресурсы GUI

Исходный логотип — `Центральная эмблема FileGuard на прозрачном фоне.png` в корне репозитория. Он не используется сборкой напрямую: скрипт `tools\make_icon.py` (Python 3 + Pillow) обрезает прозрачные поля, центрирует эмблему на квадратном холсте с полем 5 % и записывает `crates\fileguard-gui\assets\fileguard.ico` (кадры 16, 20, 24, 32, 40, 48, 64, 128, 256 px, 32-бит BMP), `crates\fileguard-gui\assets\icon_64.rgba` (64×64 RGBA без премультипликации для egui) и `crates\fileguard-gui\assets\icon_256.rgba` (256×256 RGBA для значка окна `app_icon()`):

```powershell
& 'C:\Program Files\Python315\python.exe' tools\make_icon.py
```

`crates\fileguard-gui\build.rs` находит `rc.exe` (переменная `RC` либо самый новый x64-инструментарий в `%ProgramFiles(x86)%\Windows Kits\10\bin\<версия>\x64\rc.exe`), компилирует `assets\fileguard.rc` (`1 ICON "assets\\fileguard.ico"`) в `%OUT_DIR%\fileguard_icon.res` и передаёт его MSVC-линкеру через `cargo:rustc-link-arg-bins=...` вместе с `/MANIFEST:EMBED` и `/MANIFESTUAC:level='asInvoker' uiAccess='false'`. Если `rc.exe` не найден, сборка выдаёт предупреждение, а значок exe не встраивается (сам GUI при этом собирается). Встроенный ресурс id 1 загружают трей (`LoadImageW`; попап — 64 px) и значки проводника, панели задач, Alt+Tab и ярлыков; в самом окне эмблема из `icon_64.rgba` рисуется в панели заголовка, шапках окон редактора/мастера и карточках уведомлений, а `ViewportBuilder::with_icon(app_icon())` получает крупный значок 256×256 из `icon_256.rgba`.

Диагностика трея: запуск GUI с переменной окружения `FILEGUARD_TRAY_DEBUG=1` пишет `%TEMP%\fileguard-gui-tray.log` (добавление значка, применение версии v4, события callback `NIN_POPUPOPEN`/`NIN_POPUPCLOSE`/клики, показ/скрытие попапа с координатами и причиной, команда меню, скрытие/восстановление окна, остановка потока трея).

## Установка для разработки

1. Установить драйвер (от имени администратора):

```powershell
installer\install-driver.ps1 -SysPath driver\FileGuardFilter\build\Debug\FileGuardFilter.sys -Startup demand
```

2. Запустить службу в консольном режиме или зарегистрировать службу Windows:

```powershell
# Вариант А: консольный режим (как в тестах)
Start-Process target\debug\fileguard-service.exe -ArgumentList '--console' -WindowStyle Hidden

# Вариант Б: служба Windows (LocalSystem, автозапуск)
installer\install-service.ps1 -Action install -ServiceExe target\debug\fileguard-service.exe
```

Внимание: одновременно может работать только один экземпляр службы (порт драйвера принимает одного клиента).

3. Запустить GUI (обычный запуск открывает главное окно; `--autostart` — скрытый запуск в трей, как при входе в систему):

```powershell
Start-Process target\debug\fileguard-gui.exe
Start-Process target\debug\fileguard-gui.exe -ArgumentList '--autostart'
```

Повторный запуск не создаёт второй экземпляр: обычный — показывает окно уже работающего GUI, `--autostart` — молча завершается.

## Обновление уже загруженного драйвера

Установленная служба защищает себя и драйвер (см. `docs\SECURITY.md`), поэтому ручные `sc stop`/`sc delete`/`fltmc unload` в обычном режиме отклоняются. Скрипты установки включают режим обслуживания (маркер `maintenance.flag`), сбрасывают DACL через `sc sdset` и снова применяют защиту перед запуском:

```powershell
# от имени администратора
installer\install-service.ps1 -Action prepare        # пауза сторожа, удаление и завершение FileGuardService
installer\install-driver.ps1 -SysPath driver\FileGuardFilter\build\Debug\FileGuardFilter.sys -Startup demand
```

Затем заново запустите службу (`--console` или `install-service.ps1 -Action install -ServiceExe ...`). Маркер обслуживания удалит служба при следующем запуске под SCM; в консольном режиме самозащита не применяется.

## Тесты

```powershell
# Полный набор (самоповышение через UAC), ~несколько минут; использует C:\FGTest, том E: (VHD)
powershell -ExecutionPolicy Bypass -File tests\run-tests.ps1

# Проверки ограничений для обычного пользователя (запускать БЕЗ прав администратора)
powershell -ExecutionPolicy Bypass -File tests\nonadmin-checks.ps1

# Сценарии (каждый самоповышается, создаёт свои правила и убирает их в finally)
powershell -ExecutionPolicy Bypass -File tests\scenarios\chrome-scenario.ps1
powershell -ExecutionPolicy Bypass -File tests\scenarios\python-scenario.ps1
powershell -ExecutionPolicy Bypass -File tests\scenarios\ask-scenario.ps1

# Демонстрационные правила и события для GUI (создаёт правила «Данные Chrome»,
# «Документы отдела», «Загрузки», «Личные файлы Python», «Публичные файлы»)
powershell -ExecutionPolicy Bypass -File tests\scenarios\demo-gui.ps1
powershell -ExecutionPolicy Bypass -File tests\scenarios\demo-cleanup.ps1
```

Подготовка фикстур: `tests\setup-fixture.ps1` (каталог `C:\FGTest`), `tests\setup-vhd.ps1` (виртуальный диск `E:`). Результаты основных тестов сохраняются в `tests\last-run.log`, `tests\last-run.json`, `tests\last-run.summary.txt` (полный набор — 253 проверки), проверок без администратора — в `tests\nonadmin-last-run.*` (48 проверок при установленной службе). Юнит-тесты: `cargo test --workspace` — 126 тестов (ядро 18, ABI 8, служба 19, GUI 81, включая проверку встроенного звукового WAV, логики уведомлений, паузы обратного отсчёта при наведении и простое (`advance_notif_visibility`, `GetLastInputInfo`), их стопки по высоте рабочей области и однократной отрисовки при свёрнутом окне, разбора `--autostart`, `--settings`, `--apply-settings`, `--rule-editor`, `--rule-wizard`, `--apply-rule` и `--apply-notif-action`, шагов мастера и пропуска этапа приложений для «Запретить всем», сообщения активации трея, вкладок редактора/настроек, добавления приложений, исключений «приложение + объект» (в том числе в режиме «Запретить всем»), самопропуска процессов `fileguard-gui.exe`/`fileguard-service.exe`, покрытия листинга каталога операцией чтения, разрешения имён программ для значков и прав приложений, списка пропущенных уведомлений (дедупликация, лимит, скрытие ask-дублей), значков навигации и прокрутки таблицы событий, 256-px значка окна `app_icon()`, палитр светлой и тёмной темы `theme.rs`, а также службы: форматирование и фильтрация событий журнала Windows `FileGuard`, ограничение частоты, расчёт срока хранения и очистка `events`/`audit_log`).

Особенности PowerShell 5.1: скрипты с кириллицей должны быть в UTF-8 **с BOM** (в том числе `installer\install-service.ps1`, который выполняется установщиком); вывод нативных утилит с перенаправлением stderr требует `$ErrorActionPreference = 'Continue'` или `cmd /c ... 2>nul`.

## Сборка установщика

```powershell
powershell -ExecutionPolicy Bypass -File installer\build-installer.ps1
```

Скрипт собирает release-бинарники, копирует их вместе с драйвером, сертификатом и скриптами установки в `installer\payload\`, проверяет, что `.sys` подписан прилагаемым `.cer`, и запускает `ISCC.exe`. Версия приложения читается из `Cargo.toml` (`[workspace.package] version`) и передаётся установщику как `/DAppVersion=<версия>`. Результат — `installer\output\FileGuard-Setup-<версия>.exe`. Звуковой сигнал (`crates\fileguard-gui\assets\alert.wav`) и значок (`crates\fileguard-gui\assets\fileguard.ico`, ресурс id 1) встраиваются в `fileguard-gui.exe` (первый — через `include_bytes!`, второй — через `rc.exe`/линкер), поэтому в payload отдельными файлами не входят; GUI имеет манифест `asInvoker` и работает как клиент службы; отдельное окно настроек (`--settings`), редактор правил (`--rule-editor`) и мастер быстрого создания правила (`--rule-wizard`) открываются без повышения прав, а UAC запрашивается только при сохранении: запускаются повышенные помощники `--apply-settings` (настройки), `--apply-rule <request.json> <result-file>` (правило) и `--apply-notif-action <request.json> <result-file>` (разрешение обычной блокировки из уведомления или списка пропущенных) через `ShellExecuteW("runas")`. Для значка установщика `fileguard.ico` дополнительно копируется в `installer\payload\fileguard.ico`: `FileGuard.iss` задаёт `SetupIconFile=payload\fileguard.ico` (значок установщика) и `UninstallDisplayIcon={app}\bin\fileguard-gui.exe` (значок деинсталлятора и «Приложения и возможности»); ярлыки «Пуск» и рабочего стола указывают на exe и получают его встроенный значок.

Установка (требует прав администратора): запуск `FileGuard-Setup-<версия>.exe` (или `FileGuard-Setup-<версия>.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART`). Установщик:

1. останавливает GUI, включает режим обслуживания (`maintenance.flag`), сбрасывает DACL и удаляет/завершает консольный экземпляр службы и предыдущую `FileGuardService`;
2. устанавливает драйвер `FileGuardFilter` (тип запуска `system`, ужесточённый DACL до запуска), добавляет сертификат в `TrustedPublisher` и `Root`;
3. регистрирует и запускает службу `FileGuardService` (`LocalSystem`, автозапуск `auto`, `failure actions` + `failureflag`, ужесточённый DACL до запуска), создаёт `C:\ProgramData\FileGuard` с защищённым ACL; служба при старте снимает маркер обслуживания и включает самозащиту;
4. копирует GUI в `C:\Program Files\FileGuard\bin`, создаёт ярлыки;
5. регистрирует автозагрузку GUI в 64-битном `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` (значение `FileGuard` = `"<app>\bin\fileguard-gui.exe" --autostart`, флаг `uninsdeletevalue`).

Шаги [Code] установщика (`RunPs`) запускают PowerShell через `ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe')`; ошибка любого шага прерывает установку (в тихом режиме — записью в `/LOG=<файл>`). Проверка после установки: служба `FileGuardService` в состоянии `RUNNING` (`sc query FileGuardService`), драйвер `FileGuardFilter` — `RUNNING`, `get_service_info` возвращает `self_protected=true`, `autostart=true` и ожидаемую `autostart_command`, RPC `get_overview` возвращает `driver.connected=true`, `driver.abi_version=5`, блокировка и точечные исключения работают.

Удаление: «Параметры → Приложения» или `unins000.exe` в каталоге установки (можно тихо: `unins000.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART`) — завершает GUI, удаляет значение автозагрузки, переводит службу в режим обслуживания (маркер, сброс DACL через `sc sdset`, удаление и завершение процесса — служба не принимает `STOP`), снимает драйвер и сертификат, удаляет `C:\ProgramData\FileGuard`.

## Версионирование

Единственный источник версии приложения — `Cargo.toml`:

```toml
[workspace.package]
version = "X.Y.Z"   # текущая версия; поднимается tools\bump-version.ps1
```

Все крейты используют `version.workspace = true`, поэтому GUI и служба получают номер из `CARGO_PKG_VERSION` (GUI показывает его в боковой панели, служба возвращает в ответе `ping` и пишет в журнал при старте). Установщик не хранит собственную копию: `build-installer.ps1` читает версию из `Cargo.toml` и передаёт её ISCC как `/DAppVersion=<версия>`; в `FileGuard.iss` остаётся только запасное значение на случай ручного запуска ISCC.

**Правило: каждое изменение проекта сопровождается повышением версии.** Перед коммитом:

```powershell
powershell -ExecutionPolicy Bypass -File tools\bump-version.ps1 -Bump patch   # исправление
powershell -ExecutionPolicy Bypass -File tools\bump-version.ps1 -Bump minor   # новая возможность
powershell -ExecutionPolicy Bypass -File tools\bump-version.ps1 -Bump major   # несовместимое изменение
# либо явно: ... -Version 1.2.3
```

Скрипт обновляет `Cargo.toml`, запасное значение в `installer\FileGuard.iss` и `Cargo.lock` (`cargo update --workspace --offline`). После этого добавьте запись в `CHANGELOG.md` и пересоберите установщик (`installer\build-installer.ps1`) — имя файла и `AppVersion` в «Приложениях и возможностях» будут соответствовать новой версии. Версия драйвера (`FG_ABI_VERSION`) версионируется отдельно и меняется только при изменении ABI.

## Структура данных

- `C:\ProgramData\FileGuard\fileguard.db` — база SQLite (WAL), таблицы `rules`, `rule_paths`, `rule_processes`, `rule_deny_processes`, `rule_exceptions`, `events`, `audit_log`, `meta`.
- `C:\ProgramData\FileGuard\fileguard-service.log` — журнал службы (в т.ч. строки `[EventLog FileGuard/<id>/<LEVEL>]`, если запись в журнал Windows временно недоступна).
- `C:\ProgramData\FileGuard\eventlog-backup.evtx` — резервная копия старых записей канала Windows `FileGuard`, создаваемая при очистке по сроку хранения (если очистка не удалась, копия остаётся для ручного восстановления).
- `C:\ProgramData\FileGuard\maintenance.flag` — временный маркер режима обслуживания (создаётся скриптами установки на время обновления/удаления и удаляется службой при старте под SCM).
- Доступ к каталогу и файлам — только SYSTEM и Administrators.
- Автозагрузка GUI: `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, значение `FileGuard` (64-битное представление) = `"C:\Program Files\FileGuard\bin\fileguard-gui.exe" --autostart`.
