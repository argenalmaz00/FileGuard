# История версий FileGuard

Формат — [SemVer](https://semver.org/lang/ru/): `major.minor.patch`. Единственный источник версии — `Cargo.toml` (`[workspace.package] version`); при каждом изменении версия повышается скриптом `tools\bump-version.ps1`, запись добавляется в этот файл, установщик пересобирается (`installer\build-installer.ps1`).

## 0.2.0 — 2026-12-20

### Добавлено
- Единый источник версии приложения (`Cargo.toml`, `[workspace.package] version`): GUI показывает её в боковой панели, служба возвращает в `ping` и пишет в журнал, установщик получает её при сборке через `/DAppVersion`.
- `tools\bump-version.ps1` — повышение версии (`-Bump patch|minor|major` или `-Version X.Y.Z`) с обновлением `Cargo.toml`, `installer\FileGuard.iss` и `Cargo.lock`.
- `CHANGELOG.md` и `AGENTS.md` — история версий и обязательное правило повышать версию при каждом изменении.

### Изменено
- `installer\build-installer.ps1` читает версию из `Cargo.toml`; имя установщика — `FileGuard-Setup-<версия>.exe`.
- Документация: версия и порядок её повышения описаны в `README.md` и `docs\BUILD.md`.

## 0.1.0 — 2026-12-20

- Первая версия: драйвер-минифильтр `FileGuardFilter` (C, WDK, ABI v4), служба `FileGuardService` (Rust, SQLite, IPC), GUI `fileguard-gui` (egui, русский язык), установщик Inno Setup, интеграционные и сценарные тесты.
- Эмблема FileGuard как значок приложения (exe, окно, панель задач, ярлыки, установщик, деинсталлятор), системный трей с подсказкой-статусом и меню, звуковой сигнал.
