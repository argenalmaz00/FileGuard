# Правила сопровождения FileGuard

- **Каждое изменение сопровождается повышением версии приложения.** Перед коммитом выполните `powershell -ExecutionPolicy Bypass -File tools\bump-version.ps1 -Bump patch|minor|major` (или `-Version X.Y.Z`) и добавьте запись в `CHANGELOG.md`. SemVer: исправление — `patch`, новая возможность — `minor`, несовместимое изменение — `major`.
- Единственный источник версии — `Cargo.toml` (`[workspace.package] version`). Не дублируйте номер версии в коде: GUI и служба берут его из `CARGO_PKG_VERSION`, установщик — из этого же значения при сборке.
- После повышения версии пересоберите release и установщик: `powershell -ExecutionPolicy Bypass -File installer\build-installer.ps1`; имя файла — `FileGuard-Setup-<версия>.exe`.
- Коммит должен включать изменение версии и запись в `CHANGELOG.md`.
- Версия ABI драйвера (`FG_ABI_VERSION`) версионируется отдельно и меняется только при изменении структур/протокола драйвер↔служба.
