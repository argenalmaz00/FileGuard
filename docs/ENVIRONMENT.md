# Окружение разработки FileGuard

Дата установки: 19.12.2026. Перезагрузка не выполнялась.

## Система

| Параметр | Значение |
|---|---|
| ОС | Windows 11 Pro, версия 26H2, сборка 26300.9807 |
| Тип | Виртуальная машина Hyper-V (x64) |
| Secure Boot | отключён (`UEFISecureBootEnabled = 0`) |
| Тестовая подпись | включена в BCD (`bcdedit /set testsigning on`) — начнёт действовать после следующей перезагрузки |

> Перезагрузка не выполнялась. До перезагрузки загрузка тестово подписанных драйверов в ядро невозможна
> (текущая загрузка идёт без `testsigning`). После перезагрузки в углу рабочего стола появится водяной знак
> «Тестовый режим».

## Установленные компоненты

### Драйверы (C / WDK)

- **Windows Driver Kit (WDK) 10.0.28000.3231** — `C:\Program Files (x86)\Windows Kits\10` (km-заголовки, библиотеки, `inf2cat`, `infverif`, `stampinf`, отладчики).
- **Windows SDK 10.0.28000** (установлен вместе с компонентом VS; ранее уже был SDK 10.0.26100.9457).
- **Visual Studio Build Tools 2026 18.13.2** (`C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools`), MSVC 14.52, платформенные наборы инструментов:
  - `WindowsKernelModeDriver10.0`
  - `WindowsUserModeDriver10.0`
  - `WindowsApplicationForDrivers10.0`
  - `v145`
- Компоненты VS (через VS Installer):
  - `Component.Microsoft.Windows.DriverKit.BuildTools` — WDK Visual Studio Build Tools integration
  - `Microsoft.VisualStudio.Component.Windows11SDK.28000` — Windows SDK 10.0.28000
  - `Microsoft.VisualStudio.Component.VC.Runtimes.x86.x64.Spectre` — Spectre-библиотеки
- WDK-задачи сборки: `C:\Program Files (x86)\Windows Kits\10\build\10.0.28000.0\bin\Microsoft.DriverKit.Build.Tasks.18.0.dll`
  (устанавливаются функцией `OptionId.WDKVisualStudioDev18`; пришлось запускать установщик WDK повторно после установки VS-компонента).

### Rust

| Компонент | Версия |
|---|---|
| Rust stable (по умолчанию) | 1.98.1 (`x86_64-pc-windows-msvc`) |
| Rust nightly | 1.103.0-nightly (2026-12-18), компоненты: `rust-src`, `rustfmt`, `clippy` |
| cargo-wdk | 0.2.0 (расширение `cargo wdk new/build/clean`) |
| cargo-make | 0.37.24 (`cargo make` / `makers`) |
| LLVM / libclang | 23.1.3, `C:\Program Files\LLVM\bin` (добавлен в системный PATH) |

Для сборки Rust-драйвера через `windows-drivers-rs` в новой консоли нужно:

```powershell
$env:RUSTUP_TOOLCHAIN = "nightly"
$env:LIBCLANG_PATH = "C:\Program Files\LLVM\bin"   # в новых консолях PATH уже содержит LLVM
cargo wdk build --target-arch amd64 --target-platform desktop
```

### Прочее

- Node.js v27.0.0-alpha.0.4.0 / npm 12.2.3 — уже были установлены в системе.
- Inno Setup 6 (`ISCC.exe`) — уже установлен (для будущего установщика).
- Git — уже установлен.
- Шоколад (Chocolatey) использовался для установки LLVM.

## Проверка инструментов (реальные тесты сборки)

1. **C-драйвер WDM через MSBuild + WDK** (временный проект `smoke`, вне репозитория):
   - `msbuild smoke.vcxproj /p:Platform=x64` с `PlatformToolset=WindowsKernelModeDriver10.0`, `DriverType=WDM`, `WindowsTargetPlatformVersion=10.0.28000.0`.
   - Результат: `smoke.sys` (6936 байт) собран и подписан тестовым сертификатом WDK (exit code 0).
2. **Rust KMDF-драйвер через `cargo wdk`** (временный проект `rust-smoke`):
   - `cargo wdk new --kmdf` → `cargo wdk build --target-arch amd64 --target-platform desktop`.
   - Результат: `rust_smoke.sys` (12288 байт) скомпилирован (bindgen + WDK + линковка работают).
   - Этап упаковки INX/INF остановился на `infverif` — это ожидаемо: шаблон `cargo wdk new` содержит
     placeholder-INF без Provider/Class/ClassGuid. Для реального драйвера INF нужно заполнить.

## Что не проверено и требует перезагрузки

- Загрузка драйвера в ядро (`sc create` / `sc start`, `fltmc`) — тестовая подпись активируется только после
  перезагрузки. Перезагрузка не выполнялась по условию задачи.
- Для постоянного использования в проекте потребуется собственный тестовый сертификат (`makecert` / `New-SelfSignedCertificate`),
  добавление его в доверенные корневые центры и подпись `.sys`/`.cat` перед установкой драйвера.
