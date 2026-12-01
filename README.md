# Orvex

**An open-source security companion for Windows that checks what runs on your computer and explains why something looks risky.**

Orvex exists because of a real incident: a cracked application quietly got administrator access to a Windows laptop, and the malware it brought along took over Discord and Instagram accounts. Antivirus "scan complete, no threats" screens didn't help the owner understand what had happened or what to do. Orvex is meant to catch that kind of thing earlier and to *explain* it.

> Orvex is early-stage software. It complements Windows Security (Microsoft Defender) and does not replace it. Keep Defender on.

## What it does

| Area | What Orvex checks |
| --- | --- |
| **Startup security** | Registry Run/RunOnce keys (HKCU, HKLM, WOW64), Startup folders (including `.lnk` targets), scheduled tasks, auto-start services (including svchost `ServiceDll`s), Winlogon Shell/Userinit tampering, and Image File Execution Options hijacks. Runs on every launch. |
| **Downloaded apps** | Watches your Downloads folder and inspects new programs, installers, scripts, shortcuts and archives once they finish downloading, before you open them. |
| **Application trust** | Authenticode signatures (embedded **and** Windows catalog), signer names, MSIX package signatures, tampered signatures, Mark-of-the-Web origin, disguised extensions (`invoice.pdf.exe`, RTL-override), system-binary masquerading (`svchost.exe` in AppData), packers/high-entropy code, risky locations, cracked-software naming, and suspicious command lines (encoded PowerShell, `certutil`/`mshta`/`regsvr32` abuse…). |
| **Live monitoring** | New-process watcher with alerts for high-risk programs, Office-spawns-shell detection, new/modified startup entries compared against a baseline, and a TCP connection table mapped to processes. |
| **Threat response** | Quarantine (moved and encoded so it can't run; restore keeps the download mark), terminate process (refuses critical Windows processes), disable/re-enable startup items with backups, and a per-hash trust/block list. |
| **History** | Local SQLite timeline of scans, detections, downloads and your actions. |

Every verdict is a **0–100 score built from individual indicators**, each with a plain-language explanation. Signed and catalog-verified files earn negative (trust) weight, so one weak signal never flags something on its own. Orvex never says a file is "safe". The best result is "No risk indicators found".

## Privacy

All analysis happens locally. Orvex makes no network requests, has no telemetry and no cloud lookups. Revocation checks use only the local certificate cache. Your history, quarantine and trust list live in `%LOCALAPPDATA%\io.github.maneeshkhandavalli.orvex`.

## Architecture

```
orvex/
├─ crates/orvex-core/       Platform-aware engine (no UI dependencies)
│  ├─ inspect.rs            File inspection + cache + trust rules
│  ├─ heuristics.rs         Path / name / command-line / process-tree heuristics
│  ├─ risk.rs               Indicator → score → explainable verdict
│  ├─ pe.rs, lnk.rs         Minimal PE and Shell Link parsers (read-only)
│  ├─ cmdline.rs            Resolve "what does this command actually run"
│  ├─ quarantine.rs, store.rs
│  ├─ engine.rs             Orchestration used by the app
│  └─ platform/windows/     WinVerifyTrust + catalogs, persistence enumeration,
│                           GetExtendedTcpTable, Mark-of-the-Web
├─ src-tauri/               Tauri shell: IPC commands, tray, notifications,
│                           background monitors (process / startup / downloads)
└─ src/                     React + TypeScript UI
```

`orvex-core` compiles on Linux and macOS with stubbed platform functions, so the engine, heuristics and UI can be developed anywhere. Adding real Linux support (systemd units, cron, autostart `.desktop` files, package-manager provenance) means implementing `platform/linux`.

## Building

Prerequisites (Windows 11): [Rust](https://rustup.rs), Node.js 20+, Visual Studio 2022 Build Tools with the "Desktop development with C++" workload, and WebView2 (preinstalled on Windows 11).

```sh
npm install
npm run tauri dev        # run in development
npm run tauri build      # produce MSI / NSIS installers in target/release/bundle
cargo test -p orvex-core # engine unit tests
```

Inspect files from the command line, which is handy when tuning heuristics:

```sh
cargo run -p orvex-core --release --example inspect -- C:\path\to\file.exe
cargo run -p orvex-core --release --example smoke     # full scan of this machine
```

Run Orvex as administrator to change machine-wide startup entries and to see details of elevated processes.

## Keyboard

The interface is built like a terminal session and can be driven entirely from the keyboard:

| Keys | Action |
| --- | --- |
| `Alt+1` … `Alt+9` | Switch tabs (overview, startup, downloads, inspect, processes, network, quarantine, history, settings) |
| `Ctrl+K` or `:` | Command palette: navigate, run the startup check, inspect a file |
| `/` | Focus the filter on the current page (`Esc` clears it) |
| `Tab`, `Enter` | Move through rows and open the detail pane |
| `Esc` | Close the detail pane or palette |

## Releases

Pushing a `v*` tag runs `.github/workflows/release.yml`. It builds the NSIS and MSI installers on Windows and attaches them, with `SHA256SUMS.txt`, to a **draft** GitHub release, which a maintainer reviews and publishes by hand. Release notes come from `docs/release-notes/<tag>.md`. The tag must match the version in `package.json` and `src-tauri/tauri.conf.json`.

## Limitations (honest list)

- **No pre-execution blocking yet.** Stopping a program at the moment it launches requires a signed kernel minifilter driver. Today Orvex inspects downloads on arrival and detects risky processes within a few seconds of starting.
- **No reputation lookups.** Hash reputation (e.g. an opt-in VirusTotal/MalwareBazaar check) is on the roadmap but will always be opt-in.
- Archives are flagged by origin but not yet unpacked and inspected.
- Network monitoring covers TCP; UDP and DNS are not yet included.
- Heuristics can't catch everything a determined attacker does, and no single scan proves a system is clean.

## Roadmap

- Opt-in hash reputation, with the privacy trade-off explained in the UI
- Archive (zip/7z/iso) content inspection
- ETW-based process and network events instead of polling
- Browser extension and credential-store tamper checks (session-token theft is how the Discord/Instagram takeovers happen)
- Linux support (`platform/linux`), then macOS
- Signed releases and auto-update

See [docs/PROJECT_CONTEXT.md](docs/PROJECT_CONTEXT.md) for the full product vision.

## License

Orvex is licensed under the [Apache License 2.0](LICENSE).
