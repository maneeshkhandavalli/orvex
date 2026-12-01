# Orvex — Session Handover

_Last updated: 2026-12-01. Written at the end of the first build session._

## TL;DR

Orvex v0.1.0 builds, runs and is pushed to `main` on
https://github.com/maneeshkhandavalli/orvex (latest commit `9726dd5`). Both Windows
installers are built. All manual tests have passed **except the "start at sign-in"
test**, which the user is running now (reinstall → enable in Settings → restart).
The next step is setting up CI and the release workflow (step 2 below).

## What was done

### 1. Built the app from scratch
- **Toolchain installed via winget:** rustup (stable 1.100, MSVC) and the VS 2022 Build Tools C++ workload.
- **Scaffold:** Tauri 2 + React 19 + TypeScript + Vite, organized as a Cargo workspace.
- **`crates/orvex-core`** (engine, no UI code):
  - Authenticode verification through WinVerifyTrust: embedded signatures, catalog signatures (most Windows files), MSIX package signatures, signer names, and tamper detection.
  - Startup persistence enumeration: Run/RunOnce keys (HKCU, HKLM, WOW64), Startup folders with `.lnk` parsing, scheduled tasks (`schtasks /query /xml`), auto-start services (including svchost `ServiceDll`), Winlogon Shell/Userinit, and IFEO Debugger hijacks. Disable/restore keeps a backup.
  - Heuristics (`heuristics.rs`): disguised extensions, right-to-left-override names, system-binary masquerading, crack/keygen naming, risky locations, packers/entropy, suspicious command lines (encoded PowerShell, certutil, mshta, regsvr32, rundll32, bitsadmin), Office-spawns-shell, and suspicious ports.
  - Risk scoring (`risk.rs`): indicators sum to a 0–100 score and a level (Clean/Low/Medium/High/Critical, plus Trusted). The word "safe" is never used.
  - Also: processes (sysinfo), TCP v4/v6 connections (GetExtendedTcpTable), Mark-of-the-Web reading, quarantine (XOR-encoded, restore re-applies the download mark, refuses the Windows dir), trust/block list by SHA-256, and SQLite history (`store.rs`).
  - Examples: `examples/inspect.rs` (CLI file inspector) and `examples/smoke.rs` (full scan of this machine).
- **`src-tauri`:**
  - IPC commands (`commands.rs`), tray menu, notifications, autostart (`--background` flag), single-instance, and close-to-tray.
  - Monitors (`monitor.rs`): launch-time startup scan, new-process poll every 4s, startup-change diff every 90s, and a Downloads folder watcher (`notify`).
- **`src/` (UI):** pages for Overview, Startup, Downloads, Inspect (drag and drop), Processes, Network, Quarantine (plus the trust list), History and Settings.

### 2. Verified
- 29 unit tests pass; clippy is clean apart from 3 `sort_by_key` style suggestions; `tsc` is clean.
- **Real scan of this PC:** about 161 startup items in about 5s (1 Low: Free Download Manager, unsigned), about 400 processes, and about 90 connections.
- **Crafted samples:** tampered `explorer.exe` scored Critical 90, fake `svchost.exe` in Temp Critical 100, `invoice.pdf.exe` with an internet mark Critical 98.
- The live Downloads watcher and process monitor both alerted correctly.
- **False positive fixed:** MSIX/Store apps were flagged as "unsigned"; they now show as `PackageSigned`.

### 3. Release preparation
- **License:** Apache-2.0 (GitHub's LICENSE file kept), plus `license`/`repository` fields in all manifests.
- **Repo review:** no secrets or personal data found. `.gitignore` now also covers `.env*`, signing certificates (`*.pfx`, `*.pem`, …) and `*.db`.
- **Commits pushed to `origin/main`:**
  - `f3eeafc`: the full app, committed on top of GitHub's initial commit (no force push).
  - `9726dd5`: bundle identifier changed from `dev.orvex.app` to `io.github.maneeshkhandavalli.orvex`. `.app` clashes with macOS bundles, and changing it before any release avoids migrating user data later.
- **`npm run tauri build` succeeds with no warnings:**
  - `target\release\bundle\nsis\Orvex_0.1.0_x64-setup.exe` (2.6 MB)
  - `target\release\bundle\msi\Orvex_0.1.0_x64_en-US.msi` (3.6 MB)
  - The installers are **unsigned**, so SmartScreen will warn.

### 4. Manual testing by the user (installed build)
- Passed: install, Start menu and tray, close-to-tray and Quit, Inspect, quarantine/restore/delete, disable/re-enable startup item, terminate process, trust/block list, uninstall.
- **In progress:** "Start Orvex when I sign in". Reinstall, enable it, restart, and confirm Orvex starts hidden in the tray and runs the startup check.

## What is left (in priority order)

1. **Confirm the startup test result** with the user. If it failed, check:
   - `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` for the Orvex entry with `--background`;
   - `tauri-plugin-autostart` in `src-tauri/src/lib.rs`;
   - `monitor::start` and the `scan_on_launch` setting.
2. **CI and releases (GitHub Actions):**
   - On push/PR: `cargo test -p orvex-core`, `cargo clippy`, `npx tsc --noEmit`, and a build.
   - On a `v*` tag: build the installers on `windows-latest` and attach them, with SHA-256 checksums, to a **draft** release.
3. **Fix the misleading overview headline.** `src/pages/Overview.tsx` merges `flagged || data.detections_7d`, so it says "2 items flagged" while the startup tile says 0. Show startup findings and recent detections as separate statements.
4. **App icon:** replace the default Tauri icon. Run `npx tauri icon <1024px.png>` with a square PNG of the Orvex shield (see `Logo` in `src/icons.tsx`).
5. **Tag `v0.1.0` as a pre-release.** Release notes must say: alpha, unsigned, no blocking at launch, and use alongside Defender.
6. **Code signing:** apply to the SignPath Foundation (free for open source; approval takes weeks), or check Azure Trusted Signing eligibility.
7. **Features after the release:**
   - Browser extension audit, and detection of processes reading browser cookie/session stores (this is the Discord/Instagram theft vector).
   - Archive (zip/7z/iso) inspection.
   - Opt-in hash reputation.
   - ETW instead of polling.
   - Linux support (`platform/linux`).

## Known issues and limitations
- No pre-execution blocking (that needs a kernel minifilter); detection happens within about 4s of a process starting.
- TCP only; no UDP or DNS yet.
- Elevated processes and HKLM changes need Orvex to run as administrator.
- Old dev data folder `%LOCALAPPDATA%\dev.orvex.app` is orphaned and safe to delete.
- **Process detections are recorded once per path per session.** `alerted` in `engine.rs` lives in memory, so after a restart the same risky item alerts again. This is intended.

## Environment notes and gotchas (this PC)
- Windows 11 **Home**, so Windows Sandbox and Hyper-V are unavailable; test installers on the host or in a VirtualBox VM.
- Cargo is at `~/.cargo/bin`, which is **not** on Git Bash's PATH. Use `export PATH="$HOME/.cargo/bin:$PATH"` or the full path.
- Windows PowerShell 5.1:
  - `Get-Content`/`Set-Content` rewrite files in ANSI and mangle UTF-8 (em dashes). Edit files with editor tools or Python instead.
  - Piping a here-string into `py -3 -` opens the Python REPL instead of running the script. Write the script to a file and run that file.
- The machine runs low on memory. A long-lived `npm run tauri dev` was killed once, and release builds (LTO, `codegen-units = 1`) take about 3–7 minutes.
- Dev builds compile `sha2` and `orvex-core` with optimizations (workspace `Cargo.toml`) so scans stay fast.
- **Verify UI changes by screenshot:** a scratchpad PowerShell script captured the Orvex window with `CopyFromScreen` and clicked by window-relative coordinates. Recreate it if needed; it is not part of the repo.

## Useful commands
```sh
npm install
npm run tauri dev                         # dev app (hot reload)
npm run tauri build                       # installers -> target/release/bundle
cargo test -p orvex-core                  # engine tests
cargo clippy --workspace --all-targets
npx tsc --noEmit
cargo run -p orvex-core --release --example inspect -- <file>
cargo run -p orvex-core --release --example smoke
```
