# Orvex

**An open-source security companion for Windows that checks what runs on your computer and explains why something looks risky.**

Orvex exists because of a real incident: a cracked application quietly got administrator access to a Windows laptop, and the malware it brought along took over Discord and Instagram accounts. Antivirus "scan complete, no threats" screens didn't help the owner understand what had happened or what to do. Orvex is meant to catch that kind of thing earlier and to *explain* it.

> Orvex is early-stage software. It complements Windows Security (Microsoft Defender) and does not replace it. Keep Defender on.

## Download

**[⬇ Download Orvex from GitHub Releases](https://github.com/maneeshkhandavalli/orvex/releases)**

| | |
| --- | --- |
| **Channel** | Alpha pre-release (0.x). Expect rough edges and false positives. |
| **Windows** | Windows 11, 64-bit. Windows 10 64-bit is expected to work but is untested. |
| **Architecture** | x64 only. ARM64 is not supported yet. |
| **Also needs** | Microsoft Edge WebView2. It's preinstalled on Windows 11, and the installer downloads it if missing. |
| **Signing** | **Unsigned.** Windows SmartScreen will warn that the publisher is unknown. See [Verify your download](#verify-your-download). |

> [!IMPORTANT]
> Orvex **complements Microsoft Defender; it does not replace it.** Keep Windows Security turned on. Orvex can't block a program before it starts (see [Limitations](#limitations-honest-list)).

Each release has three files: two installers (pick one) and `SHA256SUMS.txt`.

| Installer | Installs for | Admin rights | Location | Choose it if |
| --- | --- | --- | --- | --- |
| `Orvex_<version>_x64-setup.exe` (NSIS) | you | not needed | `%LOCALAPPDATA%\Orvex` | You're installing on your own PC. **Recommended.** |
| `Orvex_<version>_x64_en-US.msi` | all users | required | `C:\Program Files\Orvex` | You manage a shared PC or deploy with tools that expect MSI. |

Install only one. Installing both gives you two separate copies.

## Install

1. Download one installer and `SHA256SUMS.txt` from the [Releases page](https://github.com/maneeshkhandavalli/orvex/releases). Releases are marked **Pre-release** while Orvex is in alpha.
2. [Verify the download](#verify-your-download) before running it.
3. Run the installer:
   - **NSIS (`-setup.exe`):** double-click and follow the steps. No admin prompt.
   - **MSI (`.msi`):** double-click and approve the administrator prompt. For silent deployment: `msiexec /i Orvex_<version>_x64_en-US.msi /qn`.
4. If SmartScreen shows **"Windows protected your PC"**, that's expected for unsigned software. Once the checksum matches, choose **More info → Run anyway**. If the checksum doesn't match, delete the file and don't run it.
5. Open Orvex from the Start menu. To have it start with Windows, turn on **Settings → Start Orvex when I sign in**.

### Finding Orvex in the tray

Closing the window doesn't quit Orvex. It keeps monitoring from the system tray (the notification area next to the clock). **Windows hides new tray icons by default**, so Orvex may be under the **^ Show hidden icons** arrow rather than next to the clock.

- **Left-click** the icon to open Orvex. **Right-click** it for **Open Orvex**, **Run startup check** and **Quit Orvex**.
- To keep it visible on Windows 11: **Settings → Personalization → Taskbar → Other system tray icons**, then turn on **Orvex**. You can also drag the icon from the hidden-icons menu onto the taskbar.
- When Orvex starts with Windows, it starts hidden in the tray and runs its startup check there.

**Updating:** from v0.2.0, Orvex updates itself. When a new version is published, a bar at the top of the window offers **install and restart**, and **Settings → updates → check now** looks straight away. Every update is signature-checked before it runs. v0.1.0 has no updater, so download v0.2.0 once by hand.

**Uninstall:** Windows **Settings → Apps → Installed apps → Orvex → Uninstall**. Your history, quarantine and trust list stay in `%LOCALAPPDATA%\io.github.maneeshkhandavalli.orvex`. Restore anything you need from quarantine first, then delete that folder to remove them.

## Verify your download

Releases are unsigned for now, so check the files before you run them. There are two independent checks; doing both is best.

**1. Checksum: is this exactly the file that was published?** In PowerShell, in your Downloads folder:

```powershell
$file = "Orvex_0.1.0_x64-setup.exe"   # the installer you downloaded
$expected = ((Select-String -Path .\SHA256SUMS.txt -SimpleMatch $file).Line -split '\s+')[0]
$actual = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
if ($expected -and $actual -eq $expected) { "OK: checksum matches" } else { "MISMATCH: do not install" }
```

On Linux, macOS or WSL: `sha256sum -c SHA256SUMS.txt --ignore-missing`.

**2. Build provenance: was it built by Orvex's release workflow?** With the [GitHub CLI](https://cli.github.com) installed and signed in (`gh auth login`):

```powershell
gh attestation verify .\Orvex_0.1.0_x64-setup.exe `
  --repo maneeshkhandavalli/orvex `
  --signer-workflow maneeshkhandavalli/orvex/.github/workflows/release.yml `
  --source-ref refs/tags/v0.1.0
```

`Verification succeeded!` means the file was built on GitHub's hosted runners, by this repository's `release.yml`, from the `v0.1.0` tag. Change the file name and tag for other versions. Each release's notes include the exact commands. Attestations are also listed at [github.com/maneeshkhandavalli/orvex/attestations](https://github.com/maneeshkhandavalli/orvex/attestations).

### Checksums vs provenance vs code signing

| | SHA-256 checksum | Build provenance (attestation) | Authenticode code signing |
| --- | --- | --- | --- |
| **Answers** | Is my file identical to the published one? | Which repository, workflow and tag built this file? | Which publisher signed this file? |
| **How** | A hash published next to the installers | A [SLSA](https://slsa.dev) provenance statement signed through [Sigstore](https://www.sigstore.dev) with a short-lived certificate tied to the GitHub Actions workflow, and logged publicly | A certificate from a certificate authority, embedded in the `.exe`/`.msi` |
| **Checked by** | You (`Get-FileHash`) | You (`gh attestation verify`) | Windows, automatically (UAC, SmartScreen) |
| **Protects against** | Corrupted or swapped downloads | Files built anywhere other than this repo's release pipeline, including a maintainer's PC | Unknown publishers; builds SmartScreen reputation over time |
| **Limits** | Only as trustworthy as the page you got the hash from | Says *where* it was built, not that the code is free of bugs | Says *who* signed, not how it was built |
| **Orvex today** | ✅ Every release | ✅ Every release | ❌ Not yet, so SmartScreen warns |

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

All analysis happens locally. Orvex has no telemetry and no cloud lookups. Its only network request is the update check: shortly after start-up and once a day it asks GitHub's public API for the newest published Orvex release, sending nothing about your device. Turn it off in **Settings → Check for updates automatically**. Updates are installed only when you click **install and restart**, and only if their signature matches the key built into Orvex. Revocation checks use only the local certificate cache. Your history, quarantine and trust list live in `%LOCALAPPDATA%\io.github.maneeshkhandavalli.orvex`.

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

## Making a release (maintainers)

Pushing a `v*` tag runs `.github/workflows/release.yml`. It builds both installers, writes `SHA256SUMS.txt`, signs build-provenance attestations, and creates a **draft** GitHub release that a maintainer reviews and publishes by hand. The step-by-step checklist is in [docs/RELEASING.md](docs/RELEASING.md).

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
