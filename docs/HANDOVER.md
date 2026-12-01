# Orvex — Session Handover

_Last updated: 2026-12-01, end of the second session._

## TL;DR

The start-at-sign-in test passed, so every manual test of v0.1.0 has now passed. This session made five changes:

- fixed a false positive that re-alerted on every boot
- fixed the Overview headline
- redesigned the UI as a security terminal
- added CI and draft-release workflows
- replaced the app icon

**All of this is committed locally and NOT pushed** (`main` is 7 commits ahead of `origin/main`). The installers in `target/release/bundle` are stale (built before the redesign). Next: push, watch CI, rebuild and re-test the installer, then tag `v0.1.0`.

## Done in session 2

1. **Per-user service false positive** (`33b25e7`).
   - Windows copies per-user service templates (`CDPUserSvc`, `WpnUserService`, `WebThreatDefUserSvc`, `cbdhsvc`) at every sign-in. Each copy gets a new suffix (`_d1050`), so every reboot raised "New startup item" alerts (seen in History, 4 per boot).
   - `collect_services` in `platform/windows/startup.rs` now skips a service with the `SERVICE_USERSERVICE_INSTANCE` (0x80) type bit **only when its template exists**, so malware can't hide just by setting the flag.
   - Covered by a unit test.
2. **Overview headline** (`e464efe`). It now states "N high-risk startup items to review" and "N high-risk detections in the last 7 days" separately. The "high-risk startup" readout counts the same thing as the headline.
3. **Terminal UI redesign** (`60ecb0e`). Covers all nine pages; IPC, events and page logic are unchanged. The design language:
   - **Layout:** tmux-style tab strip (Alt+1–9) and a status line (mode, path, monitors, clock). Each page starts with a prompt line, e.g. `orvex:~/startup$ audit --persistence`.
   - **Colour:** ink and bone palette, with reverse video for interaction. Hue is used only for risk: NIL grey → LOW khaki → SUSP amber → HIGH vermilion → CRIT red. The only cool hue is "nominal" sage (`#84c3ac`), used for running monitors and cursors.
   - **Fonts:** Martian Mono (variable) for titles and figures, IBM Plex Mono for everything else. Both come from `@fontsource` packages, so they're bundled and the app makes no network calls.
   - **Components** (`src/components.tsx`): `Pane` (titled TUI border), `RiskBadge` (code + 5-cell meter + score), `PathText`, `CheckFlag`, `Kbd`, `Braille` spinner, `Spinner` with skeleton rows, `rowClass(level)` for coloured row edges.
   - **Command palette** (`Ctrl+K` / `:`): navigation, "run startup check" (goes through the Startup page via `pendingScan`), and "inspect a file…" (passes `pendingPath` to Inspect). `/` focuses the page filter.
   - All styling is in `src/styles.css`. Design tokens are at the top; there's no CSS framework.
4. **App icon** (`870e2c6`): an "O" plus a block cursor on an ink tile. The source is `src-tauri/icons/source/` (SVG plus `render-icon.ps1`, which renders with GDI+ because Pillow isn't installed), then `npx tauri icon`. Only desktop sizes are kept.
5. **CI and releases** (`c961f72`):
   - `ci.yml`: tsc, UI build, core tests, `clippy -D warnings`, and a debug build on windows-latest, plus core tests on ubuntu-latest.
   - `release.yml`: on a `v*` tag it checks the tag against the app version, builds the installers, writes `SHA256SUMS.txt`, and creates a **draft** release. It's marked as a pre-release for 0.x versions. Notes are read from `docs/release-notes/<tag>.md`.
   - Fixed the 3 `sort_by_key` clippy lints.
   - **Neither workflow has run yet.** The Linux job is unverified locally: it depends on `orvex-core` compiling with the platform stubs, as the README claims.
6. Drafted `docs/release-notes/v0.1.0.md` (alpha, unsigned, no blocking at launch, use alongside Defender, checksum instructions). Added Keyboard and Releases sections to the README.

### Verified this session
- 30 unit tests pass; clippy is clean with `-D warnings`; `tsc` is clean; `vite build` succeeds.
- Ran the dev app and screenshotted every page:
  - the Startup drawer
  - the command palette, including "run startup check", which re-ran the scan
  - Alt+digit navigation
- A real smoke scan returns 158 startup entries, and the 4 per-user service copies are no longer listed.

## What is left (in priority order)

1. **Push** the 7 commits and confirm both CI jobs pass. If the Linux job fails, gate the failing code with `#[cfg(windows)]` rather than dropping the job.
2. **Rebuild and re-test the installer** with `npm run tauri build`. Install it over the old build and check:
   - the new icon in Start, the taskbar and the tray;
   - the new UI;
   - that start-at-sign-in still works;
   - that the per-user service alerts are gone after a reboot.
3. **Tag `v0.1.0`** (`git tag v0.1.0 && git push origin v0.1.0`). Review the draft release and its checksums, then publish it as a pre-release.
4. **Code signing:** apply to SignPath Foundation, or check Azure Trusted Signing. Note that Orvex flags *itself* as LOW ("unsigned") in its own startup list until it's signed.
5. **Features after the release:**
   - Browser extension audit and cookie/session-store access detection.
   - Archive inspection.
   - Opt-in hash reputation.
   - ETW instead of polling.
   - Linux support.

## Known issues and limitations
- No pre-execution blocking (that needs a kernel minifilter); detection happens within about 4s of a process starting.
- TCP only; no UDP or DNS yet.
- Elevated processes and HKLM changes need Orvex to run as administrator.
- The old dev data folder `%LOCALAPPDATA%\dev.orvex.app` is orphaned and safe to delete.
- Process detections are recorded once per path per session. `alerted` in `engine.rs` lives in memory, so the same item alerts again after a restart. This is intended.
- A manual "run check again" or palette scan doesn't emit `scan-started`/`scan-complete`, so the status line shows `scanning` only for launch and tray scans.

## Environment notes and gotchas (this PC)
- Windows 11 **Home**, so Windows Sandbox and Hyper-V are unavailable; test installers on the host or in a VirtualBox VM.
- Cargo is at `~/.cargo/bin`, which is **not** on Git Bash's PATH. Use `export PATH="$HOME/.cargo/bin:$PATH"` or the full path.
- Windows PowerShell 5.1:
  - `Get-Content`/`Set-Content` rewrite files in ANSI and mangle UTF-8 (em dashes). Edit files with editor tools or Python instead.
  - Piping a here-string into `py -3 -` opens the Python REPL instead of running the script. Write the script to a file and run that file.
- Pillow is not installed; use GDI+ from PowerShell for image work (see `render-icon.ps1`).
- The machine runs low on memory. Release builds (LTO, `codegen-units = 1`) take about 3–7 minutes.
- **The installed Orvex blocks `npm run tauri dev`.** The single-instance plugin hands the launch to the installed copy, so quit it from the tray first and start it again afterwards (`%LOCALAPPDATA%\Orvex\orvex.exe --background`).
- **Don't toggle "Start Orvex when I sign in" in a dev build.** It would point the Run entry at `target\debug\orvex.exe`.
- **Screenshots for UI checks:**
  - Use a PowerShell script that finds the window through `Get-Process orvex` → `MainWindowHandle`. `FindWindow($null, …)` fails from PowerShell because `$null` becomes `""`.
  - Click inside the page before sending keys so the WebView has focus.
  - `SendKeys` events have no `e.code`, which is why Alt+digit also checks `e.key`.

## GitHub repository policy
- **Actions:** only GitHub-owned actions are allowed (`allowed_actions: selected`, no verified/third-party actions), and **every action must be pinned to a full commit SHA**. Breaking either rule makes a run fail with `startup_failure` before any job starts. Install Rust with the runner's `rustup` and cache with `actions/cache`.
- **"Protect main" ruleset:** no deletion or force-push, linear history, and changes only through a PR (squash or rebase merge, conversations resolved, 0 approvals, no bypass). Work on a branch and open a PR.
- **CodeQL:** default setup (JS/TS + Rust) runs on PRs and weekly.
- The GitHub CLI is installed at `C:\Program Files\GitHub CLI\gh.exe` and is not on Git Bash's PATH by default.

## Useful commands
```sh
npm install
npm run tauri dev                         # dev app (hot reload)
npm run tauri build                       # installers -> target/release/bundle
cargo test -p orvex-core                  # engine tests
cargo clippy --workspace --all-targets -- -D warnings
npx tsc --noEmit
cargo run -p orvex-core --release --example inspect -- <file>
cargo run -p orvex-core --release --example smoke
```
