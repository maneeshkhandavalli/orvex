# Orvex — Session Handover

_Last updated: 2026-12-02, end of session 3._

## TL;DR

**v0.1.0 is public**, published as a pre-release on 2026-12-02: https://github.com/maneeshkhandavalli/orvex/releases/tag/v0.1.0

- The maintainer installed it on a second machine (a friend's laptop) and it works.
- The goal now is to collect feedback, fix what comes in as v0.1.x, and improve the app.
- One check is still open: the maintainer's own reboot test (below).

## State of the release

- `main` holds PRs #1–#11, and CI and CodeQL are green.
  - #1 is the terminal UI, CI/release workflows and startup fixes.
  - #2 rebuilds the exe icon resource when the icons change.
  - #3 adds the calm Overview with an attention queue, and the Paper theme.
  - #4 adds provenance attestations and `docs/RELEASING.md`.
  - #5 and #7 are the release notes.
  - #6 stops a valid signature from discounting a disguised name.
  - #8 makes Clean summaries name their minor indicators.
  - #9 and #10 are the handover.
  - #11 fixes a broken string continuation and applies rustfmt.
- **Tag `v0.1.0` is at `179c6b1`**, which includes #8. The first tag (`4ebe3e6`) and its draft were deleted and re-created on 2026-12-02. #10 and #11 came after the tag, so they ship in the next release.
- The Release run [46843120489](https://github.com/maneeshkhandavalli/orvex/actions/runs/46843120489) succeeded: build, attest and draft. The release was published at 2026-12-02 09:18 UTC with three files.

  | File | SHA-256 |
  | --- | --- |
  | `Orvex_0.1.0_x64-setup.exe` | `21f525bf24cd47fd1a7709c5bc81c05945ccc85ce5c625e3f07c994cc80fc798` |
  | `Orvex_0.1.0_x64_en-US.msi` | `59d7ab6ccefde3b5ee2e5d25551fc94100b38dc118c635c68b17f83289879385` |
  | `SHA256SUMS.txt` | — |
- Verified after publishing:
  - the release page and all three files download without signing in (HTTP 200);
  - `sha256sum -c SHA256SUMS.txt` passes;
  - `gh attestation verify` exits 0 for both installers, with `--source-ref refs/tags/v0.1.0` and with `--signer-workflow .../release.yml` (the README command).
- The README's download links point to `/releases`, which lists pre-releases. Don't switch them to `/releases/latest`: that skips pre-releases and would 404 while every release is 0.x.
- On this PC, a local build of `7684ba3` was silently installed (`/S`) over the old copy at 2026-12-02 14:07 IST.
  - It launched with `--background`.
  - The HKCU Run entry and the Start-menu shortcut are intact.
  - The launch scan completed: 157 items, 1 low-risk (Orvex's own unsigned exe).
- **Not yet verified on the shipping build:** that a reboot no longer produces the four "New startup item: *_d1050" alerts. The last boot (2026-12-01 15:03 IST) ran an older build. The maintainer will reboot and check History.

## Found this session

**A clean summary contradicted its own indicators** (fixed in #8; included in v0.1.0).

- A score of 0–14 is Clean, and every Clean result said "No risk indicators were found…", even when the list below it held positive-weight indicators.
- Real case: History event 27 says "Inspected orvex-test-receipt.pdf.exe: no risk indicators". The file had already been quarantined, so `missing_report` scored it +10 ("Points to a file that doesn't exist") and the summary called that clean.
- The same wording reached Startup (orphaned entries), Downloads (internet-marked zips at +3), History and notifications.
- The fix is in `risk::assess`: a Clean result with positive-weight indicators now says "Only minor risk indicators: <titles>. That is not a guarantee the item is harmless." The level label and the zero-indicator wording are unchanged.

## What is left (in priority order)

1. **Reboot test** on this PC.
   - Check that Orvex starts at sign-in, and that the icon shows in Start, the taskbar and the tray.
   - Check that History shows no per-user service alerts (`CDPUserSvc_*`, `WpnUserService_*`, `cbdhsvc_*`, `webthreatdefusersvc_*`).
   - If they appear, fix it in v0.1.1. The relevant code is `collect_services` / `user_service_template` in `platform/windows/startup.rs`.
2. **Feedback channels:**
   - add issue templates for a bug report and a false positive, asking for the Orvex version, the Windows version, the item's score and indicators, and the source (download, startup or process);
   - consider turning on Discussions. Issues are already enabled.
3. **Triage incoming issues** and ship fixes as v0.1.x, following `docs/RELEASING.md` (bump → notes → PR → local build → tag → review draft → publish).
4. **Repository hardening** recommended in `RELEASING.md` (more important now that the release is public): a tag ruleset restricting who can create or delete `v*` tags, and immutable releases.
5. **Code signing:** apply to SignPath Foundation, or check Azure Trusted Signing. Until then SmartScreen warns, and Orvex lists its own exe as LOW ("unsigned").
6. **Features:**
   - Browser extension audit and cookie/session-store access detection.
   - Archive inspection.
   - Opt-in hash reputation.
   - ETW instead of polling.
   - Linux support.
   - Close the disguised-name gaps listed in the v0.1.0 notes: space-padded names, `.docm`/`.rtf` as the lure, `.cpl`/`.wsf` as the program.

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
- The GitHub CLI is at `C:\Program Files\GitHub CLI\gh.exe` and is also not on Git Bash's PATH.
- Windows PowerShell 5.1:
  - `Get-Content`/`Set-Content` rewrite files in ANSI and mangle UTF-8 (em dashes). Edit files with editor tools or Python instead.
  - Piping a here-string into `py -3 -` opens the Python REPL instead of running the script. Write the script to a file and run that file.
- Pillow is not installed; use GDI+ from PowerShell for image work (see `src-tauri/icons/source/render-icon.ps1`).
- The machine runs low on memory. Release builds (LTO, `codegen-units = 1`) take about 3–7 minutes.
- **The installed Orvex blocks `npm run tauri dev`.** The single-instance plugin hands the launch to the installed copy, so quit it from the tray first and start it again afterwards (`%LOCALAPPDATA%\Orvex\orvex.exe --background`).
- **Don't toggle "Start Orvex when I sign in" in a dev build.** It would point the Run entry at `target\debug\orvex.exe`.
- **Reading History directly:** the database is `%LOCALAPPDATA%\io.github.maneeshkhandavalli.orvex\orvex.db` (SQLite in WAL mode; table `events`). Open it read-only (`file:...?mode=ro`) with Python's `sqlite3`. `ts` is Unix seconds in UTC; add 5:30 for IST.
- **Screenshots for UI checks:**
  - Use a PowerShell script that finds the window through `Get-Process orvex` → `MainWindowHandle`. `FindWindow($null, …)` fails from PowerShell because `$null` becomes `""`.
  - Click inside the page before sending keys so the WebView has focus.
  - `SendKeys` events have no `e.code`, which is why Alt+digit also checks `e.key`.

## GitHub repository policy
- **Actions:** only GitHub-owned actions are allowed (`allowed_actions: selected`, no verified/third-party actions), and **every action must be pinned to a full commit SHA**. Breaking either rule makes a run fail with `startup_failure` before any job starts. Install Rust with the runner's `rustup` and cache with `actions/cache`.
- **"Protect main" ruleset:** no deletion or force-push, linear history, and changes only through a PR (squash or rebase merge, conversations resolved, 0 approvals, no bypass). Work on a branch and open a PR.
- **CodeQL:** default setup (JS/TS + Rust) runs on PRs and weekly.
- **Releases:** see `docs/RELEASING.md` for the full checklist. A `v*` tag creates a draft; a maintainer publishes it.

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
gh release download v0.1.0 -R maneeshkhandavalli/orvex   # then verify as in the README
```
