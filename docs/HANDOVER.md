# Orvex — Session Handover

_Last updated: 2026-12-02, session 3._

## TL;DR

v0.1.0 is built, tagged and sitting as a **draft pre-release** on GitHub. Its checksums and build-provenance attestations verify. Nothing is public yet.

Open before publishing:

- the post-reboot check on the final build;
- one small fix on the branch `fix/clean-summary-minor-indicators` (below). Decide whether it goes into v0.1.0, which means re-tagging, or waits for v0.1.1.

## State of the release

- `main` holds PRs #1–#7, and CI and CodeQL are green on the last merge.
  - #1 is the terminal UI, CI/release workflows and startup fixes.
  - #2 rebuilds the exe icon resource when the icons change.
  - #3 adds the calm Overview with an attention queue, and the Paper theme.
  - #4 adds provenance attestations and `docs/RELEASING.md`.
  - #5 and #7 are the release notes.
  - #6 stops a valid signature from discounting a disguised name.
- Tag `v0.1.0` points at `4ebe3e6`, the tip of `main`. The Release workflow succeeded and created the draft with three files: `Orvex_0.1.0_x64-setup.exe`, `Orvex_0.1.0_x64_en-US.msi` and `SHA256SUMS.txt`. It is marked as a pre-release.
- Verified on 2026-12-02 from a fresh download of the draft:
  - `sha256sum -c SHA256SUMS.txt` passes;
  - `gh attestation verify <file> -R maneeshkhandavalli/orvex --source-ref refs/tags/v0.1.0` exits 0 for both installers.
- A local `npm run tauri build` from that commit is installed at `%LOCALAPPDATA%\Orvex`. It was installed at 2026-12-01 22:18 IST and runs with `--background` from the HKCU Run key.
- Tests run on that installed build (Orvex History, 22:21–22:24 IST):
  - a downloaded signed `invoice.pdf.exe` was rated High and alerted;
  - a signed `setup.exe` came back with no risk indicators.
- **Not yet verified on the final build:** that a reboot no longer produces the four "New startup item: *_d1050" alerts. The last boot (2026-12-01 15:03 IST) ran an older build.

## Found this session

**A clean summary contradicted its own indicators** (fixed on branch `fix/clean-summary-minor-indicators`, not pushed).

- A score of 0–14 is Clean, and every Clean result said "No risk indicators were found…", even when the list below it held positive-weight indicators.
- Real case: History event 27 says "Inspected orvex-test-receipt.pdf.exe: no risk indicators". The file had already been quarantined, so `missing_report` scored it +10 ("Points to a file that doesn't exist") and the summary called that clean.
- The same wording reached Startup (orphaned entries), Downloads (internet-marked zips at +3), History and notifications.
- The fix is in `risk::assess`: a Clean result with positive-weight indicators now says "Only minor risk indicators: <titles>. That is not a guarantee the item is harmless." The level label and the zero-indicator wording are unchanged.
- One new unit test; 37 tests pass and clippy is clean.

## What is left (in priority order)

1. **Decide on the fix branch.**
   - Option A, ship it in v0.1.0: PR → merge. Then delete the draft release and the tag (`git push --delete origin v0.1.0`), rebuild and smoke-test, and re-tag (`docs/RELEASING.md` steps 4–7).
   - Option B: ship v0.1.0 as is and put the fix in v0.1.1.
2. **Reboot test** on the build that will ship: check the icon in Start, the taskbar and the tray, that start-at-sign-in still works, and that no per-user service alerts appear.
3. **Publish the draft** (`RELEASING.md` step 7). This makes it public; it is the maintainer's decision.
4. **Repository hardening** recommended in `RELEASING.md`: a tag ruleset restricting who can create or delete `v*` tags, and immutable releases.
5. **Code signing:** apply to SignPath Foundation, or check Azure Trusted Signing. Until then SmartScreen warns, and Orvex lists its own exe as LOW ("unsigned").
6. **Features after the release:**
   - Browser extension audit and cookie/session-store access detection.
   - Archive inspection.
   - Opt-in hash reputation.
   - ETW instead of polling.
   - Linux support.
   - Close the disguised-name gaps listed in the v0.1.0 notes: space-padded names, `.docm`/`.rtf` as the lure, `.cpl`/`.wsf` as the program.

### Small cleanups noticed (not urgent)
- `crates/orvex-core/src/inspect.rs` (the `PackageSigned` explanation) has a string missing its `\` line continuation, so it embeds a run of spaces ("was              installed"). HTML collapses it in the UI, but notifications and logs show it.
- `cargo fmt --check` reports one pre-existing diff in `platform/windows/startup.rs` tests. CI doesn't run rustfmt.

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
