<!-- TEMPLATE: copied by scripts/bump-version.mjs. Replace every TODO, then delete this line.
     The release workflow refuses to run while TODO or TEMPLATE appears in the notes.
     Checksums and provenance-verification commands are appended automatically. -->

**Orvex TODO(version) is an alpha pre-release.** TODO: one sentence on what this release is about.

## What's new

- TODO: user-visible change, in plain language.
- TODO: fixes worth mentioning (especially false positives).

## Requirements

- Windows 11, 64-bit (x64). Windows 10 64-bit is expected to work but is untested. ARM64 is not supported yet.
- Microsoft Edge WebView2 (preinstalled on Windows 11). If it's missing, the installer downloads it.

## Which installer?

| File | Installs for | Admin rights | Location |
| --- | --- | --- | --- |
| `Orvex_TODO_x64-setup.exe` (recommended) | you | not needed | `%LOCALAPPDATA%\Orvex` |
| `Orvex_TODO_x64_en-US.msi` | all users | required | `C:\Program Files\Orvex` |

Install only one of them. Step-by-step instructions are in the [README](https://github.com/maneeshkhandavalli/orvex#install).

## Before you install

- **Alpha:** expect rough edges and false positives. Please report them.
- **Unsigned:** Windows SmartScreen will warn that the publisher is unknown. Verify the checksum (below) before choosing "Run anyway".
- **Not a replacement for Microsoft Defender.** Orvex complements it; keep Defender on.
- No blocking at launch: Orvex detects a risky process within seconds of it starting, but can't stop it before it runs.

## Known issues

- TODO: anything users should know, or "None new in this release."
