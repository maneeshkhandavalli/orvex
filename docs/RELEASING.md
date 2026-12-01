# Releasing Orvex

Every release ships three files on a GitHub release: the NSIS installer, the MSI installer and `SHA256SUMS.txt`. Each installer also gets a signed [build-provenance attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations). Releases are created as **drafts**; nothing is public until a maintainer publishes it.

## What the workflow does

`.github/workflows/release.yml` runs on a pushed `v*` tag:

| Job | Runner | Permissions | What it does |
| --- | --- | --- | --- |
| `build` | Windows | `contents: read` | Checks that `package.json`, `tauri.conf.json`, `Cargo.toml` and the tag agree, and that `docs/release-notes/v<version>.md` exists with no `TODO` left. Runs the engine tests, builds both installers, writes `SHA256SUMS.txt`, and lists files, sizes and hashes in the job summary. |
| `attest` | Linux | `id-token: write`, `attestations: write` | Re-checks the checksums, signs SLSA build provenance for both installers with `actions/attest`, then verifies it with `gh attestation verify`. |
| `release` | Linux | `contents: write` | Re-checks the checksums and creates the **draft** release with the three files. The notes are your notes file plus an automatic footer containing the checksums and the exact verification commands. 0.x and `-rc`-style tags are marked as pre-releases. |

The build job runs third-party code (npm packages, crates), so it holds no write or signing permissions. Signing and release writing happen in jobs that run no build tools. All actions are GitHub-owned and pinned to verified commit SHAs, as the repository policy requires.

**Dry run:** the same workflow runs on any pull request that changes `release.yml`, and on demand from **Actions → Release → Run workflow**. A dry run builds, attests and verifies, but never creates a release. Dry-run attestations carry the PR or branch ref, so `--source-ref refs/tags/vX.Y.Z` in user instructions excludes them.

## Checklist

1. **Bump the version** on a branch:
   ```sh
   git switch -c release-vX.Y.Z main
   node scripts/bump-version.mjs X.Y.Z
   ```
   This updates `package.json`, `package-lock.json`, `src-tauri/tauri.conf.json`, `Cargo.toml` and `Cargo.lock`, and creates `docs/release-notes/vX.Y.Z.md` from [the template](release-notes/TEMPLATE.md).
2. **Write the release notes** in `docs/release-notes/vX.Y.Z.md`:
   - Replace every `TODO`, and delete the template comment.
   - Keep the requirements, installer table, alpha/unsigned/Defender warnings and known issues accurate.
   - Don't paste checksums. The workflow adds them.
3. **Open a PR** and wait for CI and CodeQL to pass. Merge it (squash or rebase).
4. **Build and smoke-test locally** from the merged `main`:
   ```sh
   cargo clean -p orvex --release   # guarantees fresh resources (icon, version info)
   npm run tauri build
   ```
   Install the NSIS build over the previous version. Check the startup scan, notifications, tray, start at sign-in, and the icon.
5. **Tag and push** from the merged commit:
   ```sh
   git switch main && git pull --ff-only
   git tag -a vX.Y.Z -m "Orvex vX.Y.Z"
   git push origin vX.Y.Z
   ```
6. **Review the draft** under **Releases** once the workflow is green:
   - Three assets are attached: `-setup.exe`, `.msi` and `SHA256SUMS.txt`.
   - Download an installer and run the checksum and `gh attestation verify` commands from the README; both must pass.
   - The notes read well and the footer shows the right version.
   - "Set as a pre-release" is ticked for 0.x versions.
7. **Publish** the draft.

If a release run fails, fix the cause on `main` with a PR. Then delete the tag (`git push --delete origin vX.Y.Z`) and the draft release, and tag again. Never edit assets on a published release; ship a new version instead.

## Repository settings that protect releases

These are configured on GitHub, not in this repository:

- **"Protect main" ruleset:** changes reach `main` only through PRs.
- **Actions policy:** only GitHub-owned actions, pinned to full commit SHAs.
- Recommended: a **tag ruleset** restricting who can create or delete `v*` tags, and **immutable releases**, so a published release's assets can't be replaced.
