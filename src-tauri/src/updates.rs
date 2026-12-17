//! In-app updates from published GitHub releases.
//!
//! Every release carries a `latest.json` manifest and installers signed with
//! the Orvex updater key; the updater plugin refuses anything whose signature
//! doesn't match the public key built into the app. Orvex releases are 0.x
//! pre-releases, which GitHub's `/releases/latest` URL skips, so the manifest
//! is found through the releases API instead: the newest published (non-draft)
//! release that has one. Drafts are invisible to the API without a token, so
//! nothing reaches users until a maintainer publishes it.
//!
//! This is the only network access Orvex makes, and Settings can turn off the
//! automatic check.

use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, Url};
use tauri_plugin_updater::{Update, UpdaterExt};

use crate::AppState;

const RELEASES_API: &str =
    "https://api.github.com/repos/maneeshkhandavalli/orvex/releases?per_page=10";
const MANIFEST_NAME: &str = "latest.json";
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(60);
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const TIMEOUT: Duration = Duration::from_secs(30);

/// The update found by the last check, ready to install.
#[derive(Default)]
pub struct PendingUpdate(Mutex<Option<Update>>);

#[derive(Debug, Clone, Serialize)]
pub struct UpdateInfo {
    pub version: String,
    pub current_version: String,
    pub notes: Option<String>,
    pub date: Option<String>,
}

impl UpdateInfo {
    fn from(u: &Update) -> Self {
        Self {
            version: u.version.clone(),
            current_version: u.current_version.clone(),
            notes: u.body.clone(),
            date: u.date.map(|d| d.to_string()),
        }
    }
}

#[derive(Clone, Serialize)]
struct Progress {
    downloaded: u64,
    total: Option<u64>,
}

#[derive(Deserialize)]
struct Release {
    draft: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

/// URL of the newest published release's manifest, if any release has one.
async fn manifest_url() -> Result<Option<Url>, String> {
    // Test builds only (`--features update-test`): read the manifest from a
    // local server so the full update can be exercised without a release.
    #[cfg(feature = "update-test")]
    if let Ok(url) = std::env::var("ORVEX_TEST_MANIFEST") {
        return url.parse().map(Some).map_err(|e| format!("{e}"));
    }
    // The same provider the updater plugin installs for its own requests.
    #[allow(deprecated)]
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    let client = reqwest::Client::builder()
        .user_agent(concat!("Orvex/", env!("CARGO_PKG_VERSION")))
        .timeout(TIMEOUT)
        .build()
        .map_err(|e| e.to_string())?;
    let releases: Vec<Release> = client
        .get(RELEASES_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("Couldn't reach GitHub: {e}"))?
        .json()
        .await
        .map_err(|e| format!("Unexpected reply from GitHub: {e}"))?;
    Ok(newest_manifest(&releases))
}

/// The API lists releases newest first.
fn newest_manifest(releases: &[Release]) -> Option<Url> {
    releases
        .iter()
        .filter(|r| !r.draft)
        .find_map(|r| r.assets.iter().find(|a| a.name == MANIFEST_NAME))
        .and_then(|a| a.browser_download_url.parse().ok())
}

/// Look for a newer version. Remembers it for [`install`] and tells the UI.
pub async fn check(app: &AppHandle) -> Result<Option<UpdateInfo>, String> {
    let pending = app.state::<PendingUpdate>();
    let Some(url) = manifest_url().await? else {
        *pending.0.lock().unwrap() = None;
        return Ok(None);
    };
    let update = app
        .updater_builder()
        .endpoints(vec![url])
        .map_err(|e| e.to_string())?
        .timeout(TIMEOUT)
        .build()
        .map_err(|e| e.to_string())?
        .check()
        .await
        .map_err(|e| e.to_string())?;
    let info = update.as_ref().map(UpdateInfo::from);
    *pending.0.lock().unwrap() = update;
    if let Some(i) = &info {
        let _ = app.emit("orvex://update-available", i);
    }
    Ok(info)
}

/// The update found by the last check, if any.
pub fn pending(app: &AppHandle) -> Option<UpdateInfo> {
    app.state::<PendingUpdate>()
        .0
        .lock()
        .unwrap()
        .as_ref()
        .map(UpdateInfo::from)
}

/// Download, verify and run the installer. On Windows the installer closes
/// Orvex and starts the new version, so on success this doesn't return.
pub async fn install(app: &AppHandle) -> Result<(), String> {
    let update = app
        .state::<PendingUpdate>()
        .0
        .lock()
        .unwrap()
        .clone()
        .ok_or("No update is waiting. Check for updates first.")?;
    let mut downloaded = 0u64;
    let progress_app = app.clone();
    update
        .download_and_install(
            move |chunk, total| {
                downloaded += chunk as u64;
                let _ =
                    progress_app.emit("orvex://update-progress", Progress { downloaded, total });
            },
            || {},
        )
        .await
        .map_err(|e| format!("Update failed: {e}"))
}

/// Check shortly after launch and then once a day, while the setting is on.
pub fn spawn_background_checks(app: AppHandle) {
    #[cfg(feature = "update-test")]
    if std::env::var_os("ORVEX_TEST_MANIFEST").is_some() {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(5));
            let r = tauri::async_runtime::block_on(async {
                check(&app).await?;
                install(&app).await
            });
            log::error!("update test did not restart: {r:?}");
        });
        return;
    }
    std::thread::spawn(move || {
        std::thread::sleep(FIRST_CHECK_DELAY);
        loop {
            let enabled = app
                .state::<AppState>()
                .settings
                .read()
                .unwrap()
                .check_updates;
            if enabled && let Err(e) = tauri::async_runtime::block_on(check(&app)) {
                log::warn!("update check failed: {e}");
            }
            std::thread::sleep(CHECK_INTERVAL);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str, draft: bool, assets: &[&str]) -> Release {
        Release {
            draft,
            assets: assets
                .iter()
                .map(|n| Asset {
                    name: n.to_string(),
                    browser_download_url: format!("https://example.com/{tag}/{n}"),
                })
                .collect(),
        }
    }

    /// Talks to the real GitHub API: `cargo test -p orvex updates -- --ignored`.
    #[test]
    #[ignore]
    fn github_releases_api_is_readable() {
        let url = tauri::async_runtime::block_on(manifest_url()).unwrap();
        println!("manifest: {url:?}");
    }

    #[test]
    fn picks_newest_published_release_with_a_manifest() {
        let releases = vec![
            release("v0.4.0", true, &["latest.json"]),
            release("v0.3.0", false, &["Orvex.msi"]),
            release("v0.2.1", false, &["Orvex.msi", "latest.json"]),
            release("v0.2.0", false, &["latest.json"]),
        ];
        assert_eq!(
            newest_manifest(&releases).unwrap().as_str(),
            "https://example.com/v0.2.1/latest.json"
        );
        assert!(newest_manifest(&[release("v0.1.0", false, &["SHA256SUMS.txt"])]).is_none());
    }
}
