use std::sync::{Arc, RwLock};

use orvex_core::Engine;
use serde::{Deserialize, Serialize};

const KEY: &str = "app_settings";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Run the startup security check every time Orvex starts.
    pub scan_on_launch: bool,
    /// Watch for new processes and alert on high-risk ones.
    pub monitor_processes: bool,
    /// Watch the Downloads folder and inspect new applications.
    pub monitor_downloads: bool,
    /// Periodically compare startup entries to the baseline.
    pub monitor_startup: bool,
    /// Show desktop notifications for alerts.
    pub notifications: bool,
    /// Keep running in the tray when the window is closed.
    pub close_to_tray: bool,
    /// Check GitHub for a newer published release at launch and daily.
    pub check_updates: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            scan_on_launch: true,
            monitor_processes: true,
            monitor_downloads: true,
            monitor_startup: true,
            notifications: true,
            close_to_tray: true,
            check_updates: true,
        }
    }
}

pub type SharedSettings = Arc<RwLock<Settings>>;

pub fn load(engine: &Engine) -> SharedSettings {
    let s = engine
        .store
        .get_json::<Settings>(KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    Arc::new(RwLock::new(s))
}

pub fn save(engine: &Engine, s: &Settings) -> orvex_core::Result<()> {
    engine.store.set_json(KEY, s)
}
