//! IPC commands exposed to the frontend. Every command runs engine work on a
//! blocking thread so the UI never stalls.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use orvex_core::model::*;
use orvex_core::{Engine, Overview};
use serde::Serialize;
use tauri::{AppHandle, State};

use crate::AppState;
use crate::monitor;
use crate::settings::{self, Settings};

type CmdResult<T> = Result<T, String>;

async fn blocking<T, F>(engine: &Arc<Engine>, f: F) -> CmdResult<T>
where
    T: Send + 'static,
    F: FnOnce(&Engine) -> orvex_core::Result<T> + Send + 'static,
{
    let engine = engine.clone();
    tauri::async_runtime::spawn_blocking(move || f(&engine))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_overview(state: State<'_, AppState>) -> CmdResult<Overview> {
    blocking(&state.engine, |e| e.overview()).await
}

#[derive(Serialize)]
pub struct StartupScanResult {
    entries: Vec<AssessedStartupEntry>,
    summary: StartupScanSummary,
}

#[tauri::command]
pub async fn run_startup_scan(state: State<'_, AppState>) -> CmdResult<StartupScanResult> {
    blocking(&state.engine, |e| {
        e.startup_scan()
            .map(|(entries, summary)| StartupScanResult { entries, summary })
    })
    .await
}

/// Cached results from this session's last scan, or a fresh scan if none.
#[tauri::command]
pub async fn get_startup_results(state: State<'_, AppState>) -> CmdResult<StartupScanResult> {
    blocking(&state.engine, |e| match e.last_startup_results() {
        Some((entries, summary)) => Ok(StartupScanResult { entries, summary }),
        None => e
            .startup_scan()
            .map(|(entries, summary)| StartupScanResult { entries, summary }),
    })
    .await
}

#[tauri::command]
pub async fn disable_startup(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    blocking(&state.engine, move |e| e.disable_startup(&id)).await
}

#[tauri::command]
pub async fn list_disabled_startup(
    state: State<'_, AppState>,
) -> CmdResult<Vec<DisabledStartupItem>> {
    blocking(&state.engine, |e| e.store.disabled_items()).await
}

#[tauri::command]
pub async fn restore_startup(state: State<'_, AppState>, id: i64) -> CmdResult<()> {
    blocking(&state.engine, move |e| e.restore_startup(id)).await
}

#[tauri::command]
pub async fn list_processes(state: State<'_, AppState>) -> CmdResult<Vec<ProcessView>> {
    blocking(&state.engine, |e| Ok(e.processes())).await
}

#[tauri::command]
pub async fn terminate_process(state: State<'_, AppState>, pid: u32) -> CmdResult<()> {
    blocking(&state.engine, move |e| e.terminate(pid)).await
}

#[tauri::command]
pub async fn list_connections(state: State<'_, AppState>) -> CmdResult<Vec<ConnectionView>> {
    blocking(&state.engine, |e| Ok(e.connections())).await
}

#[tauri::command]
pub async fn inspect_file(state: State<'_, AppState>, path: String) -> CmdResult<FileReport> {
    blocking(&state.engine, move |e| {
        e.inspect(&PathBuf::from(path), true)
    })
    .await
}

#[tauri::command]
pub async fn list_downloads(state: State<'_, AppState>) -> CmdResult<Vec<FileReport>> {
    blocking(&state.engine, |e| Ok(e.downloads(100))).await
}

#[tauri::command]
pub async fn quarantine_file(
    state: State<'_, AppState>,
    path: String,
    reason: String,
) -> CmdResult<QuarantineItem> {
    blocking(&state.engine, move |e| {
        e.quarantine(&PathBuf::from(path), &reason)
    })
    .await
}

#[tauri::command]
pub async fn list_quarantine(state: State<'_, AppState>) -> CmdResult<Vec<QuarantineItem>> {
    blocking(&state.engine, |e| e.quarantine_items()).await
}

#[tauri::command]
pub async fn restore_quarantine(state: State<'_, AppState>, id: String) -> CmdResult<String> {
    blocking(&state.engine, move |e| {
        e.restore_quarantine(&id)
            .map(|p| p.to_string_lossy().into_owned())
    })
    .await
}

#[tauri::command]
pub async fn delete_quarantine(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    blocking(&state.engine, move |e| e.delete_quarantine(&id)).await
}

#[tauri::command]
pub async fn set_trust(
    state: State<'_, AppState>,
    sha256: String,
    decision: TrustDecision,
    path: String,
) -> CmdResult<()> {
    blocking(&state.engine, move |e| {
        e.set_trust(&sha256, decision, &path)
    })
    .await
}

#[tauri::command]
pub async fn remove_trust(state: State<'_, AppState>, sha256: String) -> CmdResult<()> {
    blocking(&state.engine, move |e| e.remove_trust(&sha256)).await
}

#[tauri::command]
pub async fn list_trust(state: State<'_, AppState>) -> CmdResult<Vec<TrustRule>> {
    blocking(&state.engine, |e| e.store.trust_rules()).await
}

#[tauri::command]
pub async fn get_history(
    state: State<'_, AppState>,
    limit: Option<u32>,
    kind: Option<EventKind>,
) -> CmdResult<Vec<SecurityEvent>> {
    blocking(&state.engine, move |e| {
        e.store.events(limit.unwrap_or(300).min(5000), kind)
    })
    .await
}

#[tauri::command]
pub async fn clear_history(state: State<'_, AppState>) -> CmdResult<()> {
    blocking(&state.engine, |e| e.store.clear_events()).await
}

#[derive(Serialize)]
pub struct SettingsView {
    #[serde(flatten)]
    settings: Settings,
    launch_at_login: bool,
    data_dir: String,
}

fn autostart_enabled(app: &AppHandle) -> bool {
    #[cfg(desktop)]
    {
        use tauri_plugin_autostart::ManagerExt;
        app.autolaunch().is_enabled().unwrap_or(false)
    }
    #[cfg(not(desktop))]
    {
        let _ = app;
        false
    }
}

#[tauri::command]
pub fn get_settings(app: AppHandle, state: State<'_, AppState>) -> SettingsView {
    SettingsView {
        settings: state.settings.read().unwrap().clone(),
        launch_at_login: autostart_enabled(&app),
        data_dir: state.engine.data_dir.to_string_lossy().into_owned(),
    }
}

#[tauri::command]
pub fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: Settings,
    launch_at_login: Option<bool>,
) -> CmdResult<SettingsView> {
    settings::save(&state.engine, &settings).map_err(|e| e.to_string())?;
    *state.settings.write().unwrap() = settings;

    #[cfg(desktop)]
    if let Some(enable) = launch_at_login {
        use tauri_plugin_autostart::ManagerExt;
        let al = app.autolaunch();
        let r = if enable { al.enable() } else { al.disable() };
        r.map_err(|e| format!("Couldn't change the launch-at-login setting: {e}"))?;
    }
    #[cfg(not(desktop))]
    let _ = launch_at_login;

    Ok(get_settings(app, state))
}

/// Open the file's folder in the system file manager with the file selected.
#[tauri::command]
pub fn reveal_in_folder(path: String) -> CmdResult<()> {
    #[cfg(windows)]
    {
        std::process::Command::new("explorer.exe")
            .arg(format!("/select,{path}"))
            .spawn()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        let dir = std::path::Path::new(&path)
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_default();
        std::process::Command::new("xdg-open")
            .arg(dir)
            .spawn()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

#[derive(Serialize)]
pub struct MonitorStatus {
    downloads_watch_active: bool,
    process_monitor: bool,
    startup_monitor: bool,
    scan_running: bool,
}

#[tauri::command]
pub fn get_monitor_status(state: State<'_, AppState>) -> MonitorStatus {
    let s = state.settings.read().unwrap();
    MonitorStatus {
        downloads_watch_active: monitor::DOWNLOADS_WATCH_ACTIVE.load(Ordering::SeqCst)
            && s.monitor_downloads,
        process_monitor: s.monitor_processes,
        startup_monitor: s.monitor_startup,
        scan_running: monitor::SCAN_RUNNING.load(Ordering::SeqCst),
    }
}

#[tauri::command]
pub async fn check_for_updates(
    app: AppHandle,
) -> Result<Option<crate::updates::UpdateInfo>, String> {
    crate::updates::check(&app).await
}

#[tauri::command]
pub fn get_pending_update(app: AppHandle) -> Option<crate::updates::UpdateInfo> {
    crate::updates::pending(&app)
}

#[tauri::command]
pub async fn install_update(app: AppHandle) -> Result<(), String> {
    crate::updates::install(&app).await
}
