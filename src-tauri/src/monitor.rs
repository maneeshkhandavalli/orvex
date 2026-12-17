//! Background monitors: launch-time startup check, new-process watcher,
//! persistence change detection, and the Downloads folder watcher.
//!
//! Everything polls at a modest rate and does incremental work, so idle CPU
//! use stays negligible.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use notify::{RecursiveMode, Watcher};
use orvex_core::heuristics;
use orvex_core::model::RiskLevel;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_notification::NotificationExt;

use crate::AppState;

pub static DOWNLOADS_WATCH_ACTIVE: AtomicBool = AtomicBool::new(false);
pub static SCAN_RUNNING: AtomicBool = AtomicBool::new(false);

const PROCESS_INTERVAL: Duration = Duration::from_secs(4);
const STARTUP_INTERVAL: Duration = Duration::from_secs(90);

#[derive(Clone, Serialize)]
pub struct Alert {
    pub title: String,
    pub body: String,
    pub level: RiskLevel,
    pub path: Option<String>,
    pub category: &'static str,
}

/// Findings below this level stay inside Orvex (its toast and History) and
/// don't raise a Windows notification, so routine scans stay quiet.
const NOTIFY_AT: RiskLevel = RiskLevel::Medium;

/// Show a finding in the app, and as a Windows notification only if it is
/// suspicious or worse.
pub fn alert(app: &AppHandle, a: Alert) {
    let _ = app.emit("orvex://alert", a.clone());
    if a.level >= NOTIFY_AT {
        desktop_notification(app, &a);
    }
}

/// Raise a Windows notification if the user has them turned on.
fn desktop_notification(app: &AppHandle, a: &Alert) {
    let notify = app
        .state::<AppState>()
        .settings
        .read()
        .unwrap()
        .notifications;
    if notify {
        let _ = app
            .notification()
            .builder()
            .title(&a.title)
            .body(&a.body)
            .show();
    }
}

/// Run the startup check off the UI thread; optionally announce the result.
pub fn spawn_startup_scan(app: AppHandle, announce: bool) {
    if SCAN_RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(move || {
        let engine = app.state::<AppState>().engine.clone();
        let _ = app.emit("orvex://scan-started", ());
        let result = engine.startup_scan();
        SCAN_RUNNING.store(false, Ordering::SeqCst);
        match result {
            Ok((entries, summary)) => {
                let _ = app.emit("orvex://scan-complete", &summary);
                let flagged: Vec<_> = entries
                    .iter()
                    .filter(|e| e.assessment.level.is_alert_worthy())
                    .collect();
                if !flagged.is_empty() {
                    let names: Vec<_> = flagged
                        .iter()
                        .take(3)
                        .map(|e| e.entry.name.as_str())
                        .collect();
                    alert(
                        &app,
                        Alert {
                            title: format!(
                                "Startup check: {} item(s) need attention",
                                flagged.len()
                            ),
                            body: names.join(", "),
                            level: flagged[0].assessment.level,
                            path: None,
                            category: "startup",
                        },
                    );
                } else if announce {
                    // The user asked for this check from the tray, so answer
                    // them even though nothing was found.
                    let a = Alert {
                        title: "Startup check complete".into(),
                        body: format!(
                            "Checked {} startup items. No high-risk items found.",
                            summary.total
                        ),
                        level: RiskLevel::Clean,
                        path: None,
                        category: "startup",
                    };
                    let _ = app.emit("orvex://alert", a.clone());
                    desktop_notification(&app, &a);
                }
            }
            Err(e) => log::error!("startup scan failed: {e}"),
        }
    });
}

pub fn start(app: AppHandle) {
    let scan_on_launch = app
        .state::<AppState>()
        .settings
        .read()
        .unwrap()
        .scan_on_launch;
    if scan_on_launch {
        spawn_startup_scan(app.clone(), false);
    }
    spawn_periodic(app.clone());
    spawn_downloads_watcher(app);
}

fn spawn_periodic(app: AppHandle) {
    std::thread::spawn(move || {
        // Let the launch-time scan and UI settle first.
        std::thread::sleep(Duration::from_secs(10));
        let mut last_startup_check = Instant::now();
        loop {
            let (procs, startup) = {
                let s = app.state::<AppState>().settings.read().unwrap().clone();
                (s.monitor_processes, s.monitor_startup)
            };
            let engine = app.state::<AppState>().engine.clone();

            if procs {
                match engine.poll_new_processes() {
                    Ok(found) => {
                        for p in found {
                            alert(
                                &app,
                                Alert {
                                    title: format!("{}: {}", p.assessment.level.label(), p.name),
                                    body: p.assessment.summary.clone(),
                                    level: p.assessment.level,
                                    path: p.exe.clone(),
                                    category: "process",
                                },
                            );
                        }
                    }
                    Err(e) => log::warn!("process poll failed: {e}"),
                }
            }

            if startup && last_startup_check.elapsed() >= STARTUP_INTERVAL {
                last_startup_check = Instant::now();
                match engine.check_startup_changes() {
                    Ok(changes) => {
                        for c in changes {
                            alert(
                                &app,
                                Alert {
                                    title: format!("New startup item: {}", c.entry.name),
                                    body: format!(
                                        "{} added '{}'. {}",
                                        c.entry.source.label(),
                                        c.entry.command,
                                        c.assessment.level.label()
                                    ),
                                    level: c.assessment.level.max(RiskLevel::Low),
                                    path: c.entry.image_path.clone(),
                                    category: "startup",
                                },
                            );
                        }
                    }
                    Err(e) => log::warn!("startup diff failed: {e}"),
                }
            }

            std::thread::sleep(PROCESS_INTERVAL);
        }
    });
}

/// Waits for a file to stop growing (browsers write in chunks) before
/// inspecting it.
fn spawn_downloads_watcher(app: AppHandle) {
    let Some(dir) = orvex_core::engine::downloads_dir() else {
        return;
    };
    std::thread::spawn(move || {
        let (tx, rx) = mpsc::channel::<notify::Result<notify::Event>>();
        let mut watcher = match notify::recommended_watcher(tx) {
            Ok(w) => w,
            Err(e) => {
                log::error!("downloads watcher unavailable: {e}");
                return;
            }
        };
        if let Err(e) = watcher.watch(&dir, RecursiveMode::NonRecursive) {
            log::error!("cannot watch {}: {e}", dir.display());
            return;
        }
        DOWNLOADS_WATCH_ACTIVE.store(true, Ordering::SeqCst);

        // path -> (first seen, last size)
        let mut pending: HashMap<PathBuf, (Instant, u64)> = HashMap::new();
        loop {
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(Ok(ev)) => {
                    if matches!(
                        ev.kind,
                        notify::EventKind::Create(_) | notify::EventKind::Modify(_)
                    ) {
                        for p in ev.paths {
                            let name = p
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            if heuristics::is_interesting_download(&name) {
                                pending.entry(p).or_insert((Instant::now(), u64::MAX));
                            }
                        }
                    }
                }
                Ok(Err(e)) => log::warn!("watch error: {e}"),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }

            let enabled = app
                .state::<AppState>()
                .settings
                .read()
                .unwrap()
                .monitor_downloads;
            let mut ready = Vec::new();
            pending.retain(|p, (seen, last_size)| {
                let Ok(meta) = std::fs::metadata(p) else {
                    return false;
                };
                let size = meta.len();
                if size == *last_size && seen.elapsed() >= Duration::from_secs(2) {
                    ready.push(p.clone());
                    false
                } else {
                    *last_size = size;
                    // Give up on files that keep changing for 10 minutes.
                    seen.elapsed() < Duration::from_secs(600)
                }
            });
            if !enabled {
                continue;
            }
            for p in ready {
                handle_download(&app, p);
            }
        }
        DOWNLOADS_WATCH_ACTIVE.store(false, Ordering::SeqCst);
    });
}

fn handle_download(app: &AppHandle, path: PathBuf) {
    let engine = app.state::<AppState>().engine.clone();
    let Ok(report) = engine.inspect_download(&path) else {
        return;
    };
    let _ = app.emit("orvex://download", &report);
    let level = report.assessment.level;
    // Downloads with nothing worse than low-risk indicators are listed on the
    // Downloads page and in History, without an alert.
    if level >= RiskLevel::Medium {
        alert(
            app,
            Alert {
                title: format!("{}: {}", level.label(), report.file_name),
                body: format!(
                    "{} Open Orvex to review, quarantine or trust it before running it.",
                    report.assessment.summary
                ),
                level,
                path: Some(report.path.clone()),
                category: "download",
            },
        );
    }
}
