//! Orvex desktop shell: wires the core engine to the UI, the tray icon,
//! notifications, and the background monitors.

mod commands;
mod monitor;
mod settings;
mod updates;

use std::sync::Arc;

use orvex_core::Engine;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WindowEvent};

pub struct AppState {
    pub engine: Arc<Engine>,
    pub settings: settings::SharedSettings,
}

pub const BACKGROUND_ARG: &str = "--background";

pub fn show_main_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open Orvex", true, None::<&str>)?;
    let scan = MenuItem::with_id(app, "scan", "Run startup check", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit Orvex", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&open, &scan, &sep, &quit])?;

    let mut builder = TrayIconBuilder::with_id("orvex-tray")
        .tooltip("Orvex — monitoring")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show_main_window(app),
            "scan" => monitor::spawn_startup_scan(app.clone(), true),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let started_in_background = std::env::args().any(|a| a == BACKGROUND_ARG);

    let mut builder = tauri::Builder::default();

    #[cfg(desktop)]
    {
        // A second launch (e.g. from the Start menu while running in the tray)
        // just brings the existing window forward.
        builder = builder
            .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
                show_main_window(app)
            }))
            .plugin(tauri_plugin_autostart::init(
                tauri_plugin_autostart::MacosLauncher::LaunchAgent,
                Some(vec![BACKGROUND_ARG]),
            ))
            .plugin(tauri_plugin_updater::Builder::new().build())
            .manage(updates::PendingUpdate::default());
    }

    builder
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            let data_dir = app.path().app_local_data_dir()?;
            let engine = Arc::new(Engine::new(&data_dir).map_err(|e| e.to_string())?);
            let settings = settings::load(&engine);
            app.manage(AppState { engine, settings });

            build_tray(app.handle())?;

            if !started_in_background {
                show_main_window(app.handle());
            }

            monitor::start(app.handle().clone());
            #[cfg(desktop)]
            updates::spawn_background_checks(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<AppState>();
                if state.settings.read().unwrap().close_to_tray {
                    let _ = window.hide();
                    api.prevent_close();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_overview,
            commands::run_startup_scan,
            commands::get_startup_results,
            commands::disable_startup,
            commands::list_disabled_startup,
            commands::restore_startup,
            commands::list_processes,
            commands::terminate_process,
            commands::list_connections,
            commands::inspect_file,
            commands::list_downloads,
            commands::quarantine_file,
            commands::list_quarantine,
            commands::restore_quarantine,
            commands::delete_quarantine,
            commands::set_trust,
            commands::remove_trust,
            commands::list_trust,
            commands::get_history,
            commands::clear_history,
            commands::get_settings,
            commands::update_settings,
            commands::reveal_in_folder,
            commands::get_monitor_status,
            commands::check_for_updates,
            commands::get_pending_update,
            commands::install_update,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Orvex");
}
