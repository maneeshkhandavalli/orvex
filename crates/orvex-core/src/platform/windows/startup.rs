//! Enumerate Windows persistence mechanisms ("things that start automatically").

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use winreg::RegKey;
use winreg::enums::*;

use crate::cmdline;
use crate::error::{Error, Result};
use crate::lnk;
use crate::model::{StartupEntry, StartupSource};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn entry_id(source: StartupSource, location: &str, name: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(format!(
        "{source:?}|{}|{}",
        location.to_ascii_lowercase(),
        name.to_ascii_lowercase()
    ));
    hex::encode(&h.finalize()[..12])
}

fn make_entry(
    source: StartupSource,
    location: &str,
    name: &str,
    command: &str,
    enabled: bool,
    machine_wide: bool,
    description: Option<String>,
) -> StartupEntry {
    let target = cmdline::resolve(command);
    StartupEntry {
        id: entry_id(source, location, name),
        source,
        location: location.to_string(),
        name: name.to_string(),
        command: command.to_string(),
        image_path: target.primary().map(|p| p.to_string_lossy().into_owned()),
        enabled,
        machine_wide,
        description,
    }
}

fn hive_name(hive: isize) -> &'static str {
    if hive == HKEY_LOCAL_MACHINE as isize {
        "HKLM"
    } else {
        "HKCU"
    }
}

fn open_hive(name: &str) -> RegKey {
    if name == "HKLM" {
        RegKey::predef(HKEY_LOCAL_MACHINE)
    } else {
        RegKey::predef(HKEY_CURRENT_USER)
    }
}

/// Task Manager's "Disabled" state lives in StartupApproved as a binary blob
/// whose first byte is odd (0x03 / 0x01 variants) when disabled.
fn startup_approved(hive: &RegKey, sub: &str, name: &str) -> bool {
    let key = format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\{sub}");
    match hive
        .open_subkey_with_flags(key, KEY_READ)
        .and_then(|k| k.get_raw_value(name))
    {
        Ok(v) => v.bytes.first().map(|b| b & 1 == 0).unwrap_or(true),
        Err(_) => true,
    }
}

fn collect_run_keys(out: &mut Vec<StartupEntry>) {
    let hives = [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE];
    let keys: &[(&str, StartupSource, &str)] = &[
        (
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            StartupSource::RegistryRun,
            "Run",
        ),
        (
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            StartupSource::RegistryRunOnce,
            "",
        ),
        (
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            StartupSource::RegistryRun,
            "",
        ),
        (
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            StartupSource::RegistryRun,
            "Run32",
        ),
        (
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            StartupSource::RegistryRunOnce,
            "",
        ),
    ];
    for hive in hives {
        let root = RegKey::predef(hive);
        let machine = hive == HKEY_LOCAL_MACHINE;
        for (path, source, approved_sub) in keys {
            if !machine && path.contains("WOW6432Node") {
                continue;
            }
            let Ok(key) = root.open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY) else {
                continue;
            };
            for (name, _) in key.enum_values().flatten() {
                let Ok(cmd) = key.get_value::<String, _>(&name) else {
                    continue;
                };
                if cmd.trim().is_empty() {
                    continue;
                }
                let enabled =
                    approved_sub.is_empty() || startup_approved(&root, approved_sub, &name);
                let location = format!(r"{}\{}", hive_name(hive as isize), path);
                out.push(make_entry(
                    *source, &location, &name, &cmd, enabled, machine, None,
                ));
            }
        }
    }
}

fn startup_folders() -> Vec<(PathBuf, bool)> {
    let mut v = Vec::new();
    if let Some(appdata) = std::env::var_os("APPDATA") {
        v.push((
            PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
            false,
        ));
    }
    if let Some(pd) = std::env::var_os("ProgramData") {
        v.push((
            PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"),
            true,
        ));
    }
    v
}

fn collect_startup_folders(out: &mut Vec<StartupEntry>) {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    for (dir, machine) in startup_folders() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if name.eq_ignore_ascii_case("desktop.ini") || path.is_dir() {
                continue;
            }
            let command = if name.to_ascii_lowercase().ends_with(".lnk") {
                std::fs::read(&path)
                    .ok()
                    .and_then(|d| lnk::parse(&d))
                    .and_then(|l| l.command_line())
                    .unwrap_or_else(|| format!("\"{}\"", path.display()))
            } else {
                format!("\"{}\"", path.display())
            };
            let enabled = startup_approved(&hkcu, "StartupFolder", &name);
            let mut entry = make_entry(
                StartupSource::StartupFolder,
                &dir.to_string_lossy(),
                &name,
                &command,
                enabled,
                machine,
                None,
            );
            // A non-shortcut file in the Startup folder is itself the payload.
            if !name.to_ascii_lowercase().ends_with(".lnk") {
                entry.image_path = Some(path.to_string_lossy().into_owned());
            }
            out.push(entry);
        }
    }
}

fn collect_winlogon(out: &mut Vec<StartupEntry>) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let path = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon";
    if let Ok(k) = hklm.open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY) {
        for (value, expected) in [
            ("Shell", "explorer.exe"),
            ("Userinit", r"c:\windows\system32\userinit.exe,"),
        ] {
            if let Ok(v) = k.get_value::<String, _>(value) {
                let normal = v.trim().eq_ignore_ascii_case(expected)
                    || (value == "Userinit"
                        && v.trim()
                            .trim_end_matches(',')
                            .eq_ignore_ascii_case(r"C:\Windows\system32\userinit.exe"));
                if !normal {
                    let mut e = make_entry(
                        StartupSource::Winlogon,
                        &format!(r"HKLM\{path}"),
                        value,
                        &v,
                        true,
                        true,
                        None,
                    );
                    e.description = Some(format!("Expected value: {expected}"));
                    out.push(e);
                }
            }
        }
    }
}

/// Image File Execution Options "Debugger" hijacks: launching notepad.exe can
/// be silently redirected to another program.
fn collect_ifeo(out: &mut Vec<StartupEntry>) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let path = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    let Ok(root) = hklm.open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY) else {
        return;
    };
    for name in root.enum_keys().flatten() {
        let Ok(sub) = root.open_subkey_with_flags(&name, KEY_READ) else {
            continue;
        };
        if let Ok(dbg) = sub.get_value::<String, _>("Debugger") {
            if dbg.trim().is_empty() {
                continue;
            }
            let mut e = make_entry(
                StartupSource::Other,
                &format!(r"HKLM\{path}\{name}"),
                &name,
                &dbg,
                true,
                true,
                None,
            );
            e.description = Some(format!(
                "Runs instead of {name} whenever {name} is started (IFEO Debugger)."
            ));
            out.push(e);
        }
    }
}

/// `SERVICE_USERSERVICE_INSTANCE`: a per-sign-in copy of a per-user service
/// template, named `<template>_<session suffix>`.
const SERVICE_USERSERVICE_INSTANCE: u32 = 0x80;

/// For a per-user service instance, the template name it was copied from.
/// Windows creates these copies with a new suffix at every sign-in, so keying
/// them by name would report a "new startup item" after every restart.
pub(crate) fn user_service_template(name: &str, ty: u32) -> Option<&str> {
    if ty & SERVICE_USERSERVICE_INSTANCE == 0 {
        return None;
    }
    let (template, suffix) = name.rsplit_once('_')?;
    (!template.is_empty() && !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_hexdigit()))
        .then_some(template)
}

fn collect_services(out: &mut Vec<StartupEntry>) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let root_path = r"SYSTEM\CurrentControlSet\Services";
    let Ok(root) = hklm.open_subkey_with_flags(root_path, KEY_READ) else {
        return;
    };
    for name in root.enum_keys().flatten() {
        let Ok(svc) = root.open_subkey_with_flags(&name, KEY_READ) else {
            continue;
        };
        let ty: u32 = svc.get_value("Type").unwrap_or(0);
        let start: u32 = svc.get_value("Start").unwrap_or(4);
        // Win32 own/shared process services that start automatically.
        if ty & 0x30 == 0 || start != 2 {
            continue;
        }
        // Per-sign-in copies are covered by their template's entry. Only skip
        // when the template really exists, so a service cannot hide by merely
        // setting the instance flag.
        if let Some(template) = user_service_template(&name, ty)
            && root.open_subkey_with_flags(template, KEY_READ).is_ok()
        {
            continue;
        }
        let Ok(image) = svc.get_value::<String, _>("ImagePath") else {
            continue;
        };
        let display: Option<String> = svc
            .get_value("DisplayName")
            .ok()
            .filter(|d: &String| !d.starts_with('@'));
        let mut entry = make_entry(
            StartupSource::Service,
            &format!(r"HKLM\{root_path}\{name}"),
            &name,
            &image,
            true,
            true,
            display,
        );
        // svchost-hosted services: the interesting code is the ServiceDll.
        if image.to_ascii_lowercase().contains("svchost.exe")
            && let Ok(dll) = svc
                .open_subkey_with_flags("Parameters", KEY_READ)
                .and_then(|p| p.get_value::<String, _>("ServiceDll"))
        {
            entry.image_path = Some(cmdline::expand_env(&dll));
        }
        out.push(entry);
    }
}

fn text<'a>(node: roxmltree::Node<'a, 'a>, tag: &str) -> Option<String> {
    node.descendants()
        .find(|n| n.has_tag_name(tag))
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string())
}

/// Parse `schtasks /query /xml` output: a pseudo-document where each task is
/// preceded by an XML comment holding its path.
pub(crate) fn parse_schtasks_xml(xml: &str) -> Vec<(String, String, bool, Option<String>)> {
    let mut tasks = Vec::new();
    for chunk in xml.split("<!-- ").skip(1) {
        let Some((task_path, body)) = chunk.split_once("-->") else {
            continue;
        };
        let task_path = task_path.trim().to_string();
        let body = body.trim();
        let body = match body.find("?>") {
            Some(i) if body.starts_with("<?xml") => &body[i + 2..],
            _ => body,
        };
        let body = body
            .split("</Task>")
            .next()
            .map(|b| format!("{b}</Task>"))
            .unwrap_or_default();
        let Ok(doc) = roxmltree::Document::parse(&body) else {
            continue;
        };
        let root = doc.root_element();
        let enabled = root
            .descendants()
            .find(|n| n.has_tag_name("Settings"))
            .and_then(|s| s.children().find(|c| c.has_tag_name("Enabled")))
            .and_then(|n| n.text())
            .map(|t| t.trim() != "false")
            .unwrap_or(true);
        let author = text(root, "Author");
        for exec in root.descendants().filter(|n| n.has_tag_name("Exec")) {
            let Some(cmd) = text(exec, "Command") else {
                continue;
            };
            let args = text(exec, "Arguments").unwrap_or_default();
            let full = if cmd.starts_with('"') {
                cmd.clone()
            } else if cmd.contains(' ') {
                format!("\"{cmd}\"")
            } else {
                cmd.clone()
            };
            let full = if args.is_empty() {
                full
            } else {
                format!("{full} {args}")
            };
            tasks.push((task_path.clone(), full, enabled, author.clone()));
        }
    }
    tasks
}

fn collect_tasks(out: &mut Vec<StartupEntry>) {
    let Ok(output) = Command::new("schtasks")
        .args(["/query", "/xml"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return;
    };
    let xml = String::from_utf8_lossy(&output.stdout);
    for (task_path, command, enabled, author) in parse_schtasks_xml(&xml) {
        let lower_path = task_path.to_ascii_lowercase();
        let resolved = cmdline::resolve(&command);
        let image_lower = resolved
            .primary()
            .map(|p| p.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        // Skip the hundreds of built-in Windows maintenance tasks, but only
        // when they point into the Windows directory; a "Microsoft" task that
        // runs something from AppData is exactly what we want to see.
        let windir = std::env::var("SystemRoot")
            .unwrap_or_else(|_| r"C:\Windows".into())
            .to_ascii_lowercase();
        if lower_path.starts_with(r"\microsoft\")
            && (image_lower.starts_with(&windir) || image_lower.is_empty())
        {
            continue;
        }
        let name = task_path
            .rsplit('\\')
            .next()
            .unwrap_or(&task_path)
            .to_string();
        let mut e = make_entry(
            StartupSource::ScheduledTask,
            &task_path,
            &name,
            &command,
            enabled,
            false,
            author.map(|a| format!("Author: {a}")),
        );
        // Tasks with several actions would collide; disambiguate by command.
        if out.iter().any(|o| o.id == e.id) {
            e.id = entry_id(StartupSource::ScheduledTask, &task_path, &command);
        }
        out.push(e);
    }
}

pub fn collect() -> Vec<StartupEntry> {
    let mut out = Vec::new();
    collect_run_keys(&mut out);
    collect_startup_folders(&mut out);
    collect_winlogon(&mut out);
    collect_ifeo(&mut out);
    collect_tasks(&mut out);
    collect_services(&mut out);
    out
}

pub fn can_disable(source: StartupSource) -> bool {
    matches!(
        source,
        StartupSource::RegistryRun
            | StartupSource::RegistryRunOnce
            | StartupSource::StartupFolder
            | StartupSource::ScheduledTask
    )
}

fn split_reg_location(location: &str) -> Result<(RegKey, String)> {
    let (hive, path) = location
        .split_once('\\')
        .ok_or_else(|| Error::msg("Malformed registry location"))?;
    Ok((open_hive(hive), path.to_string()))
}

fn access_denied_hint(e: std::io::Error) -> Error {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        Error::msg(
            "Administrator rights are required to change this entry. Restart Orvex as administrator and try again.",
        )
    } else {
        Error::Io(e)
    }
}

/// Disable an entry. Returns the data needed to restore it later.
pub fn disable(entry: &StartupEntry, backup_dir: &Path) -> Result<String> {
    match entry.source {
        StartupSource::RegistryRun | StartupSource::RegistryRunOnce => {
            let (hive, path) = split_reg_location(&entry.location)?;
            let key = hive
                .open_subkey_with_flags(&path, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY)
                .map_err(access_denied_hint)?;
            let raw = key.get_raw_value(&entry.name).map_err(Error::Io)?;
            key.delete_value(&entry.name).map_err(access_denied_hint)?;
            // Backup: "<vtype>:<hex bytes>" so REG_EXPAND_SZ etc. round-trip.
            Ok(format!(
                "{}:{}",
                raw.vtype.clone() as u32,
                hex::encode(&raw.bytes)
            ))
        }
        StartupSource::StartupFolder => {
            let src = Path::new(&entry.location).join(&entry.name);
            std::fs::create_dir_all(backup_dir)?;
            let dest = backup_dir.join(format!("{}-{}", entry.id, entry.name));
            std::fs::rename(&src, &dest)
                .or_else(|_| std::fs::copy(&src, &dest).and_then(|_| std::fs::remove_file(&src)))
                .map_err(access_denied_hint)?;
            Ok(dest.to_string_lossy().into_owned())
        }
        StartupSource::ScheduledTask => {
            run_schtasks(&["/change", "/tn", &entry.location, "/disable"])?;
            Ok(String::new())
        }
        _ => Err(Error::msg(
            "Orvex can't safely disable this kind of entry yet. You can review it manually.",
        )),
    }
}

pub fn restore(source: StartupSource, location: &str, name: &str, backup: &str) -> Result<()> {
    match source {
        StartupSource::RegistryRun | StartupSource::RegistryRunOnce => {
            let (hive, path) = split_reg_location(location)?;
            let (key, _) = hive
                .create_subkey_with_flags(&path, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY)
                .map_err(access_denied_hint)?;
            let (ty, data) = backup
                .split_once(':')
                .ok_or_else(|| Error::msg("Corrupt backup"))?;
            let bytes = hex::decode(data).map_err(|_| Error::msg("Corrupt backup"))?;
            let vtype = match ty.parse::<u32>().unwrap_or(1) {
                2 => REG_EXPAND_SZ,
                7 => REG_MULTI_SZ,
                _ => REG_SZ,
            };
            key.set_raw_value(
                name,
                &winreg::RegValue {
                    bytes: bytes.into(),
                    vtype,
                },
            )
            .map_err(access_denied_hint)?;
            Ok(())
        }
        StartupSource::StartupFolder => {
            let dest = Path::new(location).join(name);
            std::fs::rename(backup, &dest)
                .or_else(|_| {
                    std::fs::copy(backup, &dest).and_then(|_| std::fs::remove_file(backup))
                })
                .map_err(access_denied_hint)?;
            Ok(())
        }
        StartupSource::ScheduledTask => run_schtasks(&["/change", "/tn", location, "/enable"]),
        _ => Err(Error::msg("Unsupported entry type")),
    }
}

fn run_schtasks(args: &[&str]) -> Result<()> {
    let out = Command::new("schtasks")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if err.to_ascii_lowercase().contains("access is denied") {
            Err(Error::msg(
                "Administrator rights are required to change this task. Restart Orvex as administrator and try again.",
            ))
        } else {
            Err(Error::msg(format!("schtasks failed: {err}")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_per_user_service_instances() {
        assert_eq!(
            user_service_template("webthreatdefusersvc_d1050", 0xe0),
            Some("webthreatdefusersvc")
        );
        assert_eq!(
            user_service_template("CDPUserSvc_4a2f1", 0xd0),
            Some("CDPUserSvc")
        );
        // Templates and ordinary services are not instances.
        assert_eq!(user_service_template("CDPUserSvc", 0x60), None);
        assert_eq!(user_service_template("My_Service_1", 0x10), None);
        // Instance flag set but the name has no session suffix.
        assert_eq!(user_service_template("evil_svc", 0xe0), None);
        assert_eq!(user_service_template("_d1050", 0xe0), None);
    }

    #[test]
    fn parses_schtasks_output() {
        let xml = r#"<Tasks>

<!-- \Updater Task -->
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>ACME</Author></RegistrationInfo>
  <Settings><Enabled>false</Enabled></Settings>
  <Actions Context="Author">
    <Exec><Command>C:\Users\x\AppData\Roaming\upd.exe</Command><Arguments>-q</Arguments></Exec>
  </Actions>
</Task>

<!-- \Other -->
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions Context="Author"><ComHandler><ClassId>{x}</ClassId></ComHandler></Actions>
</Task>
</Tasks>"#;
        let t = parse_schtasks_xml(xml);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].0, r"\Updater Task");
        assert_eq!(t[0].1, r"C:\Users\x\AppData\Roaming\upd.exe -q");
        assert!(!t[0].2);
        assert_eq!(t[0].3.as_deref(), Some("ACME"));
    }
}
