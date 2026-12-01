//! Platform-independent heuristics over paths, names, and command lines.
//!
//! Weights are tuned to keep false positives low: a single weak signal should
//! never push an item past "Low" on its own. Strong signals (masquerading as a
//! system binary, tampered signatures, encoded PowerShell) can.

use crate::model::{FileType, Indicator, IndicatorKind as K};

/// Lower-cased file extension without the dot.
pub fn extension(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

pub fn classify(name: &str, is_pe: bool, is_dll: bool) -> FileType {
    if is_pe {
        return if is_dll {
            FileType::Library
        } else {
            FileType::Executable
        };
    }
    match extension(name).as_str() {
        "exe" | "scr" | "com" | "pif" | "cpl" => FileType::Executable,
        "dll" | "sys" | "ocx" => FileType::Library,
        "msi" | "msix" | "msixbundle" | "appx" | "appxbundle" => FileType::Installer,
        "bat" | "cmd" | "ps1" | "psm1" | "vbs" | "vbe" | "js" | "jse" | "wsf" | "wsh" | "hta"
        | "jar" | "py" | "reg" | "sh" => FileType::Script,
        "lnk" | "url" => FileType::Shortcut,
        "zip" | "rar" | "7z" | "iso" | "img" | "vhd" | "vhdx" | "cab" | "tar" | "gz" => {
            FileType::Archive
        }
        "pdf" | "doc" | "docx" | "docm" | "xls" | "xlsx" | "xlsm" | "ppt" | "pptx" | "pptm"
        | "rtf" | "one" => FileType::Document,
        _ => FileType::Other,
    }
}

/// Extensions worth inspecting when they land in Downloads.
pub fn is_interesting_download(name: &str) -> bool {
    let ext = extension(name);
    !matches!(
        ext.as_str(),
        "crdownload" | "part" | "partial" | "tmp" | "download" | "opdownload"
    ) && matches!(
        classify(name, false, false),
        FileType::Executable
            | FileType::Library
            | FileType::Installer
            | FileType::Script
            | FileType::Shortcut
            | FileType::Archive
    ) || matches!(ext.as_str(), "docm" | "xlsm" | "pptm" | "one")
}

const SYSTEM_BINARIES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "winlogon.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe",
    "explorer.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "dllhost.exe",
    "conhost.exe",
    "rundll32.exe",
    "lsm.exe",
    "dwm.exe",
    "sihost.exe",
    "ctfmon.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "audiodg.exe",
    "fontdrvhost.exe",
    "wuauclt.exe",
    "msmpeng.exe",
];

const DOCUMENT_LURE_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "mp4",
    "mp3", "zip", "rar",
];

const RISKY_FINAL_EXTS: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "js", "hta", "lnk", "ps1", "msi",
];

/// Lure extensions that legitimate self-extracting archives also use
/// (`drivers.zip.exe`), so they are treated more leniently than documents.
const ARCHIVE_LURE_EXTS: &[&str] = &["zip", "rar"];

/// For an `invoice.pdf.exe`-style name (already lower-cased), the lure and the
/// real extension.
fn disguised_extension(name: &str) -> Option<(&str, &str)> {
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() < 3 {
        return None;
    }
    let last = parts[parts.len() - 1];
    let prev = parts[parts.len() - 2];
    (RISKY_FINAL_EXTS.contains(&last) && DOCUMENT_LURE_EXTS.contains(&prev)).then_some((prev, last))
}

/// A file name deliberately built to make a program look like a harmless file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deception {
    /// `invoice.pdf.exe`: a document or media extension in front of a program one.
    DocumentDisguise,
    /// `drivers.zip.exe`: the same trick, but also how self-extracting archives are named.
    ArchiveDisguise,
    /// A right-to-left override character that visually reverses part of the name.
    TextDirection,
}

impl Deception {
    /// Whether a valid signature may still discount this. A signature covers the
    /// file's contents, not its name, so it can't excuse a name built to deceive.
    /// Archive disguises are exempt because self-extracting archives use them.
    pub fn overrides_signature_trust(self) -> bool {
        !matches!(self, Deception::ArchiveDisguise)
    }
}

/// The deceptive naming tricks present in `path`'s file name. These are the
/// same checks that produce the name indicators in [`path_indicators`].
pub fn deceptions(path: &str) -> Vec<Deception> {
    let p = norm(path);
    let name = p.rsplit('/').next().unwrap_or(&p);
    let mut out = Vec::new();
    if let Some((lure, _)) = disguised_extension(name) {
        out.push(if ARCHIVE_LURE_EXTS.contains(&lure) {
            Deception::ArchiveDisguise
        } else {
            Deception::DocumentDisguise
        });
    }
    if path.contains('\u{202E}') {
        out.push(Deception::TextDirection);
    }
    out
}

const CRACK_KEYWORDS: &[&str] = &[
    "crack",
    "cracked",
    "keygen",
    "key-gen",
    "patcher",
    "activator",
    "kmspico",
    "kms-auto",
    "kmsauto",
    "loader",
    "serial",
    "license-bypass",
    "unlocker",
    "repack",
    "cheat",
    "injector",
    "free-robux",
    "nulled",
    "warez",
];

/// Normalised, lower-case path with forward slashes for matching.
pub fn norm(path: &str) -> String {
    path.replace('\\', "/").to_ascii_lowercase()
}

fn in_system_dir(p: &str) -> bool {
    p.contains("/windows/system32/")
        || p.contains("/windows/syswow64/")
        || p.contains("/windows/winsxs/")
        || p.contains("/windows/servicing/")
        || p.ends_with("/windows/explorer.exe")
        || p.contains("/windows/systemapps/")
        || p.contains("/programdata/microsoft/windows defender/")
        || p.contains("/program files/windows defender/")
}

pub fn is_program_files(p: &str) -> bool {
    p.contains("/program files/")
        || p.contains("/program files (x86)/")
        || p.contains("/windowsapps/")
}

/// Indicators derived from where a file lives and what it is called.
pub fn path_indicators(path: &str, file_type: FileType) -> Vec<Indicator> {
    let mut out = Vec::new();
    let p = norm(path);
    let name = p.rsplit('/').next().unwrap_or(&p).to_string();
    let executable_like = matches!(
        file_type,
        FileType::Executable | FileType::Library | FileType::Script
    );

    // Masquerading as a Windows component.
    if SYSTEM_BINARIES.contains(&name.as_str())
        && !in_system_dir(&p)
        && !p.ends_with("/windows/explorer.exe")
    {
        out.push(Indicator::new(
            K::Name,
            70,
            "Uses the name of a Windows system file outside the Windows folder",
            format!(
                "'{name}' is the name of a core Windows program, but this copy is not in the Windows system folder. \
                 Malware often borrows trusted names to blend in."
            ),
        ));
    }

    // invoice.pdf.exe style double extensions.
    if let Some((prev, last)) = disguised_extension(&name) {
        out.push(Indicator::new(
            K::Name,
            45,
            "Disguised file extension",
            format!(
                "The file name ends in '.{prev}.{last}'. It looks like a .{prev} file but actually runs as a program."
            ),
        ));
    }
    // Unicode right-to-left override trick (e.g. "photo\u{202E}gpj.exe").
    if path.contains('\u{202E}') {
        out.push(Indicator::new(
            K::Name,
            60,
            "Hidden text-direction trick in the file name",
            "The name contains an invisible right-to-left character used to make a program look like a harmless file.",
        ));
    }

    if executable_like {
        let hit = CRACK_KEYWORDS.iter().find(|k| name.contains(*k));
        if let Some(k) = hit {
            out.push(Indicator::new(
                K::Name,
                20,
                "Name suggests cracked or pirated software",
                format!(
                    "The name contains '{k}'. Cracks, keygens and activators are one of the most common ways \
                     malware gets administrator access."
                ),
            ));
        }
    }

    // Location heuristics: only meaningful for things that run.
    if executable_like {
        if p.contains("/appdata/local/temp/") || p.contains("/windows/temp/") {
            out.push(Indicator::new(
                K::Location,
                25,
                "Runs from a temporary folder",
                "Legitimate software rarely runs from Temp. Droppers and installers that misbehave often do.",
            ));
        } else if p.contains("/$recycle.bin/") {
            out.push(Indicator::new(
                K::Location,
                40,
                "Located in the Recycle Bin",
                "Programs should never run from the Recycle Bin. This is a known hiding place for malware.",
            ));
        } else if p.contains("/users/public/") || p.contains("/perflogs/") {
            out.push(Indicator::new(
                K::Location,
                20,
                "Located in a shared, world-writable folder",
                "Any user or program can write here, which makes it a common malware staging location.",
            ));
        } else if let Some(rest) = p.split("/appdata/roaming/").nth(1) {
            // Directly in Roaming (no vendor sub-folder) is unusual.
            if !rest.contains('/') {
                out.push(Indicator::new(
                    K::Location,
                    20,
                    "Placed directly in the AppData\\Roaming folder",
                    "Programs normally live in their own sub-folder. Loose executables here are a common persistence trick.",
                ));
            }
        } else if let Some(rest) = p.split("/programdata/").nth(1) {
            if !rest.contains('/') {
                out.push(Indicator::new(
                    K::Location,
                    20,
                    "Placed directly in the ProgramData folder",
                    "Loose executables in the root of ProgramData are unusual and often used by malware.",
                ));
            }
        } else if p.contains("/downloads/") {
            out.push(Indicator::new(
                K::Location,
                5,
                "Located in Downloads",
                "Files in Downloads have usually come from the internet and haven't been installed yet.",
            ));
        }
    }

    out
}

/// Executables that ship with Windows but are frequently abused to run code
/// ("living off the land" binaries).
const LOLBINS: &[&str] = &[
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "msiexec.exe",
    "installutil.exe",
    "regasm.exe",
    "regsvcs.exe",
    "msbuild.exe",
    "forfiles.exe",
    "cmstp.exe",
    "odbcconf.exe",
];

/// Indicators derived from a command line (startup entries, process args).
pub fn command_line_indicators(cmd: &str) -> Vec<Indicator> {
    let mut out = Vec::new();
    let c = cmd.to_ascii_lowercase();
    let has = |s: &str| c.contains(s);

    let is_powershell = has("powershell") || has("pwsh");
    if is_powershell {
        if has(" -enc")
            || has(" -e ")
            || has(" -ec ")
            || has("-encodedcommand")
            || has("frombase64string")
        {
            out.push(Indicator::new(
                K::CommandLine,
                45,
                "Runs hidden, encoded PowerShell",
                "The command contains an encoded PowerShell script, which hides what it does. \
                 This is very common in malware and rare in normal software.",
            ));
        }
        if has("-w hidden")
            || has("-windowstyle hidden")
            || has("-win hidden")
            || has("-window hidden")
        {
            out.push(Indicator::new(
                K::CommandLine,
                20,
                "Starts PowerShell with a hidden window",
                "The script is configured to run without showing a window.",
            ));
        }
        if has("downloadstring")
            || has("downloadfile")
            || has("invoke-webrequest")
            || has("iwr ")
            || has("net.webclient")
            || has("start-bitstransfer")
        {
            out.push(Indicator::new(
                K::CommandLine,
                35,
                "Downloads and runs content from the internet",
                "The command fetches code from the internet each time it runs, so what it does can change at any time.",
            ));
        }
        if has("iex") || has("invoke-expression") {
            out.push(Indicator::new(
                K::CommandLine,
                20,
                "Executes dynamically generated code",
                "Invoke-Expression runs text as code, often used to unpack hidden payloads.",
            ));
        }
        if has("-executionpolicy bypass") || has("-ep bypass") || has("-exec bypass") {
            out.push(Indicator::new(
                K::CommandLine,
                10,
                "Bypasses PowerShell execution policy",
                "The command explicitly disables PowerShell's script safety policy.",
            ));
        }
    }

    if has("certutil") && (has("-urlcache") || has("-decode") || has("/urlcache") || has("/decode"))
    {
        out.push(Indicator::new(
            K::CommandLine,
            45,
            "Abuses certutil to download or decode files",
            "certutil is a Windows certificate tool that malware frequently misuses to fetch or unpack payloads.",
        ));
    }
    if has("bitsadmin") && has("/transfer") {
        out.push(Indicator::new(
            K::CommandLine,
            35,
            "Uses BITS to download files",
            "bitsadmin /transfer downloads files in the background and is commonly abused by malware.",
        ));
    }
    if has("regsvr32") && (has("/i:http") || has("scrobj.dll")) {
        out.push(Indicator::new(
            K::CommandLine,
            50,
            "Runs a remote script through regsvr32",
            "This technique ('Squiblydoo') loads and runs script code from the internet via a Windows component.",
        ));
    }
    if has("mshta") && (has("http") || has("javascript:") || has("vbscript:")) {
        out.push(Indicator::new(
            K::CommandLine,
            45,
            "Runs script code through mshta",
            "mshta executes HTML applications and inline scripts and is frequently abused to launch malware.",
        ));
    }
    if has("rundll32")
        && (has("javascript:")
            || has("/appdata/")
            || has("\\appdata\\")
            || has("\\temp\\")
            || has("\\users\\public\\"))
    {
        out.push(Indicator::new(
            K::CommandLine,
            35,
            "Loads a DLL from a user folder through rundll32",
            "rundll32 is being used to run code from a user-writable folder instead of a system library.",
        ));
    }
    if (has("http://") || has("https://")) && !is_powershell && LOLBINS.iter().any(|b| has(b)) {
        out.push(Indicator::new(
            K::CommandLine,
            25,
            "Passes a web address to a Windows scripting tool",
            "A built-in Windows tool is being pointed at an internet address.",
        ));
    }
    if (has("wscript") || has("cscript"))
        && (has("\\appdata\\") || has("\\temp\\") || has("\\users\\public\\"))
    {
        out.push(Indicator::new(
            K::CommandLine,
            30,
            "Runs a script from a user folder at startup",
            "Windows Script Host is launching a script stored in a user-writable location.",
        ));
    }

    out
}

/// Process-tree anomalies, e.g. Office spawning a shell.
pub fn parent_child_indicators(parent_name: &str, child_name: &str) -> Vec<Indicator> {
    let p = parent_name.to_ascii_lowercase();
    let c = child_name.to_ascii_lowercase();
    let office = [
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "onenote.exe",
        "msaccess.exe",
        "mspub.exe",
    ];
    let shells = [
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "certutil.exe",
        "bitsadmin.exe",
    ];
    if office.contains(&p.as_str()) && shells.contains(&c.as_str()) {
        return vec![Indicator::new(
            K::Behavior,
            50,
            "Started by an Office application",
            format!(
                "{child_name} was launched by {parent_name}. Documents starting command shells or script hosts is a \
                 classic sign of a malicious macro or exploit."
            ),
        )];
    }
    Vec::new()
}

/// Ports commonly associated with remote-access tools and botnets.
pub fn suspicious_remote_port(port: u16) -> Option<&'static str> {
    match port {
        4444 | 4445 => Some("default Metasploit listener"),
        1337 | 31337 => Some("historically used by backdoors"),
        6666..=6669 => Some("IRC, used by some botnets"),
        5552 | 5553 => Some("used by common remote-access trojans"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn titles(v: &[Indicator]) -> Vec<&str> {
        v.iter().map(|i| i.title.as_str()).collect()
    }

    #[test]
    fn masquerade_detected_outside_system32() {
        let v = path_indicators(
            r"C:\Users\bob\AppData\Roaming\svchost.exe",
            FileType::Executable,
        );
        assert!(v.iter().any(|i| i.weight >= 70));
        let v = path_indicators(r"C:\Windows\System32\svchost.exe", FileType::Executable);
        assert!(v.is_empty(), "{:?}", titles(&v));
    }

    #[test]
    fn double_extension() {
        let v = path_indicators(
            r"C:\Users\bob\Downloads\invoice.pdf.exe",
            FileType::Executable,
        );
        assert!(titles(&v).contains(&"Disguised file extension"));
    }

    #[test]
    fn classifies_deceptive_names() {
        use Deception::*;
        assert_eq!(
            deceptions(r"C:\Users\x\Downloads\Invoice.PDF.exe"),
            vec![DocumentDisguise]
        );
        assert_eq!(
            deceptions(r"C:\Users\x\Downloads\drivers.zip.exe"),
            vec![ArchiveDisguise]
        );
        assert_eq!(
            deceptions(r"C:\Users\x\Downloads\files.rar.exe"),
            vec![ArchiveDisguise]
        );
        assert_eq!(
            deceptions("C:\\x\\photo\u{202E}gpj.exe"),
            vec![TextDirection]
        );
        assert_eq!(
            deceptions("C:\\x\\inv\u{202E}oice.pdf.exe"),
            vec![DocumentDisguise, TextDirection]
        );
        assert!(deceptions(r"C:\Users\x\Downloads\setup.exe").is_empty());
        assert!(deceptions(r"C:\Users\x\Downloads\python-3.12.1.exe").is_empty());
        assert!(DocumentDisguise.overrides_signature_trust());
        assert!(TextDirection.overrides_signature_trust());
        assert!(!ArchiveDisguise.overrides_signature_trust());
    }

    #[test]
    fn crack_keyword() {
        let v = path_indicators(
            r"C:\Users\bob\Downloads\Photoshop_Crack_2026.exe",
            FileType::Executable,
        );
        assert!(titles(&v).contains(&"Name suggests cracked or pirated software"));
    }

    #[test]
    fn encoded_powershell() {
        let v = command_line_indicators("powershell.exe -NoP -W Hidden -enc SQBFAFgA");
        assert!(v.iter().map(|i| i.weight).sum::<i32>() >= 60);
    }

    #[test]
    fn normal_command_has_no_indicators() {
        assert!(
            command_line_indicators(r#""C:\Program Files\App\app.exe" --minimized"#).is_empty()
        );
    }

    #[test]
    fn office_spawning_shell() {
        assert_eq!(
            parent_child_indicators("WINWORD.EXE", "powershell.exe").len(),
            1
        );
        assert!(parent_child_indicators("explorer.exe", "powershell.exe").is_empty());
    }

    #[test]
    fn interesting_downloads() {
        assert!(is_interesting_download("setup.exe"));
        assert!(is_interesting_download("tool.zip"));
        assert!(!is_interesting_download("setup.exe.crdownload"));
        assert!(!is_interesting_download("photo.jpg"));
    }
}
