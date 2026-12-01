//! Resolve the program a command line actually launches.
//!
//! Startup entries store free-form command lines such as
//! `"C:\Program Files\App\app.exe" --tray`, `rundll32.exe C:\x\evil.dll,Start`
//! or `%windir%\system32\SecurityHealthSystray.exe`. We need the file on disk
//! to inspect it.

use std::path::{Path, PathBuf};

/// Result of resolving a command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The executable that is launched.
    pub image: Option<PathBuf>,
    /// For script hosts / rundll32 / regsvr32: the file they are told to run.
    pub payload: Option<PathBuf>,
}

impl Target {
    /// The file worth inspecting: the payload if there is one, else the image.
    pub fn primary(&self) -> Option<&PathBuf> {
        self.payload.as_ref().or(self.image.as_ref())
    }
}

/// Expand `%VAR%` environment references (Windows style).
pub fn expand_env(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let var = &after[..end];
                match std::env::var(var) {
                    Ok(v) if !var.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(var);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

fn windows_dir() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("windir"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// Normalise NT-style prefixes used in service image paths.
fn normalise_nt_path(s: &str) -> String {
    let t = s.trim();
    if let Some(r) = t.strip_prefix(r"\??\") {
        return r.to_string();
    }
    let lower = t.to_ascii_lowercase();
    if lower.starts_with(r"\systemroot\") {
        return format!("{}{}", windows_dir().display(), &t[r"\SystemRoot".len()..]);
    }
    if lower.starts_with(r"system32\") {
        return format!("{}\\{}", windows_dir().display(), t);
    }
    t.to_string()
}

/// Locate a bare program name (`explorer.exe`) the way Windows would.
fn search_path(name: &str) -> Option<PathBuf> {
    let p = Path::new(name);
    if p.is_absolute() {
        return p.is_file().then(|| p.to_path_buf());
    }
    let with_ext: Vec<String> = if Path::new(name).extension().is_some() {
        vec![name.to_string()]
    } else {
        vec![format!("{name}.exe"), name.to_string()]
    };
    let win = windows_dir();
    let mut dirs = vec![win.join("System32"), win.clone()];
    if let Some(path) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path));
    }
    for d in dirs {
        for n in &with_ext {
            let c = d.join(n);
            if c.is_file() {
                return Some(c);
            }
        }
    }
    None
}

/// Split a Windows command line into arguments (simplified CommandLineToArgvW).
pub fn split_args(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    for ch in cmd.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            ' ' | '\t' if !in_quotes => {
                if has_token {
                    args.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            _ => {
                cur.push(ch);
                has_token = true;
            }
        }
    }
    if has_token {
        args.push(cur);
    }
    args
}

/// Find the executable at the start of an (unquoted, possibly space-containing)
/// command line by growing the candidate one word at a time.
fn leading_image(cmd: &str) -> (Option<PathBuf>, String) {
    let cmd = cmd.trim();
    if let Some(stripped) = cmd.strip_prefix('"')
        && let Some(end) = stripped.find('"')
    {
        let img = &stripped[..end];
        let rest = stripped[end + 1..].trim().to_string();
        let p = normalise_nt_path(img);
        return (search_path(&p).or_else(|| Some(PathBuf::from(p))), rest);
    }
    let words: Vec<&str> = cmd.split(' ').collect();
    for i in 1..=words.len() {
        let candidate = normalise_nt_path(&words[..i].join(" "));
        if let Some(found) = search_path(&candidate) {
            return (Some(found), words[i..].join(" "));
        }
    }
    // Nothing exists on disk: best effort, cut at the first ".exe".
    let lower = cmd.to_ascii_lowercase();
    if let Some(pos) = lower.find(".exe") {
        let img = normalise_nt_path(&cmd[..pos + 4]);
        return (Some(PathBuf::from(img)), cmd[pos + 4..].trim().to_string());
    }
    let first = words.first().map(|w| normalise_nt_path(w));
    (
        first.map(PathBuf::from),
        words.get(1..).map(|w| w.join(" ")).unwrap_or_default(),
    )
}

const HOSTS: &[&str] = &[
    "rundll32.exe",
    "regsvr32.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "conhost.exe",
    "javaw.exe",
    "java.exe",
    "python.exe",
    "pythonw.exe",
    "node.exe",
];

const PAYLOAD_EXTS: &[&str] = &[
    "dll", "ocx", "cpl", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "bat", "cmd", "jar", "py",
    "pyw", "exe",
];

/// Resolve a command line to the image it runs and, for script/DLL hosts, the
/// payload it is told to load.
pub fn resolve(cmd: &str) -> Target {
    let expanded = expand_env(cmd);
    let (image, rest) = leading_image(&expanded);

    let host = image
        .as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .filter(|n| HOSTS.contains(&n.as_str()));

    let payload = host.and_then(|_| {
        split_args(&rest).into_iter().find_map(|arg| {
            // rundll32 "C:\x.dll,Entry" / regsvr32 /s x.dll / -File x.ps1
            let a = arg.split(',').next().unwrap_or(&arg).trim().to_string();
            if a.starts_with('/') || a.starts_with('-') {
                return None;
            }
            let ext = a.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase())?;
            if !PAYLOAD_EXTS.contains(&ext.as_str()) {
                return None;
            }
            let p = normalise_nt_path(&a);
            search_path(&p).or_else(|| Some(PathBuf::from(p)))
        })
    });

    Target { image, payload }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_quoted_args() {
        assert_eq!(
            split_args(r#""C:\a b\c.exe" -x "y z""#),
            vec![r"C:\a b\c.exe", "-x", "y z"]
        );
    }

    #[test]
    fn quoted_image() {
        let t = resolve(r#""C:\Nope Dir\app.exe" --tray"#);
        assert_eq!(t.image, Some(PathBuf::from(r"C:\Nope Dir\app.exe")));
        assert_eq!(t.payload, None);
    }

    #[test]
    fn unquoted_missing_image_cuts_at_exe() {
        let t = resolve(r"C:\Nope Dir\app.exe /background");
        assert_eq!(t.image, Some(PathBuf::from(r"C:\Nope Dir\app.exe")));
    }

    #[test]
    fn nt_prefix() {
        assert_eq!(normalise_nt_path(r"\??\C:\x\y.sys"), r"C:\x\y.sys");
    }

    #[cfg(windows)]
    #[test]
    fn rundll32_payload() {
        let t = resolve(r"rundll32.exe C:\Users\Public\evil.dll,Start");
        assert!(
            t.image
                .unwrap()
                .to_string_lossy()
                .to_lowercase()
                .ends_with("rundll32.exe")
        );
        assert_eq!(t.payload, Some(PathBuf::from(r"C:\Users\Public\evil.dll")));
    }

    #[test]
    fn env_expansion_keeps_unknown() {
        assert_eq!(
            expand_env("%ORVEX_SURELY_UNSET%\\x"),
            "%ORVEX_SURELY_UNSET%\\x"
        );
    }
}
