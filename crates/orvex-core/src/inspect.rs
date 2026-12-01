//! Static inspection of a single file: hashing, signature, origin, PE
//! structure, and heuristics, combined into an explainable assessment.

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::sync::{Mutex, RwLock};
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};

use crate::heuristics;
use crate::model::*;
use crate::pe;
use crate::platform;
use crate::risk;

/// Files larger than this are hashed in a streaming fashion and only their
/// headers are parsed (no full-content entropy).
const FULL_READ_LIMIT: u64 = 64 * 1024 * 1024;
const HEADER_READ: usize = 64 * 1024;

fn unix(t: std::io::Result<std::time::SystemTime>) -> Option<i64> {
    t.ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
}

fn missing_report(path: &Path) -> FileReport {
    let indicators = vec![Indicator::new(
        IndicatorKind::Persistence,
        10,
        "Points to a file that doesn't exist",
        "The referenced program is missing. This can be left over from uninstalled software, or a sign that \
         something was removed or is hiding.",
    )];
    FileReport {
        path: path.to_string_lossy().into_owned(),
        exists: false,
        file_name: path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        size: 0,
        sha256: None,
        file_type: FileType::Other,
        created: None,
        modified: None,
        hidden: false,
        entropy: None,
        signature: SignatureInfo {
            status: SignatureStatus::Error,
            signer: None,
            code: None,
            detail: "File not found.".into(),
        },
        origin: None,
        pe: None,
        assessment: risk::assess(indicators),
    }
}

/// Read the file once: full SHA-256 plus either the whole content (small
/// files) or just the header (large files).
fn read_and_hash(path: &Path, size: u64) -> std::io::Result<(String, Vec<u8>, bool)> {
    let mut f = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    if size <= FULL_READ_LIMIT {
        let mut data = Vec::with_capacity(size as usize);
        f.read_to_end(&mut data)?;
        hasher.update(&data);
        return Ok((hex::encode(hasher.finalize()), data, true));
    }
    let mut header = Vec::with_capacity(HEADER_READ);
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if header.len() < HEADER_READ {
            let take = (HEADER_READ - header.len()).min(n);
            header.extend_from_slice(&buf[..take]);
        }
        hasher.update(&buf[..n]);
    }
    Ok((hex::encode(hasher.finalize()), header, false))
}

fn signature_indicators(
    sig: &SignatureInfo,
    file_type: FileType,
    from_internet: bool,
) -> Vec<Indicator> {
    use IndicatorKind::Signature as S;
    let signer = sig
        .signer
        .clone()
        .unwrap_or_else(|| "an unknown publisher".into());
    let is_ms = signer.to_ascii_lowercase().starts_with("microsoft");
    match sig.status {
        SignatureStatus::Signed if is_ms => vec![Indicator::new(
            S,
            -30,
            format!("Signed by {signer}"),
            "The file carries a valid Microsoft signature and has not been modified since signing.",
        )],
        SignatureStatus::Signed => vec![Indicator::new(
            S,
            -15,
            format!("Signed by {signer}"),
            "A valid signature confirms who published the file and that it hasn't been altered. It does not by \
             itself prove the publisher is trustworthy.",
        )],
        SignatureStatus::PackageSigned => vec![Indicator::new(
            S,
            -20,
            "Part of a signed app package",
            "This file belongs to a Microsoft Store / MSIX app. Windows verified the package signature when it was              installed, and the install folder is protected from modification.",
        )],
        SignatureStatus::CatalogSigned => vec![Indicator::new(
            S,
            -30,
            format!("Verified by Windows catalog ({signer})"),
            "This file's hash is listed in a signed Windows security catalog, which is how most Windows \
             components are signed.",
        )],
        SignatureStatus::Unsigned => {
            let executable = matches!(
                file_type,
                FileType::Executable | FileType::Library | FileType::Installer
            );
            if !executable {
                return vec![];
            }
            let mut v = vec![Indicator::new(
                S,
                15,
                "No digital signature",
                "The publisher of this program cannot be verified. Many small or open-source tools are unsigned, \
                 but so is most malware.",
            )];
            if from_internet {
                v.push(Indicator::new(
                    IndicatorKind::Origin,
                    10,
                    "Unsigned program downloaded from the internet",
                    "Combining no signature with an internet origin is the most common profile of malicious downloads.",
                ));
            }
            v
        }
        SignatureStatus::Tampered => vec![Indicator::new(
            S,
            65,
            "Signature is broken: file was modified after signing",
            "The file claims a publisher but its contents no longer match the signature. This strongly suggests \
             tampering (for example, a patched or 'cracked' program).",
        )],
        SignatureStatus::Untrusted => vec![Indicator::new(
            S,
            30,
            "Signature is not trusted",
            sig.detail.clone(),
        )],
        SignatureStatus::NotApplicable | SignatureStatus::Error => vec![],
    }
}

fn content_indicators(pe: Option<&PeInfo>, signed: bool) -> Vec<Indicator> {
    let Some(pe) = pe else { return vec![] };
    let mut v = Vec::new();
    // Packing is common for legitimate signed installers; only weigh it when
    // the publisher can't be verified.
    if signed {
        return v;
    }
    if let Some(packer) = pe.sections.iter().find_map(|s| {
        pe::PACKER_SECTIONS
            .iter()
            .find(|(n, _)| s.name.eq_ignore_ascii_case(n))
            .map(|(_, p)| *p)
    }) {
        v.push(Indicator::new(
            IndicatorKind::Content,
            15,
            format!("Packed with {packer}"),
            "The program's code is compressed or protected, which hides it from inspection. Legitimate software \
             sometimes does this, but malware does it far more often.",
        ));
    } else if pe
        .sections
        .iter()
        .any(|s| s.executable && s.raw_size > 4096 && s.entropy > 7.2)
    {
        v.push(Indicator::new(
            IndicatorKind::Content,
            15,
            "Code appears compressed or encrypted",
            "Part of the program's code looks random, a common sign it is packed to hide what it does.",
        ));
    }
    if pe
        .sections
        .iter()
        .any(|s| s.executable && s.writable && s.raw_size > 0)
    {
        v.push(Indicator::new(
            IndicatorKind::Content,
            5,
            "Self-modifying code section",
            "A code section is marked both writable and executable, typical of unpacking stubs.",
        ));
    }
    v
}

fn origin_indicators(origin: Option<&OriginInfo>, file_type: FileType) -> Vec<Indicator> {
    let Some(o) = origin else { return vec![] };
    let host = o
        .host_url
        .as_deref()
        .or(o.referrer_url.as_deref())
        .and_then(|u| u.split("://").nth(1))
        .and_then(|r| r.split('/').next())
        .map(|h| format!(" ({h})"))
        .unwrap_or_default();
    match o.zone_id {
        Some(3) => {
            let weight = match file_type {
                FileType::Script => 15,
                FileType::Shortcut => 20,
                _ => 3,
            };
            vec![Indicator::new(
                IndicatorKind::Origin,
                weight,
                format!("Downloaded from the internet{host}"),
                "Windows marked this file as coming from the internet.",
            )]
        }
        Some(4) => vec![Indicator::new(
            IndicatorKind::Origin,
            25,
            format!("From a restricted site{host}"),
            "Windows classifies the source of this file as untrusted.",
        )],
        _ => vec![],
    }
}

/// Files inside `Program Files\WindowsApps\<package>\` belong to MSIX
/// packages. The folder is writable only by the system, and the package's
/// `AppxSignature.p7x` was verified at install time.
fn package_signature(path: &Path) -> Option<SignatureInfo> {
    let p = heuristics::norm(&path.to_string_lossy());
    let idx = p.find("/program files/windowsapps/")?;
    let rest = &p[idx + "/program files/windowsapps/".len()..];
    let pkg = rest.split('/').next().filter(|s| !s.is_empty())?;
    let original = path.to_string_lossy();
    let root = Path::new(&original[..idx + "/program files/windowsapps/".len() + pkg.len()]);
    if !root.join("AppxSignature.p7x").is_file() {
        return None;
    }
    let publisher = pkg
        .split('_')
        .next()
        .unwrap_or(pkg)
        .split('.')
        .next()
        .unwrap_or("")
        .to_string();
    Some(SignatureInfo {
        status: SignatureStatus::PackageSigned,
        signer: (!publisher.is_empty()).then(|| format!("{publisher} (app package)")),
        code: None,
        detail: "Part of an MSIX / Microsoft Store package. Windows verified its signature at install time.".into(),
    })
}

/// Inspects files with an in-memory cache keyed by path + size + mtime, and
/// applies the user's trust/block list on every lookup.
#[derive(Default)]
pub struct Inspector {
    cache: Mutex<HashMap<String, (u64, i64, FileReport)>>,
    rules: RwLock<HashMap<String, TrustDecision>>,
}

impl Inspector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_rules(&self, rules: HashMap<String, TrustDecision>) {
        *self.rules.write().unwrap() = rules;
    }

    pub fn clear_cache(&self) {
        self.cache.lock().unwrap().clear();
    }

    pub fn inspect(&self, path: &Path) -> FileReport {
        let report = self.inspect_uncached_if_changed(path);
        self.apply_rules(report)
    }

    fn apply_rules(&self, mut r: FileReport) -> FileReport {
        let Some(hash) = &r.sha256 else { return r };
        match self.rules.read().unwrap().get(hash) {
            Some(TrustDecision::Trusted) => {
                r.assessment = risk::trusted_override(r.assessment);
            }
            Some(TrustDecision::Blocked) => {
                let mut ind = r.assessment.indicators.clone();
                ind.push(Indicator::new(
                    IndicatorKind::Reputation,
                    100,
                    "On your block list",
                    "You previously blocked this exact file (matched by its SHA-256 hash).",
                ));
                r.assessment = risk::assess(ind);
            }
            None => {}
        }
        r
    }

    fn inspect_uncached_if_changed(&self, path: &Path) -> FileReport {
        let key = path.to_string_lossy().to_ascii_lowercase();
        let meta = std::fs::metadata(path);
        if let Ok(m) = &meta {
            let mtime = unix(m.modified()).unwrap_or(0);
            if let Some((size, mt, rep)) = self.cache.lock().unwrap().get(&key)
                && *size == m.len()
                && *mt == mtime
            {
                return rep.clone();
            }
            let rep = inspect_file(path);
            self.cache
                .lock()
                .unwrap()
                .insert(key, (m.len(), mtime, rep.clone()));
            rep
        } else {
            missing_report(path)
        }
    }
}

/// Inspect a file without caching or trust rules.
pub fn inspect_file(path: &Path) -> FileReport {
    let Ok(meta) = std::fs::metadata(path) else {
        return missing_report(path);
    };
    if meta.is_dir() {
        let mut r = missing_report(path);
        r.exists = true;
        r.assessment = risk::assess(vec![]);
        r.signature.detail = "This is a folder, not a file.".into();
        return r;
    }
    let size = meta.len();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let path_str = path.to_string_lossy().into_owned();

    let (sha256, data, full) = match read_and_hash(path, size) {
        Ok(v) => (Some(v.0), v.1, v.2),
        Err(_) => (None, Vec::new(), false),
    };

    let pe = pe::parse(&data, size);
    let is_pe = pe.is_some();
    let file_type = heuristics::classify(
        &file_name,
        is_pe,
        pe.as_ref().map(|p| p.is_dll).unwrap_or(false),
    );
    let entropy = (full && !data.is_empty()).then(|| (pe::entropy(&data) * 100.0).round() / 100.0);
    let origin = platform::read_origin(path);
    let hidden = platform::is_hidden(&meta);

    let signature = if matches!(
        file_type,
        FileType::Executable | FileType::Library | FileType::Installer | FileType::Script
    ) {
        platform::verify_signature(path)
    } else {
        SignatureInfo {
            status: SignatureStatus::NotApplicable,
            signer: None,
            code: None,
            detail: "Signatures are not checked for this file type.".into(),
        }
    };

    let signature = match signature.status {
        SignatureStatus::Unsigned | SignatureStatus::NotApplicable => {
            package_signature(path).unwrap_or(signature)
        }
        _ => signature,
    };

    let from_internet = origin
        .as_ref()
        .and_then(|o| o.zone_id)
        .map(|z| z >= 3)
        .unwrap_or(false);
    let validly_signed = matches!(
        signature.status,
        SignatureStatus::Signed | SignatureStatus::CatalogSigned | SignatureStatus::PackageSigned
    );

    let mut indicators = Vec::new();
    indicators.extend(signature_indicators(&signature, file_type, from_internet));
    indicators.extend(origin_indicators(origin.as_ref(), file_type));
    indicators.extend(content_indicators(pe.as_ref(), validly_signed));
    indicators.extend(heuristics::path_indicators(&path_str, file_type));

    // Extension says "document" but content is a program.
    if is_pe
        && !matches!(
            heuristics::extension(&file_name).as_str(),
            "exe"
                | "dll"
                | "sys"
                | "scr"
                | "com"
                | "cpl"
                | "ocx"
                | "efi"
                | "mui"
                | "drv"
                | "node"
                | "pyd"
                | "winmd"
                | "ax"
                | "tlb"
                | "msstyles"
                | "bin"
                | "tmp"
                | ""
        )
    {
        indicators.push(Indicator::new(
            IndicatorKind::Name,
            30,
            "Program disguised with a non-program extension",
            format!(
                "This file is a Windows program even though its name ends in '.{}'.",
                heuristics::extension(&file_name)
            ),
        ));
    }

    if hidden
        && matches!(
            file_type,
            FileType::Executable | FileType::Library | FileType::Script
        )
    {
        indicators.push(Indicator::new(
            IndicatorKind::Location,
            15,
            "Hidden file",
            "The file is marked hidden, so it doesn't show up in File Explorer by default.",
        ));
    }

    if sha256.is_none() {
        indicators.push(Indicator::new(
            IndicatorKind::Content,
            0,
            "Could not read the file",
            "The file is locked or access was denied, so its contents could not be checked.",
        ));
    }

    FileReport {
        path: path_str,
        exists: true,
        file_name,
        size,
        sha256,
        file_type,
        created: unix(meta.created()),
        modified: unix(meta.modified()),
        hidden,
        entropy,
        signature,
        origin,
        pe,
        assessment: risk::assess(indicators),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_is_flagged_but_low() {
        let r = inspect_file(Path::new(r"C:\definitely\not\here\x.exe"));
        assert!(!r.exists);
        assert!(r.assessment.level <= RiskLevel::Low);
    }

    #[test]
    fn plain_text_file_is_clean() {
        let dir = std::env::temp_dir().join(format!("orvex-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("notes.txt");
        std::fs::write(&p, b"hello").unwrap();
        let r = inspect_file(&p);
        assert_eq!(r.assessment.level, RiskLevel::Clean);
        assert_eq!(
            r.sha256.as_deref(),
            Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn disguised_pe_detected() {
        let dir = std::env::temp_dir().join(format!("orvex-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("photo.jpg");
        // Minimal bytes that pass the MZ/PE signature check.
        let mut d = vec![0u8; 0x200];
        d[0..2].copy_from_slice(b"MZ");
        d[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        std::fs::write(&p, &d).unwrap();
        let r = inspect_file(&p);
        assert!(
            r.assessment
                .indicators
                .iter()
                .any(|i| i.title.contains("disguised")),
            "{:#?}",
            r.assessment
        );
        std::fs::remove_dir_all(dir).ok();
    }
}
