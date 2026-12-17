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
            "This file belongs to a Microsoft Store / MSIX app. Windows verified the package signature when it was \
             installed, and the install folder is protected from modification.",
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
            // A trust decision never hides an antivirus detection.
            Some(TrustDecision::Trusted) if !antivirus_detected(&r.assessment) => {
                r.assessment = risk::trusted_override(r.assessment);
            }
            Some(TrustDecision::Trusted) => {}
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

/// Signature, origin, content and name/location indicators, with the
/// deception policy applied. Takes no file access, so the scoring policy can be
/// tested with synthetic signatures and origins.
fn core_indicators(
    path: &str,
    file_type: FileType,
    signature: &SignatureInfo,
    origin: Option<&OriginInfo>,
    pe: Option<&PeInfo>,
) -> Vec<Indicator> {
    let zone = origin.and_then(|o| o.zone_id);
    let from_internet = zone.map(|z| z >= 3).unwrap_or(false);
    let validly_signed = matches!(
        signature.status,
        SignatureStatus::Signed | SignatureStatus::CatalogSigned | SignatureStatus::PackageSigned
    );

    let mut indicators = Vec::new();
    indicators.extend(signature_indicators(signature, file_type, from_internet));
    indicators.extend(origin_indicators(origin, file_type));
    indicators.extend(content_indicators(pe, validly_signed));
    indicators.extend(heuristics::path_indicators(path, file_type));
    apply_deception_policy(&mut indicators, path, zone);
    indicators
}

const SIGNATURE_DOES_NOT_EXCUSE: &str = "Its discount is not applied because the file name is disguised: a \
     valid publisher signature doesn't excuse a program disguised as a document. The signature covers the \
     file's contents, not its name, so anyone can rename a signed program to trick people into running it.";

/// A deceptive file name (`invoice.pdf.exe`, or a right-to-left override) is
/// evidence of intent that a valid signature must not offset, because the name
/// isn't covered by the signature. When one is present:
/// - trust discounts from valid signatures are set to 0 but stay visible, with
///   the reason; penalties (tampered or untrusted signatures) are left alone;
/// - if the file also came from the internet or a restricted site, one
///   combined-risk indicator (+15) is added.
///
/// Self-extracting-archive names (`.zip.exe`, `.rar.exe`) keep their signature
/// discount; see [`heuristics::Deception::overrides_signature_trust`].
fn apply_deception_policy(indicators: &mut Vec<Indicator>, path: &str, zone: Option<u32>) {
    let deceptive = heuristics::deceptions(path)
        .into_iter()
        .any(heuristics::Deception::overrides_signature_trust);
    if !deceptive {
        return;
    }

    for i in indicators
        .iter_mut()
        .filter(|i| i.kind == IndicatorKind::Signature && i.weight < 0)
    {
        i.weight = 0;
        i.explanation = format!("{} {SIGNATURE_DOES_NOT_EXCUSE}", i.explanation);
    }

    let combined = match zone {
        Some(3) => Some((
            "Disguised program downloaded from the internet",
            "Windows marked this file as downloaded from the internet, and its name is built to make a program \
             look like a harmless file. Disguised downloads are one of the most common ways people are tricked \
             into running malware.",
        )),
        Some(4) => Some((
            "Disguised program from a restricted site",
            "Windows marked this file as coming from a site in the Restricted zone, which it treats as \
             untrusted, and its name is built to make a program look like a harmless file.",
        )),
        _ => None,
    };
    if let Some((title, explanation)) = combined
        && !indicators.iter().any(|i| i.title == title)
    {
        indicators.push(Indicator::new(
            IndicatorKind::Origin,
            15,
            title,
            explanation,
        ));
    }
}

/// Ask the antivirus only about files that can run or carry something that
/// can. Windows' own catalog-signed files are skipped: there are many of them
/// in a startup check and the antivirus already covers them.
fn wants_antivirus_scan(file_type: FileType, signature: SignatureStatus) -> bool {
    matches!(
        file_type,
        FileType::Executable
            | FileType::Library
            | FileType::Installer
            | FileType::Script
            | FileType::Shortcut
            | FileType::Archive
    ) && signature != SignatureStatus::CatalogSigned
}

const ANTIVIRUS_DETECTED: &str = "Your antivirus says this is malware";

fn antivirus_detected(a: &crate::model::Assessment) -> bool {
    a.indicators.iter().any(|i| i.title == ANTIVIRUS_DETECTED)
}

fn antivirus_indicator(verdict: platform::AvVerdict) -> Option<Indicator> {
    match verdict {
        platform::AvVerdict::Detected => Some(Indicator::new(
            IndicatorKind::Reputation,
            100,
            ANTIVIRUS_DETECTED,
            "Orvex asked the antivirus registered with Windows (usually Microsoft Defender) to scan this \
             file, and it recognised it as malware. Don't open it. Quarantine it here, or remove it from \
             Windows Security.",
        )),
        // Shown, but with no weight: "not recognised" is not evidence of safety.
        platform::AvVerdict::NotDetected => Some(Indicator::new(
            IndicatorKind::Reputation,
            0,
            "Your antivirus didn't recognise it as malware",
            "Orvex asked the antivirus registered with Windows (usually Microsoft Defender) to scan this \
             file, and it found no known malware. That doesn't prove the file is harmless: new malware \
             often goes unrecognised for a while.",
        )),
        platform::AvVerdict::Unavailable => None,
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

    let mut indicators = core_indicators(
        &path_str,
        file_type,
        &signature,
        origin.as_ref(),
        pe.as_ref(),
    );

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

    if full && !data.is_empty() && wants_antivirus_scan(file_type, signature.status) {
        indicators.extend(antivirus_indicator(platform::antivirus_scan(
            &data, &path_str,
        )));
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
    fn antivirus_detection_dominates_and_no_detection_adds_nothing() {
        let hit = antivirus_indicator(platform::AvVerdict::Detected).unwrap();
        let a = risk::assess(vec![
            Indicator::new(IndicatorKind::Signature, -30, "signed", ""),
            hit,
        ]);
        assert_eq!(a.level, RiskLevel::High);
        assert!(antivirus_detected(&a));

        let miss = antivirus_indicator(platform::AvVerdict::NotDetected).unwrap();
        assert_eq!(miss.weight, 0);
        assert!(antivirus_indicator(platform::AvVerdict::Unavailable).is_none());
    }

    #[test]
    fn trust_never_hides_an_antivirus_detection() {
        let dir = std::env::temp_dir().join(format!("orvex-av-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("note.txt");
        std::fs::write(&p, "plain").unwrap();
        let inspector = Inspector::new();
        let mut r = inspector.inspect(&p);
        let hash = r.sha256.clone().unwrap();
        inspector.set_rules(HashMap::from([(hash, TrustDecision::Trusted)]));
        assert_eq!(inspector.inspect(&p).assessment.level, RiskLevel::Trusted);

        r.assessment = risk::assess(vec![
            antivirus_indicator(platform::AvVerdict::Detected).unwrap(),
        ]);
        assert_eq!(
            inspector.apply_rules(r).assessment.level,
            RiskLevel::Critical
        );
        let _ = std::fs::remove_dir_all(dir);
    }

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

    // ---- Deception vs signature trust -------------------------------------

    fn sig(status: SignatureStatus, signer: Option<&str>) -> SignatureInfo {
        SignatureInfo {
            status,
            signer: signer.map(Into::into),
            code: None,
            detail: "test".into(),
        }
    }

    fn origin(zone: u32) -> OriginInfo {
        OriginInfo {
            zone_id: Some(zone),
            host_url: Some("https://example.invalid/file".into()),
            referrer_url: None,
            raw: String::new(),
        }
    }

    /// Score an executable named `name` in a Downloads folder.
    fn score(name: &str, signature: &SignatureInfo, zone: Option<u32>) -> Assessment {
        let path = format!(r"C:\Users\test\Downloads\{name}");
        let o = zone.map(origin);
        risk::assess(core_indicators(
            &path,
            FileType::Executable,
            signature,
            o.as_ref(),
            None,
        ))
    }

    fn microsoft() -> SignatureInfo {
        sig(SignatureStatus::Signed, Some("Microsoft Corporation"))
    }
    fn third_party() -> SignatureInfo {
        sig(SignatureStatus::Signed, Some("Contoso Ltd"))
    }

    const INTERNET: Option<u32> = Some(3);
    const RESTRICTED: Option<u32> = Some(4);
    const LOCAL: Option<u32> = None;
    const RTLO_NAME: &str = "photo\u{202E}gpj.exe";

    /// One matrix row: label, file name, signature, zone, expected score and level.
    type Case = (
        &'static str,
        &'static str,
        SignatureInfo,
        Option<u32>,
        i32,
        RiskLevel,
    );

    #[test]
    fn deception_scoring_matrix() {
        use RiskLevel::*;
        let catalog = sig(SignatureStatus::CatalogSigned, Some("Microsoft Windows"));
        let unsigned = sig(SignatureStatus::Unsigned, None);
        let tampered = sig(SignatureStatus::Tampered, Some("Contoso Ltd"));
        let untrusted = sig(SignatureStatus::Untrusted, Some("Contoso Ltd"));

        #[rustfmt::skip]
        let cases: Vec<Case> = vec![
            // Normally named programs keep their signature discounts (unchanged).
            ("microsoft, normal, internet",   "setup.exe",       microsoft(),       INTERNET,   0,   Clean),
            ("microsoft, normal, local",      "setup.exe",       microsoft(),       LOCAL,      0,   Clean),
            ("third-party, normal, internet", "setup.exe",       third_party(),     INTERNET,   0,   Clean),
            ("unsigned, normal, internet",    "setup.exe",       unsigned.clone(),  INTERNET,   33,  Low),
            ("unsigned, normal, local",       "setup.exe",       unsigned.clone(),  LOCAL,      20,  Low),
            // Disguised as a document: signature discount suppressed.
            ("microsoft, disguised, internet",  "invoice.pdf.exe", microsoft(),     INTERNET,   68,  High),
            ("microsoft, disguised, local",     "invoice.pdf.exe", microsoft(),     LOCAL,      50,  Medium),
            ("catalog, disguised, internet",    "invoice.pdf.exe", catalog,         INTERNET,   68,  High),
            ("third-party, disguised, internet","invoice.pdf.exe", third_party(),   INTERNET,   68,  High),
            ("third-party, disguised, local",   "invoice.pdf.exe", third_party(),   LOCAL,      50,  Medium),
            ("third-party, disguised, restricted", "invoice.pdf.exe", third_party(), RESTRICTED, 90, Critical),
            ("unsigned, disguised, internet",   "invoice.pdf.exe", unsigned.clone(), INTERNET,  93,  Critical),
            ("unsigned, disguised, local",      "invoice.pdf.exe", unsigned.clone(), LOCAL,     65,  High),
            // Right-to-left override trick.
            ("microsoft, text-direction, internet", RTLO_NAME,     microsoft(),     INTERNET,   83,  Critical),
            ("microsoft, text-direction, local",    RTLO_NAME,     microsoft(),     LOCAL,      65,  High),
            // Self-extracting archives keep the discount (exception preserved).
            ("third-party, sfx .zip.exe, internet", "drivers.zip.exe", third_party(), INTERNET, 38,  Medium),
            ("microsoft, sfx .rar.exe, local",      "files.rar.exe",   microsoft(),   LOCAL,    20,  Low),
            // Signature penalties are never suppressed.
            ("tampered, disguised, internet",   "invoice.pdf.exe", tampered,        INTERNET,   100, Critical),
            ("untrusted, disguised, internet",  "invoice.pdf.exe", untrusted,       INTERNET,   98,  Critical),
        ];

        let mut failures = Vec::new();
        for (label, name, signature, zone, want_score, want_level) in &cases {
            let a = score(name, signature, *zone);
            if a.score != *want_score || a.level != *want_level {
                failures.push(format!(
                    "{label}: got {} {:?}, want {want_score} {want_level:?}\n  {:?}",
                    a.score,
                    a.level,
                    a.indicators
                        .iter()
                        .map(|i| (i.weight, i.title.as_str()))
                        .collect::<Vec<_>>()
                ));
            }
        }
        assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    }

    fn signature_indicator(a: &Assessment) -> &Indicator {
        a.indicators
            .iter()
            .find(|i| i.kind == IndicatorKind::Signature)
            .expect("signature indicator present")
    }

    fn count_titled(a: &Assessment, title: &str) -> usize {
        a.indicators.iter().filter(|i| i.title == title).count()
    }

    #[test]
    fn suppressed_signature_stays_visible_with_weight_zero_and_reason() {
        for s in [microsoft(), third_party()] {
            let a = score("invoice.pdf.exe", &s, INTERNET);
            let i = signature_indicator(&a);
            assert_eq!(i.weight, 0, "{i:?}");
            assert!(i.title.starts_with("Signed by"), "{i:?}");
            assert!(
                i.explanation
                    .contains("doesn't excuse a program disguised as a document"),
                "{i:?}"
            );
        }
    }

    #[test]
    fn normal_names_keep_their_signature_discount() {
        assert_eq!(
            signature_indicator(&score("setup.exe", &microsoft(), INTERNET)).weight,
            -30
        );
        assert_eq!(
            signature_indicator(&score("setup.exe", &third_party(), INTERNET)).weight,
            -15
        );
        let sfx = score("drivers.zip.exe", &third_party(), INTERNET);
        assert_eq!(signature_indicator(&sfx).weight, -15);
        assert_eq!(
            count_titled(&sfx, "Disguised program downloaded from the internet"),
            0
        );
    }

    #[test]
    fn signature_penalties_are_not_suppressed() {
        let tampered = sig(SignatureStatus::Tampered, Some("Contoso Ltd"));
        assert_eq!(
            signature_indicator(&score("invoice.pdf.exe", &tampered, INTERNET)).weight,
            65
        );
        let untrusted = sig(SignatureStatus::Untrusted, Some("Contoso Ltd"));
        assert_eq!(
            signature_indicator(&score("invoice.pdf.exe", &untrusted, INTERNET)).weight,
            30
        );
    }

    #[test]
    fn combined_origin_indicator_matches_zone_and_is_added_once() {
        let internet = score("invoice.pdf.exe", &third_party(), INTERNET);
        assert_eq!(
            count_titled(&internet, "Disguised program downloaded from the internet"),
            1
        );
        assert_eq!(
            count_titled(&internet, "Disguised program from a restricted site"),
            0
        );

        let restricted = score("invoice.pdf.exe", &third_party(), RESTRICTED);
        assert_eq!(
            count_titled(&restricted, "Disguised program from a restricted site"),
            1
        );
        assert_eq!(
            count_titled(
                &restricted,
                "Disguised program downloaded from the internet"
            ),
            0
        );

        let local = score("invoice.pdf.exe", &third_party(), LOCAL);
        assert!(
            local
                .indicators
                .iter()
                .all(|i| !i.title.starts_with("Disguised program"))
        );

        // Both tricks in one name still add the combined indicator only once.
        let both = score("inv\u{202E}oice.pdf.exe", &third_party(), INTERNET);
        assert_eq!(
            count_titled(&both, "Disguised program downloaded from the internet"),
            1
        );

        // Applying the policy again changes nothing.
        let path = r"C:\Users\test\Downloads\invoice.pdf.exe";
        let o = origin(3);
        let mut ind = core_indicators(path, FileType::Executable, &third_party(), Some(&o), None);
        let before = ind
            .iter()
            .map(|i| (i.weight, i.title.clone()))
            .collect::<Vec<_>>();
        apply_deception_policy(&mut ind, path, Some(3));
        assert_eq!(
            before,
            ind.iter()
                .map(|i| (i.weight, i.title.clone()))
                .collect::<Vec<_>>()
        );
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
