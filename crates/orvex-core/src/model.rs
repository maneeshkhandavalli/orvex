//! Data types shared between the engine and the UI.
//!
//! Everything here is `Serialize` so it can cross the Tauri IPC boundary as-is.

use serde::{Deserialize, Serialize};

/// Overall risk classification.
///
/// Orvex deliberately has no "Safe" level: a scan can only ever say that it
/// found no risk indicators, never that something is guaranteed harmless.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    /// The user explicitly marked this item as trusted.
    Trusted,
    /// No notable risk indicators were found.
    Clean,
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn from_score(score: i32) -> Self {
        match score {
            i32::MIN..=14 => RiskLevel::Clean,
            15..=34 => RiskLevel::Low,
            35..=59 => RiskLevel::Medium,
            60..=79 => RiskLevel::High,
            _ => RiskLevel::Critical,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            RiskLevel::Trusted => "Trusted by you",
            RiskLevel::Clean => "No risk indicators found",
            RiskLevel::Low => "Low risk",
            RiskLevel::Medium => "Suspicious",
            RiskLevel::High => "High risk",
            RiskLevel::Critical => "Critical risk",
        }
    }

    pub fn is_alert_worthy(self) -> bool {
        self >= RiskLevel::High
    }
}

/// Category an indicator belongs to; used by the UI for grouping and icons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorKind {
    Signature,
    Origin,
    Location,
    Name,
    Content,
    CommandLine,
    Behavior,
    Reputation,
    Persistence,
}

/// One piece of evidence that contributed to a risk assessment.
///
/// `weight` is positive for evidence of risk and negative for evidence of
/// legitimacy. Every indicator carries a plain-language explanation so a
/// non-expert can understand why something was flagged.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Indicator {
    pub kind: IndicatorKind,
    pub weight: i32,
    pub title: String,
    pub explanation: String,
}

impl Indicator {
    pub fn new(
        kind: IndicatorKind,
        weight: i32,
        title: impl Into<String>,
        explanation: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            weight,
            title: title.into(),
            explanation: explanation.into(),
        }
    }
}

/// Combined verdict over a set of indicators.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Assessment {
    pub score: i32,
    pub level: RiskLevel,
    pub summary: String,
    pub indicators: Vec<Indicator>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// Valid Authenticode signature embedded in the file.
    Signed,
    /// Valid signature via a Windows security catalog (typical for OS files).
    CatalogSigned,
    /// Part of an MSIX / Microsoft Store package whose signature Windows
    /// verified at install time (files inside are not individually signed).
    PackageSigned,
    /// No signature present.
    Unsigned,
    /// A signature exists but the file was modified after signing.
    Tampered,
    /// Signature present but certificate is not trusted, expired, or revoked.
    Untrusted,
    /// Not a signable file type (e.g. a script) or the check is unsupported.
    NotApplicable,
    /// Verification failed for another reason (e.g. file locked).
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureInfo {
    pub status: SignatureStatus,
    pub signer: Option<String>,
    /// Raw status code from the platform API, for diagnostics.
    pub code: Option<i64>,
    pub detail: String,
}

/// Where a file came from, according to the Mark-of-the-Web (Zone.Identifier).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OriginInfo {
    /// 0 = local machine, 1 = intranet, 2 = trusted, 3 = internet, 4 = restricted
    pub zone_id: Option<u32>,
    pub host_url: Option<String>,
    pub referrer_url: Option<String>,
    /// Raw stream contents, preserved so quarantine/restore can keep the mark.
    #[serde(skip)]
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeInfo {
    pub is_dll: bool,
    pub is_64bit: bool,
    pub is_dotnet: bool,
    pub compile_timestamp: Option<i64>,
    pub sections: Vec<PeSection>,
    pub overlay_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeSection {
    pub name: String,
    pub raw_size: u32,
    pub entropy: f64,
    pub executable: bool,
    pub writable: bool,
}

/// Full result of inspecting a single file on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReport {
    pub path: String,
    pub exists: bool,
    pub file_name: String,
    pub size: u64,
    pub sha256: Option<String>,
    pub file_type: FileType,
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub hidden: bool,
    pub entropy: Option<f64>,
    pub signature: SignatureInfo,
    pub origin: Option<OriginInfo>,
    pub pe: Option<PeInfo>,
    pub assessment: Assessment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileType {
    Executable,
    Library,
    Installer,
    Script,
    Shortcut,
    Archive,
    Document,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupSource {
    RegistryRun,
    RegistryRunOnce,
    StartupFolder,
    ScheduledTask,
    Service,
    Winlogon,
    Other,
}

impl StartupSource {
    pub fn label(self) -> &'static str {
        match self {
            StartupSource::RegistryRun => "Registry Run key",
            StartupSource::RegistryRunOnce => "Registry RunOnce key",
            StartupSource::StartupFolder => "Startup folder",
            StartupSource::ScheduledTask => "Scheduled task",
            StartupSource::Service => "Service",
            StartupSource::Winlogon => "Winlogon",
            StartupSource::Other => "Other",
        }
    }
}

/// One persistence mechanism that launches something automatically.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupEntry {
    /// Stable identifier derived from source + location + name.
    pub id: String,
    pub source: StartupSource,
    /// Registry key, folder path, or task path where the entry lives.
    pub location: String,
    pub name: String,
    pub command: String,
    /// Executable resolved from the command line, if any.
    pub image_path: Option<String>,
    pub enabled: bool,
    /// True when it applies to every user (HKLM, all-users folder, services).
    pub machine_wide: bool,
    /// Extra description (task author, service display name...).
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessedStartupEntry {
    pub entry: StartupEntry,
    pub file: Option<FileReport>,
    pub assessment: Assessment,
    pub can_disable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessView {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub exe: Option<String>,
    pub command_line: String,
    pub memory_bytes: u64,
    pub start_time: u64,
    pub signer: Option<String>,
    pub signature: Option<SignatureStatus>,
    pub assessment: Assessment,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionView {
    pub protocol: String,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
    pub pid: u32,
    pub process_name: Option<String>,
    pub exe: Option<String>,
    pub assessment: Assessment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Scan,
    Detection,
    Download,
    StartupChange,
    Process,
    Action,
    System,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Scan => "scan",
            EventKind::Detection => "detection",
            EventKind::Download => "download",
            EventKind::StartupChange => "startup_change",
            EventKind::Process => "process",
            EventKind::Action => "action",
            EventKind::System => "system",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "scan" => EventKind::Scan,
            "detection" => EventKind::Detection,
            "download" => EventKind::Download,
            "startup_change" => EventKind::StartupChange,
            "process" => EventKind::Process,
            "action" => EventKind::Action,
            _ => EventKind::System,
        }
    }
}

/// A row in the security history timeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub id: i64,
    pub timestamp: i64,
    pub kind: EventKind,
    pub level: RiskLevel,
    pub title: String,
    pub detail: String,
    pub path: Option<String>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub timestamp: i64,
    pub original_path: String,
    pub sha256: String,
    pub size: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisabledStartupItem {
    pub id: i64,
    pub timestamp: i64,
    pub source: StartupSource,
    pub location: String,
    pub name: String,
    pub command: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustDecision {
    Trusted,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustRule {
    pub sha256: String,
    pub decision: TrustDecision,
    pub path_hint: String,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupScanSummary {
    pub timestamp: i64,
    pub total: usize,
    pub clean: usize,
    pub low: usize,
    pub medium: usize,
    pub high: usize,
    pub critical: usize,
    pub duration_ms: u64,
}
