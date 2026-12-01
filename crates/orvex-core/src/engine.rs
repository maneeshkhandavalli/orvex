//! High-level orchestration used by the desktop app.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use serde::Serialize;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::error::{Error, Result};
use crate::heuristics;
use crate::inspect::Inspector;
use crate::model::*;
use crate::platform;
use crate::quarantine;
use crate::risk;
use crate::store::{Store, now};

const KEY_LAST_SCAN: &str = "last_startup_scan";
const KEY_BASELINE: &str = "startup_baseline";

/// Processes that Windows cannot survive losing.
const CRITICAL_PROCESSES: &[&str] = &[
    "csrss.exe",
    "lsass.exe",
    "winlogon.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe",
    "system",
    "registry",
];

#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    pub last_scan: Option<StartupScanSummary>,
    pub quarantine_count: usize,
    pub trusted_count: usize,
    pub blocked_count: usize,
    pub disabled_startup_count: usize,
    pub detections_7d: usize,
    pub recent_events: Vec<SecurityEvent>,
}

pub struct Engine {
    pub data_dir: PathBuf,
    pub store: Store,
    pub inspector: Inspector,
    quarantine_dir: PathBuf,
    disabled_dir: PathBuf,
    self_exe: Option<String>,
    last_startup: Mutex<Vec<AssessedStartupEntry>>,
    sys: Mutex<System>,
    seen_pids: Mutex<Option<HashSet<u32>>>,
    alerted: Mutex<HashSet<String>>,
}

/// The user's Downloads folder (honours a relocated "Downloads" known folder).
pub fn downloads_dir() -> Option<PathBuf> {
    dirs::download_dir().filter(|p| p.is_dir())
}

fn lower(p: &str) -> String {
    p.to_ascii_lowercase()
}

impl Engine {
    pub fn new(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let store = Store::open(&data_dir.join("orvex.db"))?;
        let inspector = Inspector::new();
        inspector.set_rules(store.trust_map()?);
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            quarantine_dir: data_dir.join("quarantine"),
            disabled_dir: data_dir.join("disabled-startup"),
            store,
            inspector,
            self_exe: std::env::current_exe()
                .ok()
                .map(|p| lower(&p.to_string_lossy())),
            last_startup: Mutex::new(Vec::new()),
            sys: Mutex::new(
                System::new()
                    .map_err(|e| Error::msg(format!("process enumeration unavailable: {e}")))?,
            ),
            seen_pids: Mutex::new(None),
            alerted: Mutex::new(HashSet::new()),
        })
    }

    fn reload_rules(&self) -> Result<()> {
        self.inspector.set_rules(self.store.trust_map()?);
        Ok(())
    }

    // ---- file inspection --------------------------------------------------

    pub fn inspect(&self, path: &Path, record: bool) -> Result<FileReport> {
        let report = self.inspector.inspect(path);
        if record {
            self.store.add_event(
                EventKind::Scan,
                report.assessment.level,
                &format!("Inspected {}", report.file_name),
                &report.assessment.summary,
                Some(&report.path),
                report.sha256.as_deref(),
            )?;
        }
        Ok(report)
    }

    /// Inspect a newly downloaded file and record it in the history.
    pub fn inspect_download(&self, path: &Path) -> Result<FileReport> {
        let report = self.inspector.inspect(path);
        let level = report.assessment.level;
        let kind = if level.is_alert_worthy() {
            EventKind::Detection
        } else {
            EventKind::Download
        };
        self.store.add_event(
            kind,
            level,
            &format!("New download: {}", report.file_name),
            &report.assessment.summary,
            Some(&report.path),
            report.sha256.as_deref(),
        )?;
        Ok(report)
    }

    /// Recent potentially-executable files in the user's Downloads folder.
    pub fn downloads(&self, limit: usize) -> Vec<FileReport> {
        let Some(dir) = downloads_dir() else {
            return Vec::new();
        };
        let mut files: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
        let mut visit = |d: &Path| {
            if let Ok(rd) = std::fs::read_dir(d) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_file()
                        && heuristics::is_interesting_download(&e.file_name().to_string_lossy())
                    {
                        let t = e
                            .metadata()
                            .and_then(|m| m.modified())
                            .unwrap_or(std::time::UNIX_EPOCH);
                        files.push((t, p));
                    }
                }
            }
        };
        visit(&dir);
        files.sort_by_key(|f| std::cmp::Reverse(f.0));
        files.truncate(limit);
        files
            .into_iter()
            .map(|(_, p)| self.inspector.inspect(&p))
            .collect()
    }

    // ---- startup / persistence -------------------------------------------

    fn assess_entry(&self, entry: StartupEntry) -> AssessedStartupEntry {
        let file = entry
            .image_path
            .as_ref()
            .map(|p| self.inspector.inspect(Path::new(p)));
        let mut extra = heuristics::command_line_indicators(&entry.command);

        match entry.source {
            StartupSource::Winlogon => extra.push(Indicator::new(
                IndicatorKind::Persistence,
                60,
                "Windows logon program has been changed",
                format!(
                    "The Winlogon '{}' value is not the Windows default. Malware changes it to start with every \
                     login. {}",
                    entry.name,
                    entry.description.clone().unwrap_or_default()
                ),
            )),
            StartupSource::Other if entry.location.contains("Image File Execution Options") => extra.push(
                Indicator::new(
                    IndicatorKind::Persistence,
                    40,
                    "Program launch is being redirected",
                    format!(
                        "Whenever '{}' starts, Windows runs '{}' instead. Some developer tools use this, but it is \
                         also a known malware technique.",
                        entry.name, entry.command
                    ),
                ),
            ),
            StartupSource::RegistryRunOnce => extra.push(Indicator::new(
                IndicatorKind::Persistence,
                5,
                "Runs once at next sign-in",
                "RunOnce entries are used by installers, but also by malware to finish infection after a reboot.",
            )),
            _ => {}
        }

        if let (Some(img), Some(me)) = (&entry.image_path, &self.self_exe)
            && &lower(img) == me
        {
            extra.push(Indicator::new(
                IndicatorKind::Reputation,
                -100,
                "This is Orvex",
                "Orvex's own startup entry.",
            ));
        }

        let base = file
            .as_ref()
            .map(|f| f.assessment.clone())
            .unwrap_or_else(|| risk::assess(vec![]));
        let assessment = risk::merge(base, extra);
        let can_disable = platform::can_disable(entry.source) && entry.enabled;
        AssessedStartupEntry {
            entry,
            file,
            assessment,
            can_disable,
        }
    }

    /// Enumerate and assess every startup entry. Records a scan event and a
    /// detection event for each high-risk entry.
    pub fn startup_scan(&self) -> Result<(Vec<AssessedStartupEntry>, StartupScanSummary)> {
        let started = Instant::now();
        let mut entries: Vec<AssessedStartupEntry> = platform::startup_entries()
            .into_iter()
            .map(|e| self.assess_entry(e))
            .collect();
        entries.sort_by_key(|e| std::cmp::Reverse(e.assessment.score));

        let count = |l: RiskLevel| entries.iter().filter(|e| e.assessment.level == l).count();
        let summary = StartupScanSummary {
            timestamp: now(),
            total: entries.len(),
            clean: count(RiskLevel::Clean) + count(RiskLevel::Trusted),
            low: count(RiskLevel::Low),
            medium: count(RiskLevel::Medium),
            high: count(RiskLevel::High),
            critical: count(RiskLevel::Critical),
            duration_ms: started.elapsed().as_millis() as u64,
        };

        let flagged = summary.high + summary.critical;
        let worst = entries
            .first()
            .map(|e| e.assessment.level)
            .unwrap_or(RiskLevel::Clean);
        self.store.add_event(
            EventKind::Scan,
            if flagged > 0 { worst } else { RiskLevel::Clean },
            "Startup security check completed",
            &format!(
                "Checked {} startup items in {:.1}s: {} high-risk, {} suspicious, {} low-risk.",
                summary.total,
                summary.duration_ms as f64 / 1000.0,
                flagged,
                summary.medium,
                summary.low
            ),
            None,
            None,
        )?;
        for e in entries
            .iter()
            .filter(|e| e.assessment.level.is_alert_worthy())
        {
            self.record_detection_once(
                &format!("startup:{}:{}", e.entry.id, e.entry.command),
                EventKind::Detection,
                e.assessment.level,
                &format!("Risky startup item: {}", e.entry.name),
                &format!("{} — {}", e.entry.source.label(), e.assessment.summary),
                e.entry.image_path.as_deref(),
                e.file.as_ref().and_then(|f| f.sha256.as_deref()),
            )?;
        }

        self.store.set_json(KEY_LAST_SCAN, &summary)?;
        if self.store.get(KEY_BASELINE)?.is_none() {
            self.save_baseline(&entries)?;
        }
        *self.last_startup.lock().unwrap() = entries.clone();
        Ok((entries, summary))
    }

    /// Results of the most recent startup scan in this session, if any.
    pub fn last_startup_results(&self) -> Option<(Vec<AssessedStartupEntry>, StartupScanSummary)> {
        let entries = self.last_startup.lock().unwrap().clone();
        if entries.is_empty() {
            return None;
        }
        let summary = self.store.get_json(KEY_LAST_SCAN).ok().flatten()?;
        Some((entries, summary))
    }

    fn save_baseline(&self, entries: &[AssessedStartupEntry]) -> Result<()> {
        let map: HashMap<String, String> = entries
            .iter()
            .map(|e| (e.entry.id.clone(), e.entry.command.clone()))
            .collect();
        self.store.set_json(KEY_BASELINE, &map)
    }

    /// Compare current persistence entries to the last baseline. Returns new or
    /// modified entries (assessed) and updates the baseline.
    pub fn check_startup_changes(&self) -> Result<Vec<AssessedStartupEntry>> {
        let current = platform::startup_entries();
        let Some(baseline) = self
            .store
            .get_json::<HashMap<String, String>>(KEY_BASELINE)?
        else {
            let assessed: Vec<_> = current.into_iter().map(|e| self.assess_entry(e)).collect();
            self.save_baseline(&assessed)?;
            return Ok(Vec::new());
        };
        let mut changed = Vec::new();
        let mut new_baseline = HashMap::new();
        for e in current {
            new_baseline.insert(e.id.clone(), e.command.clone());
            let is_new = match baseline.get(&e.id) {
                None => true,
                Some(cmd) => cmd != &e.command,
            };
            if is_new {
                let modified = baseline.contains_key(&e.id);
                let a = self.assess_entry(e);
                self.store.add_event(
                    EventKind::StartupChange,
                    a.assessment.level.max(RiskLevel::Low),
                    &format!(
                        "{} startup item: {}",
                        if modified { "Modified" } else { "New" },
                        a.entry.name
                    ),
                    &format!(
                        "{} at {}. Command: {}. {}",
                        a.entry.source.label(),
                        a.entry.location,
                        a.entry.command,
                        a.assessment.summary
                    ),
                    a.entry.image_path.as_deref(),
                    a.file.as_ref().and_then(|f| f.sha256.as_deref()),
                )?;
                changed.push(a);
            }
        }
        self.store.set_json(KEY_BASELINE, &new_baseline)?;
        Ok(changed)
    }

    pub fn disable_startup(&self, entry_id: &str) -> Result<()> {
        let entry = self
            .last_startup
            .lock()
            .unwrap()
            .iter()
            .find(|e| e.entry.id == entry_id)
            .map(|e| e.entry.clone())
            .ok_or_else(|| Error::msg("Startup entry not found. Run the startup check again."))?;
        let backup = platform::disable_startup(&entry, &self.disabled_dir)?;
        self.store.add_disabled(&entry, &backup)?;
        self.store.add_event(
            EventKind::Action,
            RiskLevel::Clean,
            &format!("Disabled startup item: {}", entry.name),
            &format!(
                "{} at {}. You can re-enable it from the Startup page.",
                entry.source.label(),
                entry.location
            ),
            entry.image_path.as_deref(),
            None,
        )?;
        self.last_startup
            .lock()
            .unwrap()
            .retain(|e| e.entry.id != entry_id);
        Ok(())
    }

    pub fn restore_startup(&self, id: i64) -> Result<()> {
        let (item, backup) = self
            .store
            .disabled_item(id)?
            .ok_or_else(|| Error::msg("Entry not found"))?;
        platform::restore_startup(item.source, &item.location, &item.name, &backup)?;
        self.store.remove_disabled(id)?;
        self.store.add_event(
            EventKind::Action,
            RiskLevel::Clean,
            &format!("Re-enabled startup item: {}", item.name),
            &item.command,
            None,
            None,
        )?;
        Ok(())
    }

    // ---- processes & network ---------------------------------------------

    fn refresh_processes(sys: &mut System) {
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_exe(UpdateKind::OnlyIfNotSet)
                .with_cmd(UpdateKind::OnlyIfNotSet)
                .with_memory(),
        );
    }

    fn view_for(&self, sys: &System, pid: Pid) -> Option<ProcessView> {
        let p = sys.process(pid)?;
        let name = p.name().to_string_lossy().into_owned();
        let exe = p
            .exe()
            .map(|e| e.to_string_lossy().into_owned())
            .filter(|e| !e.is_empty());
        let command_line = p
            .cmd()
            .iter()
            .map(|a| a.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        let parent_pid = p.parent().map(|pp| pp.as_u32());
        let parent_name = p
            .parent()
            .and_then(|pp| sys.process(pp))
            .map(|pp| pp.name().to_string_lossy().into_owned());

        let mut extra = heuristics::command_line_indicators(&command_line);
        if let Some(pn) = &parent_name {
            extra.extend(heuristics::parent_child_indicators(pn, &name));
        }
        let (assessment, signer, signature) = match &exe {
            Some(path) => {
                let f = self.inspector.inspect(Path::new(path));
                (
                    risk::merge(f.assessment, extra),
                    f.signature.signer,
                    Some(f.signature.status),
                )
            }
            None => (risk::assess(extra), None, None),
        };

        Some(ProcessView {
            pid: pid.as_u32(),
            parent_pid,
            name,
            exe,
            command_line,
            memory_bytes: p.memory(),
            start_time: p.start_time(),
            signer,
            signature,
            assessment,
        })
    }

    pub fn processes(&self) -> Vec<ProcessView> {
        let mut sys = self.sys.lock().unwrap();
        Self::refresh_processes(&mut sys);
        let pids: Vec<Pid> = sys.processes().keys().copied().collect();
        let mut out: Vec<ProcessView> = pids
            .into_iter()
            .filter_map(|pid| self.view_for(&sys, pid))
            .collect();
        out.sort_by(|a, b| {
            b.assessment
                .score
                .cmp(&a.assessment.score)
                .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        out
    }

    /// Return high-risk processes that started since the previous call. The
    /// first call establishes the baseline and reports already-running risky
    /// processes once.
    pub fn poll_new_processes(&self) -> Result<Vec<ProcessView>> {
        let mut sys = self.sys.lock().unwrap();
        Self::refresh_processes(&mut sys);
        let current: HashSet<u32> = sys.processes().keys().map(|p| p.as_u32()).collect();
        let mut seen = self.seen_pids.lock().unwrap();
        let fresh: Vec<u32> = match seen.as_ref() {
            Some(s) => current.difference(s).copied().collect(),
            None => current.iter().copied().collect(),
        };
        *seen = Some(current);
        drop(seen);

        let mut flagged = Vec::new();
        for pid in fresh {
            let Some(v) = self.view_for(&sys, Pid::from_u32(pid)) else {
                continue;
            };
            if v.assessment.level.is_alert_worthy() {
                let key = format!("proc:{}", v.exe.clone().unwrap_or_else(|| v.name.clone()));
                let recorded = self.record_detection_once(
                    &key,
                    EventKind::Process,
                    v.assessment.level,
                    &format!("Risky program running: {}", v.name),
                    &format!("PID {}. {}", v.pid, v.assessment.summary),
                    v.exe.as_deref(),
                    None,
                )?;
                if recorded {
                    flagged.push(v);
                }
            }
        }
        Ok(flagged)
    }

    pub fn terminate(&self, pid: u32) -> Result<()> {
        if pid == std::process::id() {
            return Err(Error::msg("Orvex can't terminate itself."));
        }
        let mut sys = self.sys.lock().unwrap();
        Self::refresh_processes(&mut sys);
        let p = sys
            .process(Pid::from_u32(pid))
            .ok_or_else(|| Error::msg("That process is no longer running."))?;
        let name = p.name().to_string_lossy().to_ascii_lowercase();
        if pid <= 4 || CRITICAL_PROCESSES.contains(&name.as_str()) {
            return Err(Error::msg(
                "This is a critical Windows process. Stopping it would crash the system.",
            ));
        }
        let exe = p.exe().map(|e| e.to_string_lossy().into_owned());
        if !p.kill() {
            return Err(Error::msg(
                "Couldn't stop the process. It may require administrator rights or be protected.",
            ));
        }
        self.store.add_event(
            EventKind::Action,
            RiskLevel::Clean,
            &format!("Terminated process {name} (PID {pid})"),
            "Stopped at your request.",
            exe.as_deref(),
            None,
        )?;
        Ok(())
    }

    pub fn connections(&self) -> Vec<ConnectionView> {
        let raw = platform::connections();
        let mut sys = self.sys.lock().unwrap();
        Self::refresh_processes(&mut sys);
        let mut per_exe: HashMap<String, Assessment> = HashMap::new();
        raw.into_iter()
            .filter(|c| c.pid != 0)
            .map(|c| {
                let proc_ = sys.process(Pid::from_u32(c.pid));
                let process_name = proc_.map(|p| p.name().to_string_lossy().into_owned());
                let exe = proc_
                    .and_then(|p| p.exe())
                    .map(|e| e.to_string_lossy().into_owned())
                    .filter(|e| !e.is_empty());
                let base = exe
                    .as_ref()
                    .map(|e| {
                        per_exe
                            .entry(e.clone())
                            .or_insert_with(|| self.inspector.inspect(Path::new(e)).assessment)
                            .clone()
                    })
                    .unwrap_or_else(|| risk::assess(vec![]));
                let mut extra = Vec::new();
                let remote_is_real = !matches!(
                    c.remote_address.as_str(),
                    "0.0.0.0" | "::" | "127.0.0.1" | "::1"
                );
                if remote_is_real
                    && let Some(why) = heuristics::suspicious_remote_port(c.remote_port)
                {
                    extra.push(Indicator::new(
                        IndicatorKind::Behavior,
                        25,
                        format!("Connected to port {}", c.remote_port),
                        format!("This port is {why}."),
                    ));
                }
                ConnectionView {
                    protocol: c.protocol.into(),
                    local_address: c.local_address,
                    local_port: c.local_port,
                    remote_address: c.remote_address,
                    remote_port: c.remote_port,
                    state: c.state.into(),
                    pid: c.pid,
                    process_name,
                    exe,
                    assessment: risk::merge(base, extra),
                }
            })
            .collect()
    }

    // ---- threat response --------------------------------------------------

    pub fn quarantine(&self, path: &Path, reason: &str) -> Result<QuarantineItem> {
        let item = quarantine::quarantine_file(&self.quarantine_dir, &self.store, path, reason)?;
        self.store.add_event(
            EventKind::Action,
            RiskLevel::Clean,
            &format!(
                "Quarantined {}",
                path.file_name()
                    .map(|n| n.to_string_lossy())
                    .unwrap_or_default()
            ),
            reason,
            Some(&item.original_path),
            Some(&item.sha256),
        )?;
        self.inspector.clear_cache();
        Ok(item)
    }

    pub fn quarantine_items(&self) -> Result<Vec<QuarantineItem>> {
        self.store.quarantine_items()
    }

    pub fn restore_quarantine(&self, id: &str) -> Result<PathBuf> {
        let p = quarantine::restore(&self.quarantine_dir, &self.store, id)?;
        self.store.add_event(
            EventKind::Action,
            RiskLevel::Clean,
            "Restored file from quarantine",
            &p.to_string_lossy(),
            Some(&p.to_string_lossy()),
            None,
        )?;
        Ok(p)
    }

    pub fn delete_quarantine(&self, id: &str) -> Result<()> {
        let item = self.store.quarantine_item(id)?.map(|(i, _)| i);
        quarantine::delete(&self.quarantine_dir, &self.store, id)?;
        if let Some(i) = item {
            self.store.add_event(
                EventKind::Action,
                RiskLevel::Clean,
                "Permanently deleted quarantined file",
                &i.original_path,
                Some(&i.original_path),
                Some(&i.sha256),
            )?;
        }
        Ok(())
    }

    pub fn set_trust(&self, sha256: &str, decision: TrustDecision, path_hint: &str) -> Result<()> {
        self.store.set_trust(sha256, decision, path_hint)?;
        self.reload_rules()?;
        self.store.add_event(
            EventKind::Action,
            RiskLevel::Clean,
            match decision {
                TrustDecision::Trusted => "Marked file as trusted",
                TrustDecision::Blocked => "Added file to block list",
            },
            path_hint,
            Some(path_hint),
            Some(sha256),
        )?;
        Ok(())
    }

    pub fn remove_trust(&self, sha256: &str) -> Result<()> {
        self.store.remove_trust(sha256)?;
        self.reload_rules()
    }

    // ---- history & overview ----------------------------------------------

    /// Record a detection unless the same key was already alerted this
    /// session. Returns whether it was recorded.
    #[allow(clippy::too_many_arguments)]
    fn record_detection_once(
        &self,
        key: &str,
        kind: EventKind,
        level: RiskLevel,
        title: &str,
        detail: &str,
        path: Option<&str>,
        sha: Option<&str>,
    ) -> Result<bool> {
        if !self.alerted.lock().unwrap().insert(key.to_string()) {
            return Ok(false);
        }
        self.store
            .add_event(kind, level, title, detail, path, sha)?;
        Ok(true)
    }

    pub fn overview(&self) -> Result<Overview> {
        let rules = self.store.trust_rules()?;
        let week_ago = now() - 7 * 86400;
        let events = self.store.events(500, None)?;
        Ok(Overview {
            last_scan: self.store.get_json(KEY_LAST_SCAN)?,
            quarantine_count: self.store.quarantine_items()?.len(),
            trusted_count: rules
                .iter()
                .filter(|r| r.decision == TrustDecision::Trusted)
                .count(),
            blocked_count: rules
                .iter()
                .filter(|r| r.decision == TrustDecision::Blocked)
                .count(),
            disabled_startup_count: self.store.disabled_items()?.len(),
            detections_7d: events
                .iter()
                .filter(|e| e.timestamp >= week_ago && e.level.is_alert_worthy())
                .count(),
            recent_events: events.into_iter().take(8).collect(),
        })
    }
}
