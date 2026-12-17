import { invoke } from "@tauri-apps/api/core";

// ---- Types mirrored from crates/orvex-core/src/model.rs --------------------

export type RiskLevel = "trusted" | "clean" | "low" | "medium" | "high" | "critical";

export type IndicatorKind =
  | "signature"
  | "origin"
  | "location"
  | "name"
  | "content"
  | "command_line"
  | "behavior"
  | "reputation"
  | "persistence";

export interface Indicator {
  kind: IndicatorKind;
  weight: number;
  title: string;
  explanation: string;
}

export interface Assessment {
  score: number;
  level: RiskLevel;
  summary: string;
  indicators: Indicator[];
}

export type SignatureStatus =
  | "signed"
  | "catalog_signed"
  | "package_signed"
  | "unsigned"
  | "tampered"
  | "untrusted"
  | "not_applicable"
  | "error";

export interface SignatureInfo {
  status: SignatureStatus;
  signer: string | null;
  code: number | null;
  detail: string;
}

export interface OriginInfo {
  zone_id: number | null;
  host_url: string | null;
  referrer_url: string | null;
}

export interface PeSection {
  name: string;
  raw_size: number;
  entropy: number;
  executable: boolean;
  writable: boolean;
}

export interface PeInfo {
  is_dll: boolean;
  is_64bit: boolean;
  is_dotnet: boolean;
  compile_timestamp: number | null;
  sections: PeSection[];
  overlay_size: number;
}

export type FileType =
  | "executable"
  | "library"
  | "installer"
  | "script"
  | "shortcut"
  | "archive"
  | "document"
  | "other";

export interface FileReport {
  path: string;
  exists: boolean;
  file_name: string;
  size: number;
  sha256: string | null;
  file_type: FileType;
  created: number | null;
  modified: number | null;
  hidden: boolean;
  entropy: number | null;
  signature: SignatureInfo;
  origin: OriginInfo | null;
  pe: PeInfo | null;
  assessment: Assessment;
}

export type StartupSource =
  | "registry_run"
  | "registry_run_once"
  | "startup_folder"
  | "scheduled_task"
  | "service"
  | "winlogon"
  | "other";

export interface StartupEntry {
  id: string;
  source: StartupSource;
  location: string;
  name: string;
  command: string;
  image_path: string | null;
  enabled: boolean;
  machine_wide: boolean;
  description: string | null;
}

export interface AssessedStartupEntry {
  entry: StartupEntry;
  file: FileReport | null;
  assessment: Assessment;
  can_disable: boolean;
}

export interface StartupScanSummary {
  timestamp: number;
  total: number;
  clean: number;
  low: number;
  medium: number;
  high: number;
  critical: number;
  duration_ms: number;
}

export interface ProcessView {
  pid: number;
  parent_pid: number | null;
  name: string;
  exe: string | null;
  command_line: string;
  memory_bytes: number;
  start_time: number;
  signer: string | null;
  signature: SignatureStatus | null;
  assessment: Assessment;
}

export interface ConnectionView {
  protocol: string;
  local_address: string;
  local_port: number;
  remote_address: string;
  remote_port: number;
  state: string;
  pid: number;
  process_name: string | null;
  exe: string | null;
  assessment: Assessment;
}

export type EventKind = "scan" | "detection" | "download" | "startup_change" | "process" | "action" | "system";

export interface SecurityEvent {
  id: number;
  timestamp: number;
  kind: EventKind;
  level: RiskLevel;
  title: string;
  detail: string;
  path: string | null;
  sha256: string | null;
}

export interface QuarantineItem {
  id: string;
  timestamp: number;
  original_path: string;
  sha256: string;
  size: number;
  reason: string;
}

export interface DisabledStartupItem {
  id: number;
  timestamp: number;
  source: StartupSource;
  location: string;
  name: string;
  command: string;
}

export type TrustDecision = "trusted" | "blocked";

export interface TrustRule {
  sha256: string;
  decision: TrustDecision;
  path_hint: string;
  timestamp: number;
}

export interface Overview {
  last_scan: StartupScanSummary | null;
  quarantine_count: number;
  trusted_count: number;
  blocked_count: number;
  disabled_startup_count: number;
  detections_7d: number;
  recent_events: SecurityEvent[];
}

export interface Settings {
  scan_on_launch: boolean;
  monitor_processes: boolean;
  monitor_downloads: boolean;
  monitor_startup: boolean;
  notifications: boolean;
  close_to_tray: boolean;
  check_updates: boolean;
}

export interface UpdateInfo {
  version: string;
  current_version: string;
  notes: string | null;
  date: string | null;
}

export interface UpdateProgress {
  downloaded: number;
  total: number | null;
}

export interface SettingsView extends Settings {
  launch_at_login: boolean;
  data_dir: string;
}

export interface MonitorStatus {
  downloads_watch_active: boolean;
  process_monitor: boolean;
  startup_monitor: boolean;
  scan_running: boolean;
}

export interface Alert {
  title: string;
  body: string;
  level: RiskLevel;
  path: string | null;
  category: "startup" | "process" | "download";
}

// ---- Commands -------------------------------------------------------------

export const api = {
  overview: () => invoke<Overview>("get_overview"),
  checkForUpdates: () => invoke<UpdateInfo | null>("check_for_updates"),
  pendingUpdate: () => invoke<UpdateInfo | null>("get_pending_update"),
  installUpdate: () => invoke<void>("install_update"),
  startupScan: () => invoke<{ entries: AssessedStartupEntry[]; summary: StartupScanSummary }>("run_startup_scan"),
  startupResults: () =>
    invoke<{ entries: AssessedStartupEntry[]; summary: StartupScanSummary }>("get_startup_results"),
  disableStartup: (id: string) => invoke<void>("disable_startup", { id }),
  disabledStartup: () => invoke<DisabledStartupItem[]>("list_disabled_startup"),
  restoreStartup: (id: number) => invoke<void>("restore_startup", { id }),
  processes: () => invoke<ProcessView[]>("list_processes"),
  terminate: (pid: number) => invoke<void>("terminate_process", { pid }),
  connections: () => invoke<ConnectionView[]>("list_connections"),
  inspect: (path: string) => invoke<FileReport>("inspect_file", { path }),
  downloads: () => invoke<FileReport[]>("list_downloads"),
  quarantine: (path: string, reason: string) => invoke<QuarantineItem>("quarantine_file", { path, reason }),
  quarantineItems: () => invoke<QuarantineItem[]>("list_quarantine"),
  restoreQuarantine: (id: string) => invoke<string>("restore_quarantine", { id }),
  deleteQuarantine: (id: string) => invoke<void>("delete_quarantine", { id }),
  setTrust: (sha256: string, decision: TrustDecision, path: string) =>
    invoke<void>("set_trust", { sha256, decision, path }),
  removeTrust: (sha256: string) => invoke<void>("remove_trust", { sha256 }),
  trustRules: () => invoke<TrustRule[]>("list_trust"),
  history: (limit?: number, kind?: EventKind) => invoke<SecurityEvent[]>("get_history", { limit, kind }),
  clearHistory: () => invoke<void>("clear_history"),
  settings: () => invoke<SettingsView>("get_settings"),
  updateSettings: (settings: Settings, launchAtLogin?: boolean) =>
    invoke<SettingsView>("update_settings", { settings, launchAtLogin }),
  reveal: (path: string) => invoke<void>("reveal_in_folder", { path }),
  monitorStatus: () => invoke<MonitorStatus>("get_monitor_status"),
};

export function errorText(e: unknown): string {
  if (typeof e === "string") return e;
  if (e instanceof Error) return e.message;
  return JSON.stringify(e);
}
