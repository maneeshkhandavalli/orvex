import type { EventKind, FileType, RiskLevel, SignatureStatus, StartupSource } from "./api";

/** Fixed-width codes for the risk tags. "No indicators" is NIL, never "safe". */
export const levelCode: Record<RiskLevel, string> = {
  trusted: "TRST",
  clean: "NIL",
  low: "LOW",
  medium: "SUSP",
  high: "HIGH",
  critical: "CRIT",
};

export const kindLabel: Record<EventKind, string> = {
  scan: "scan",
  detection: "detect",
  download: "download",
  startup_change: "persist",
  process: "process",
  action: "action",
  system: "system",
};

/** 24-hour wall clock, e.g. 14:02:09. */
export function clock(unix: number): string {
  return new Date(unix * 1000).toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

/** Split a Windows or POSIX path into its folder (with trailing separator) and file name. */
export function splitPath(p: string): [string, string] {
  const i = Math.max(p.lastIndexOf("\\"), p.lastIndexOf("/"));
  return i < 0 ? ["", p] : [p.slice(0, i + 1), p.slice(i + 1)];
}

export const levelLabel: Record<RiskLevel, string> = {
  trusted: "Trusted",
  clean: "No indicators",
  low: "Low risk",
  medium: "Suspicious",
  high: "High risk",
  critical: "Critical",
};

export const levelOrder: Record<RiskLevel, number> = {
  trusted: 0,
  clean: 1,
  low: 2,
  medium: 3,
  high: 4,
  critical: 5,
};

export const sourceLabel: Record<StartupSource, string> = {
  registry_run: "Registry · Run",
  registry_run_once: "Registry · RunOnce",
  startup_folder: "Startup folder",
  scheduled_task: "Scheduled task",
  service: "Service",
  winlogon: "Winlogon",
  other: "Launch hijack",
};

export const signatureLabel: Record<SignatureStatus, string> = {
  signed: "Signed",
  catalog_signed: "Windows catalog",
  package_signed: "App package",
  unsigned: "Unsigned",
  tampered: "Tampered",
  untrusted: "Untrusted signature",
  not_applicable: "N/A",
  error: "Unknown",
};

export const fileTypeLabel: Record<FileType, string> = {
  executable: "Program",
  library: "Library (DLL)",
  installer: "Installer",
  script: "Script",
  shortcut: "Shortcut",
  archive: "Archive",
  document: "Document",
  other: "File",
};

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

export function dateTime(unix: number | null | undefined): string {
  if (!unix) return "—";
  return new Date(unix * 1000).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

export function relative(unix: number | null | undefined): string {
  if (!unix) return "never";
  const diff = Date.now() / 1000 - unix;
  if (diff < 60) return "just now";
  if (diff < 3600) return `${Math.floor(diff / 60)} min ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} h ago`;
  if (diff < 86400 * 7) return `${Math.floor(diff / 86400)} d ago`;
  return new Date(unix * 1000).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

export function host(url: string | null | undefined): string | null {
  if (!url) return null;
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}
