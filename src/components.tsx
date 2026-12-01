import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { ask } from "@tauri-apps/plugin-dialog";
import { api, errorText, type Assessment, type FileReport, type Indicator, type RiskLevel } from "./api";
import { bytes, dateTime, fileTypeLabel, host, levelLabel, signatureLabel } from "./format";

// ---- Toasts ------------------------------------------------------------------

type Tone = "info" | "success" | "error" | RiskLevel;
interface Toast {
  id: number;
  title: string;
  body?: string;
  tone: Tone;
}

const ToastCtx = createContext<(title: string, body?: string, tone?: Tone) => void>(() => {});
export const useToast = () => useContext(ToastCtx);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const next = useRef(1);
  const push = useCallback((title: string, body?: string, tone: Tone = "info") => {
    const id = next.current++;
    setToasts((t) => [...t.slice(-3), { id, title, body, tone }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), tone === "error" ? 9000 : 6000);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`toast tone-${t.tone}`}>
            <strong>{t.title}</strong>
            {t.body && <span>{t.body}</span>}
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

// ---- Data loading --------------------------------------------------------

export function useAsync<T>(fn: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const run = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await fn());
    } catch (e) {
      setError(errorText(e));
    } finally {
      setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => {
    run();
  }, [run]);
  return { data, error, loading, reload: run, setData };
}

// ---- Primitives ----------------------------------------------------------

export function RiskBadge({ level, score }: { level: RiskLevel; score?: number }) {
  return (
    <span className={`badge level-${level}`} title={score !== undefined ? `Risk score ${score}/100` : undefined}>
      <span className="dot" />
      {levelLabel[level]}
    </span>
  );
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="spinner-wrap">
      <span className="spinner" aria-hidden />
      {label && <span>{label}</span>}
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <strong>{title}</strong>
      {children && <p>{children}</p>}
    </div>
  );
}

export function ErrorBox({ error, onRetry }: { error: string; onRetry?: () => void }) {
  return (
    <div className="error-box">
      <span>{error}</span>
      {onRetry && (
        <button className="btn ghost small" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="page-header">
      <div>
        <h1>{title}</h1>
        {subtitle && <p className="subtitle">{subtitle}</p>}
      </div>
      {actions && <div className="header-actions">{actions}</div>}
    </header>
  );
}

export function Segmented<T extends string>({
  value,
  options,
  onChange,
}: {
  value: T;
  options: { value: T; label: string; count?: number }[];
  onChange: (v: T) => void;
}) {
  return (
    <div className="segmented" role="tablist">
      {options.map((o) => (
        <button
          key={o.value}
          role="tab"
          aria-selected={o.value === value}
          className={o.value === value ? "active" : ""}
          onClick={() => onChange(o.value)}
        >
          {o.label}
          {o.count !== undefined && <span className="count">{o.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function SearchBox({ value, onChange, placeholder }: { value: string; onChange: (v: string) => void; placeholder: string }) {
  return (
    <input
      className="search"
      type="search"
      value={value}
      placeholder={placeholder}
      onChange={(e) => onChange(e.target.value)}
      spellCheck={false}
    />
  );
}

export function Drawer({ open, onClose, children }: { open: boolean; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    if (open) window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="drawer-backdrop" onMouseDown={onClose}>
      <aside className="drawer" onMouseDown={(e) => e.stopPropagation()}>
        <button className="drawer-close" onClick={onClose} aria-label="Close">
          ×
        </button>
        {children}
      </aside>
    </div>
  );
}

// ---- Assessment ----------------------------------------------------------

function IndicatorRow({ ind }: { ind: Indicator }) {
  const tone = ind.weight > 0 ? (ind.weight >= 40 ? "bad" : "warn") : ind.weight < 0 ? "good" : "neutral";
  return (
    <li className={`indicator tone-${tone}`}>
      <span className="indicator-weight">{ind.weight > 0 ? `+${ind.weight}` : ind.weight}</span>
      <div>
        <strong>{ind.title}</strong>
        <p>{ind.explanation}</p>
      </div>
    </li>
  );
}

export function AssessmentView({ a }: { a: Assessment }) {
  return (
    <section className="assessment">
      <div className={`verdict level-${a.level}`}>
        <div className="verdict-score">
          <span>{a.level === "trusted" ? "✓" : a.score}</span>
          <small>{a.level === "trusted" ? "trusted" : "/ 100"}</small>
        </div>
        <div>
          <RiskBadge level={a.level} />
          <p>{a.summary}</p>
        </div>
      </div>
      {a.indicators.length > 0 ? (
        <ul className="indicators">
          {a.indicators.map((i, n) => (
            <IndicatorRow key={n} ind={i} />
          ))}
        </ul>
      ) : (
        <p className="muted small">No individual indicators were triggered.</p>
      )}
    </section>
  );
}

// ---- File details & actions -----------------------------------------------

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="field">
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

export function FileActions({ report, onChanged }: { report: FileReport; onChanged?: () => void }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true);
    try {
      await fn();
      toast(ok, undefined, "success");
      onChanged?.();
    } catch (e) {
      toast("Action failed", errorText(e), "error");
    } finally {
      setBusy(false);
    }
  };

  const quarantine = async () => {
    const yes = await ask(
      `Move "${report.file_name}" into quarantine?\n\nThe file will be removed from its current location and stored in a form that can't run. You can restore it later.`,
      { title: "Quarantine file", kind: "warning", okLabel: "Quarantine" },
    );
    if (yes) await act(() => api.quarantine(report.path, report.assessment.summary), "File quarantined");
  };

  const trusted = report.assessment.level === "trusted";
  return (
    <div className="actions">
      {report.exists && (
        <button className="btn danger" disabled={busy} onClick={quarantine}>
          Quarantine
        </button>
      )}
      {report.sha256 && !trusted && (
        <button
          className="btn ghost"
          disabled={busy}
          onClick={() => act(() => api.setTrust(report.sha256!, "trusted", report.path), "Marked as trusted")}
        >
          Trust this file
        </button>
      )}
      {report.sha256 && trusted && (
        <button className="btn ghost" disabled={busy} onClick={() => act(() => api.removeTrust(report.sha256!), "Trust removed")}>
          Remove trust
        </button>
      )}
      {report.sha256 && (
        <button
          className="btn ghost"
          disabled={busy}
          onClick={() => act(() => api.setTrust(report.sha256!, "blocked", report.path), "Added to block list")}
        >
          Block
        </button>
      )}
      {report.exists && (
        <button className="btn ghost" onClick={() => api.reveal(report.path).catch((e) => toast("Couldn't open folder", errorText(e), "error"))}>
          Show in folder
        </button>
      )}
    </div>
  );
}

export function FileDetails({ report, onChanged, hideAssessment }: { report: FileReport; onChanged?: () => void; hideAssessment?: boolean }) {
  const sig = report.signature;
  const origin = report.origin;
  return (
    <div className="file-details">
      <div className="file-title">
        <h2 title={report.path}>{report.file_name || report.path}</h2>
        <code className="path">{report.path}</code>
      </div>
      {!hideAssessment && <AssessmentView a={report.assessment} />}
      <FileActions report={report} onChanged={onChanged} />
      <dl className="fields">
        <Field label="Type">{fileTypeLabel[report.file_type]}</Field>
        <Field label="Size">{report.exists ? bytes(report.size) : "File missing"}</Field>
        <Field label="Signature">
          <span className={`sig sig-${sig.status}`}>{signatureLabel[sig.status]}</span>
          {sig.signer && <> · {sig.signer}</>}
          <div className="muted small">{sig.detail}</div>
        </Field>
        <Field label="Origin">
          {origin?.zone_id === 3 || origin?.zone_id === 4 ? (
            <>
              Downloaded from the internet
              {host(origin.host_url ?? origin.referrer_url) && <> · {host(origin.host_url ?? origin.referrer_url)}</>}
              {origin.host_url && <div className="muted small break">{origin.host_url}</div>}
            </>
          ) : origin ? (
            `Zone ${origin.zone_id ?? "?"}`
          ) : (
            <span className="muted">No download mark</span>
          )}
        </Field>
        <Field label="Modified">{dateTime(report.modified)}</Field>
        <Field label="Created">{dateTime(report.created)}</Field>
        {report.sha256 && (
          <Field label="SHA-256">
            <code className="hash">{report.sha256}</code>
          </Field>
        )}
        {report.entropy !== null && <Field label="Entropy">{report.entropy.toFixed(2)} bits/byte</Field>}
        {report.pe && (
          <Field label="Binary">
            {report.pe.is_64bit ? "64-bit" : "32-bit"} {report.pe.is_dll ? "DLL" : "program"}
            {report.pe.is_dotnet && " · .NET"}
            {report.pe.compile_timestamp && <> · built {dateTime(report.pe.compile_timestamp)}</>}
            <div className="sections">
              {report.pe.sections.map((s, i) => (
                <span key={i} className={`section ${s.entropy > 7.2 ? "hot" : ""}`} title={`${bytes(s.raw_size)}, entropy ${s.entropy}`}>
                  {s.name || "(unnamed)"} <small>{s.entropy.toFixed(1)}</small>
                </span>
              ))}
            </div>
          </Field>
        )}
      </dl>
    </div>
  );
}
