import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { ask } from "@tauri-apps/plugin-dialog";
import { api, errorText, type Assessment, type FileReport, type Indicator, type RiskLevel } from "./api";
import { bytes, clock, dateTime, fileTypeLabel, host, levelCode, levelLabel, signatureLabel, splitPath } from "./format";

// ---- Toasts: rendered as stderr-style log lines -------------------------------

type Tone = "info" | "success" | "error" | RiskLevel;
interface Toast {
  id: number;
  title: string;
  body?: string;
  tone: Tone;
  at: number;
}

const toneCode: Record<Tone, string> = {
  info: "INFO",
  success: "DONE",
  error: "ERR",
  ...levelCode,
};

const ToastCtx = createContext<(title: string, body?: string, tone?: Tone) => void>(() => {});
export const useToast = () => useContext(ToastCtx);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const next = useRef(1);
  const dismiss = useCallback((id: number) => setToasts((t) => t.filter((x) => x.id !== id)), []);
  const push = useCallback(
    (title: string, body?: string, tone: Tone = "info") => {
      const id = next.current++;
      setToasts((t) => [...t.slice(-3), { id, title, body, tone, at: Date.now() / 1000 }]);
      setTimeout(() => dismiss(id), tone === "error" || tone === "critical" || tone === "high" ? 10000 : 6000);
    },
    [dismiss],
  );
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`toast tone-${t.tone}`} onClick={() => dismiss(t.id)}>
            <span className="toast-meta">
              <time>{clock(t.at)}</time>
              <span className="toast-code">{toneCode[t.tone]}</span>
            </span>
            <span className="toast-body">
              <strong>{t.title}</strong>
              {t.body && <span>{t.body}</span>}
            </span>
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

/** Class for a table row so high-risk rows carry a colored edge. */
export const rowClass = (level: RiskLevel) => `lv-row lv-row-${level}`;

/** Fixed-width risk tag: code, five-cell meter, score. */
export function RiskBadge({ level, score }: { level: RiskLevel; score?: number }) {
  const cells = level === "trusted" || score === undefined ? 0 : Math.min(5, Math.ceil(score / 20));
  const title = score !== undefined && level !== "trusted" ? `${levelLabel[level]} · score ${score}/100` : levelLabel[level];
  return (
    <span className={`rtag lv-${level}`} title={title} aria-label={title}>
      <span className="rtag-code">{levelCode[level]}</span>
      {score !== undefined && level !== "trusted" && (
        <>
          <span className="rtag-meter" aria-hidden>
            {[0, 1, 2, 3, 4].map((i) => (
              <i key={i} className={i < cells ? "on" : ""} />
            ))}
          </span>
          <span className="rtag-score">{score}</span>
        </>
      )}
    </span>
  );
}

const FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏";

/** Braille spinner glyph, the terminal's universal "working" signal. */
export function Braille() {
  const [i, setI] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setI((n) => (n + 1) % FRAMES.length), 80);
    return () => clearInterval(t);
  }, []);
  return (
    <span className="braille" aria-hidden>
      {FRAMES[i]}
    </span>
  );
}

/** Loading state: a spinner line followed by skeleton rows shaped like output. */
export function Spinner({ label, rows = 6 }: { label?: string; rows?: number }) {
  return (
    <div className="loading" role="status">
      <div className="loading-line">
        <Braille />
        <span>{label ?? "working…"}</span>
      </div>
      {rows > 0 && (
        <div className="skeleton" aria-hidden>
          {Array.from({ length: rows }, (_, i) => (
            <i key={i} style={{ width: `${92 - ((i * 37) % 45)}%` }} />
          ))}
        </div>
      )}
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <span className="empty-rule">no output</span>
      <strong>{title}</strong>
      {children && <p>{children}</p>}
    </div>
  );
}

export function ErrorBox({ error, onRetry }: { error: string; onRetry?: () => void }) {
  return (
    <div className="error-box" role="alert">
      <span className="error-code">ERR</span>
      <span className="error-text">{error}</span>
      {onRetry && (
        <button className="btn small" onClick={onRetry}>
          retry
        </button>
      )}
    </div>
  );
}

/**
 * Page header: the command that "produced" the page, then a large title.
 * `path` is the pseudo working directory shown in the prompt.
 */
export function PageHeader({
  title,
  path,
  cmd,
  subtitle,
  actions,
}: {
  /** Omit when the page leads with its own headline (Overview). */
  title?: string;
  path: string;
  cmd: string;
  subtitle?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="page-header">
      <div className="prompt-line" aria-hidden>
        <span className="ps-user">orvex</span>
        <span className="ps-sep">:</span>
        <span className="ps-path">{path}</span>
        <span className="ps-sep">$</span> <span className="ps-cmd">{cmd}</span>
        <span className="caret" />
      </div>
      {(title || subtitle || actions) && (
        <div className="head-row">
          <div className="head-text">
            {title && <h1>{title}</h1>}
            {subtitle && <p className="subtitle">{subtitle}</p>}
          </div>
          {actions && <div className="header-actions">{actions}</div>}
        </div>
      )}
    </header>
  );
}

/** A bordered pane with its title set into the top rule, as in a TUI. */
export function Pane({
  title,
  aux,
  className,
  children,
}: {
  title: string;
  aux?: ReactNode;
  className?: string;
  children: ReactNode;
}) {
  return (
    <section className={`pane ${className ?? ""}`}>
      <header className="pane-head">
        <span className="pane-title">{title}</span>
        {aux && <span className="pane-aux">{aux}</span>}
      </header>
      <div className="pane-body">{children}</div>
    </section>
  );
}

/** A file path with the folder dimmed and the file name emphasized. */
export function PathText({ value, className }: { value: string; className?: string }) {
  const [dir, name] = splitPath(value);
  return (
    <code className={`path ${className ?? ""}`} title={value}>
      <span className="path-dir">{dir}</span>
      <span className="path-name">{name}</span>
    </code>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="kbd">{children}</kbd>;
}

/** Filter tabs, written as command-line flags. */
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
    <div className="flags" role="tablist">
      {options.map((o) => (
        <button
          key={o.value}
          role="tab"
          aria-selected={o.value === value}
          className={`flag ${o.value === value ? "active" : ""}`}
          onClick={() => onChange(o.value)}
        >
          <span className="flag-dash">--</span>
          {o.label}
          {o.count !== undefined && <span className="count">{o.count}</span>}
        </button>
      ))}
    </div>
  );
}

/** Search field styled as a vim-style `/` filter. Press `/` anywhere to focus it. */
export function SearchBox({ value, onChange, placeholder }: { value: string; onChange: (v: string) => void; placeholder: string }) {
  return (
    <label className="search">
      <span className="search-prefix" aria-hidden>
        /
      </span>
      <input
        type="search"
        value={value}
        placeholder={placeholder}
        aria-label={placeholder}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            onChange("");
            e.currentTarget.blur();
          }
        }}
        spellCheck={false}
      />
      {!value && <Kbd>/</Kbd>}
    </label>
  );
}

/** Checkbox drawn as a terminal [x] box. */
export function CheckFlag({ checked, onChange, children }: { checked: boolean; onChange: (v: boolean) => void; children: ReactNode }) {
  return (
    <label className="check">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span className="check-box" aria-hidden>
        {checked ? "x" : " "}
      </span>
      {children}
    </label>
  );
}

export function Drawer({ open, onClose, title, children }: { open: boolean; onClose: () => void; title?: string; children: ReactNode }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    if (open) window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="drawer-backdrop" onMouseDown={onClose}>
      <aside className="drawer" role="dialog" aria-modal="true" onMouseDown={(e) => e.stopPropagation()}>
        <header className="drawer-bar">
          <span className="drawer-title">{title ?? "detail"}</span>
          <button className="drawer-close" onClick={onClose} aria-label="Close">
            <Kbd>esc</Kbd> close
          </button>
        </header>
        <div className="drawer-body">{children}</div>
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
  const trusted = a.level === "trusted";
  return (
    <section className={`assessment lv-${a.level}`}>
      <div className="verdict">
        <div className="verdict-score">
          <span className="verdict-num">{trusted ? "✓" : a.score}</span>
          <small>{trusted ? "on your trust list" : "/ 100 risk"}</small>
        </div>
        <div className="verdict-text">
          <span className="verdict-level">{levelLabel[a.level]}</span>
          <p>{a.summary}</p>
        </div>
      </div>
      {!trusted && (
        <div className="gauge" aria-hidden>
          <span className="gauge-fill" style={{ width: `${Math.max(a.score, 1)}%` }} />
        </div>
      )}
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

export function Field({ label, children }: { label: string; children: ReactNode }) {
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
      toast(ok, report.file_name, "success");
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
          quarantine
        </button>
      )}
      {report.sha256 && !trusted && (
        <button
          className="btn"
          disabled={busy}
          onClick={() => act(() => api.setTrust(report.sha256!, "trusted", report.path), "Marked as trusted")}
        >
          trust this file
        </button>
      )}
      {report.sha256 && trusted && (
        <button className="btn" disabled={busy} onClick={() => act(() => api.removeTrust(report.sha256!), "Trust removed")}>
          remove trust
        </button>
      )}
      {report.sha256 && (
        <button
          className="btn"
          disabled={busy}
          onClick={() => act(() => api.setTrust(report.sha256!, "blocked", report.path), "Added to block list")}
        >
          block
        </button>
      )}
      {report.exists && (
        <button className="btn link" onClick={() => api.reveal(report.path).catch((e) => toast("Couldn't open folder", errorText(e), "error"))}>
          show in folder
        </button>
      )}
    </div>
  );
}

export function FileDetails({ report, onChanged, hideAssessment }: { report: FileReport; onChanged?: () => void; hideAssessment?: boolean }) {
  const sig = report.signature;
  const origin = report.origin;
  const fromNet = origin?.zone_id === 3 || origin?.zone_id === 4;
  const src = host(origin?.host_url ?? origin?.referrer_url);
  return (
    <div className="file-details">
      <div className="file-title">
        <h2 title={report.path}>{report.file_name || report.path}</h2>
        <PathText value={report.path} />
      </div>
      {!hideAssessment && <AssessmentView a={report.assessment} />}
      <FileActions report={report} onChanged={onChanged} />
      <dl className="fields">
        <Field label="type">{fileTypeLabel[report.file_type]}</Field>
        <Field label="size">{report.exists ? bytes(report.size) : <span className="t-high">file missing</span>}</Field>
        <Field label="signature">
          <span className={`sig sig-${sig.status}`}>{signatureLabel[sig.status]}</span>
          {sig.signer && <> · {sig.signer}</>}
          <div className="muted small">{sig.detail}</div>
        </Field>
        <Field label="origin">
          {fromNet ? (
            <>
              <span className="t-medium">downloaded from the internet</span>
              {src && <> · {src}</>}
              {origin?.host_url && <div className="muted small break">{origin.host_url}</div>}
            </>
          ) : origin ? (
            `zone ${origin.zone_id ?? "?"}`
          ) : (
            <span className="muted">no download mark</span>
          )}
        </Field>
        <Field label="modified">{dateTime(report.modified)}</Field>
        <Field label="created">{dateTime(report.created)}</Field>
        {report.sha256 && (
          <Field label="sha-256">
            <code className="hash">{report.sha256}</code>
          </Field>
        )}
        {report.entropy !== null && <Field label="entropy">{report.entropy.toFixed(2)} bits/byte</Field>}
        {report.pe && (
          <Field label="binary">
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
