import { useEffect } from "react";
import { listen } from "@tauri-apps/api/event";
import { api, type SecurityEvent } from "../api";
import { ErrorBox, PageHeader, RiskBadge, Spinner, useAsync } from "../components";
import { relative } from "../format";
import type { Page } from "../App";

export function EventRow({ e }: { e: SecurityEvent }) {
  return (
    <li className={`event level-${e.level}`}>
      <span className="event-dot" />
      <div className="event-body">
        <div className="event-head">
          <strong>{e.title}</strong>
          <time title={new Date(e.timestamp * 1000).toLocaleString()}>{relative(e.timestamp)}</time>
        </div>
        {e.detail && <p>{e.detail}</p>}
        {e.path && <code className="path small">{e.path}</code>}
      </div>
    </li>
  );
}

export default function Overview({ go, scanning }: { go: (p: Page) => void; scanning: boolean }) {
  const { data, error, loading, reload } = useAsync(api.overview);
  const status = useAsync(api.monitorStatus);

  useEffect(() => {
    const un = [
      listen("orvex://scan-complete", () => reload()),
      listen("orvex://alert", () => reload()),
      listen("orvex://download", () => reload()),
    ];
    return () => un.forEach((p) => p.then((f) => f()));
  }, [reload]);

  if (loading && !data) return <Spinner label="Loading overview…" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return null;

  const scan = data.last_scan;
  const flagged = scan ? scan.high + scan.critical : 0;
  const detections = data.detections_7d;
  const attention = flagged > 0 || detections > 0;
  const monitors = status.data;
  const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;
  // Startup findings describe the latest scan; detections are high-risk events of
  // any kind over the last week. They are different counts, so state them separately.
  const headline = [
    flagged > 0 && `${plural(flagged, "high-risk startup item")} to review`,
    detections > 0 && `${plural(detections, "high-risk detection")} in the last 7 days`,
  ]
    .filter(Boolean)
    .join(" · ");

  return (
    <div className="page">
      <PageHeader title="Overview" subtitle="What Orvex has checked on this device, and what needs your attention." />

      <section className={`hero ${attention ? "hero-warn" : "hero-ok"}`}>
        <div className="hero-main">
          <span className="hero-kicker">{scanning ? "Checking" : attention ? "Attention needed" : "Monitoring"}</span>
          <h2>
            {scanning
              ? "Running the startup security check…"
              : !scan
                ? "Waiting for the first startup check"
                : attention
                ? headline
                : "No high-risk items found in recent checks"}
          </h2>
          <p>
            {scan
              ? `Last startup check ${relative(scan.timestamp)}: ${scan.total} items checked in ${(scan.duration_ms / 1000).toFixed(1)}s.`
              : "No startup check has run yet."}{" "}
            Results reflect what Orvex could observe, not a guarantee that the system is free of threats.
          </p>
          <div className="hero-actions">
            <button className="btn primary" onClick={() => go("startup")} disabled={scanning}>
              {flagged > 0 ? "Review startup items" : "Open startup check"}
            </button>
            <button className="btn ghost" onClick={() => go("inspect")}>
              Inspect a file
            </button>
          </div>
        </div>
        <ul className="monitor-list">
          <li className={monitors?.process_monitor ? "on" : "off"}>Process monitor</li>
          <li className={monitors?.downloads_watch_active ? "on" : "off"}>Downloads watcher</li>
          <li className={monitors?.startup_monitor ? "on" : "off"}>Startup change watch</li>
        </ul>
      </section>

      <section className="tiles">
        <button className="tile" onClick={() => go("startup")}>
          <span className="tile-value">{scan ? scan.medium + flagged : "—"}</span>
          <span className="tile-label">Startup items to review</span>
          {scan && (
            <span className="tile-foot">
              {flagged} high · {scan.medium} suspicious · {scan.low} low
            </span>
          )}
        </button>
        <button className="tile" onClick={() => go("history")}>
          <span className="tile-value">{data.detections_7d}</span>
          <span className="tile-label">High-risk detections, last 7 days</span>
        </button>
        <button className="tile" onClick={() => go("quarantine")}>
          <span className="tile-value">{data.quarantine_count}</span>
          <span className="tile-label">Files in quarantine</span>
          <span className="tile-foot">
            {data.blocked_count} blocked · {data.trusted_count} trusted
          </span>
        </button>
        <button className="tile" onClick={() => go("startup")}>
          <span className="tile-value">{data.disabled_startup_count}</span>
          <span className="tile-label">Startup items you disabled</span>
        </button>
      </section>

      <section className="card">
        <div className="card-head">
          <h3>Recent activity</h3>
          <button className="btn link" onClick={() => go("history")}>
            Full history →
          </button>
        </div>
        {data.recent_events.length === 0 ? (
          <p className="muted">Nothing recorded yet.</p>
        ) : (
          <ul className="events">
            {data.recent_events.map((e) => (
              <EventRow key={e.id} e={e} />
            ))}
          </ul>
        )}
      </section>

      {scan && scan.total > 0 && (
        <section className="card distribution">
          <h3>Startup items by risk</h3>
          <div className="bar">
            {(["critical", "high", "medium", "low", "clean"] as const).map((l) => {
              const n = scan[l];
              return n > 0 ? <span key={l} className={`seg level-${l}`} style={{ flex: n }} title={`${n}`} /> : null;
            })}
          </div>
          <div className="legend">
            {(["critical", "high", "medium", "low", "clean"] as const).map((l) => (
              <span key={l}>
                <RiskBadge level={l} /> {scan[l]}
              </span>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
