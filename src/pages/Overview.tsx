import { useEffect } from "react";
import { listen } from "@tauri-apps/api/event";
import { api, type RiskLevel, type SecurityEvent } from "../api";
import { ErrorBox, PageHeader, Pane, PathText, Spinner, useAsync } from "../components";
import { clock, kindLabel, levelCode, levelLabel, relative } from "../format";
import type { Page } from "../App";

/** One line of the security log. Shared with the History page. */
export function EventRow({ e, relativeTime }: { e: SecurityEvent; relativeTime?: boolean }) {
  const full = new Date(e.timestamp * 1000).toLocaleString();
  return (
    <li className={`event lv-${e.level}`}>
      <time title={full}>{relativeTime ? relative(e.timestamp) : clock(e.timestamp)}</time>
      <span className="event-lvl" title={levelLabel[e.level]}>
        {levelCode[e.level]}
      </span>
      <span className="event-kind">{kindLabel[e.kind]}</span>
      <div className="event-body">
        <strong>{e.title}</strong>
        {e.detail && <p>{e.detail}</p>}
        {e.path && <PathText value={e.path} className="small" />}
      </div>
    </li>
  );
}

const LEVELS = ["critical", "high", "medium", "low", "clean"] as const satisfies readonly RiskLevel[];

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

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

  if (loading && !data) return <Spinner label="reading local state…" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return null;

  const scan = data.last_scan;
  const flagged = scan ? scan.high + scan.critical : 0;
  const detections = data.detections_7d;
  const attention = flagged > 0 || detections > 0;
  const monitors = status.data;
  // Startup findings describe the latest scan; detections are high-risk events of
  // any kind over the last week. They are different counts, so state them separately.
  const headline = [
    flagged > 0 && `${plural(flagged, "high-risk startup item")} to review`,
    detections > 0 && `${plural(detections, "high-risk detection")} in the last 7 days`,
  ]
    .filter(Boolean)
    .join(" · ");

  const state = scanning ? "scanning" : !scan ? "no baseline" : attention ? "review" : "monitoring";
  const maxCount = scan ? Math.max(...LEVELS.map((l) => scan[l]), 1) : 1;

  const daemons = [
    { name: "proc-watch", on: monitors?.process_monitor, what: "new processes · every 4 s" },
    { name: "dl-watch", on: monitors?.downloads_watch_active, what: "Downloads folder · on arrival" },
    { name: "persist-diff", on: monitors?.startup_monitor, what: "startup changes · every 90 s" },
  ];

  return (
    <div className="page">
      <PageHeader path="~" cmd="status --all" />

      <div className="ov-top">
        <section className={`state state-${state.replace(" ", "-")}`} aria-live="polite">
          <span className="state-kicker">system state</span>
          <h1 className="state-word">
            {state}
            <span className="caret" aria-hidden />
          </h1>
          <h2 className="state-headline">
            {scanning
              ? "Running the startup security check…"
              : !scan
                ? "Waiting for the first startup check"
                : attention
                  ? headline
                  : "No high-risk items found in recent checks"}
          </h2>
          <p className="state-note">
            {scan
              ? `Last startup check ${relative(scan.timestamp)}: ${scan.total} items checked in ${(scan.duration_ms / 1000).toFixed(1)} s.`
              : "No startup check has run yet."}{" "}
            Results reflect what Orvex could observe, not a guarantee that the system is free of threats.
          </p>
          <div className="actions">
            <button className="btn primary" onClick={() => go("startup")} disabled={scanning}>
              {flagged > 0 ? "review startup items" : "open startup check"}
            </button>
            <button className="btn" onClick={() => go("inspect")}>
              inspect a file
            </button>
          </div>
        </section>

        <Pane title="monitors" className="daemons">
          <ul className="daemon-list">
            {daemons.map((d) => (
              <li key={d.name} className={d.on ? "on" : "off"}>
                <span className="daemon-dot" aria-hidden />
                <span className="daemon-name">{d.name}</span>
                <span className="daemon-state">{d.on ? "running" : "stopped"}</span>
                <span className="daemon-what">{d.what}</span>
              </li>
            ))}
          </ul>
          <button className="btn link small" onClick={() => go("settings")}>
            configure monitors →
          </button>
        </Pane>
      </div>

      <section className="readouts" aria-label="Counts">
        <button className={`readout ${flagged > 0 ? "hot" : ""}`} onClick={() => go("startup")}>
          <span className="readout-label">high-risk startup</span>
          <span className="readout-value">{scan ? flagged : "—"}</span>
          <span className="readout-foot">{scan ? `${scan.medium} suspicious · ${scan.low} low` : "no scan yet"}</span>
        </button>
        <button className={`readout ${detections > 0 ? "hot" : ""}`} onClick={() => go("history")}>
          <span className="readout-label">detections · 7 days</span>
          <span className="readout-value">{detections}</span>
          <span className="readout-foot">high-risk events of any kind</span>
        </button>
        <button className="readout" onClick={() => go("quarantine")}>
          <span className="readout-label">quarantined</span>
          <span className="readout-value">{data.quarantine_count}</span>
          <span className="readout-foot">
            {data.blocked_count} blocked · {data.trusted_count} trusted
          </span>
        </button>
        <button className="readout" onClick={() => go("startup")}>
          <span className="readout-label">disabled by you</span>
          <span className="readout-value">{data.disabled_startup_count}</span>
          <span className="readout-foot">startup items, restorable</span>
        </button>
      </section>

      <div className="ov-bottom">
        <Pane
          title="tail -f history"
          aux={
            <button className="btn link small" onClick={() => go("history")}>
              full log →
            </button>
          }
        >
          {data.recent_events.length === 0 ? (
            <p className="muted">Nothing recorded yet.</p>
          ) : (
            <ul className="events compact">
              {data.recent_events.map((e) => (
                <EventRow key={e.id} e={e} relativeTime />
              ))}
            </ul>
          )}
        </Pane>

        <Pane title="startup risk" aux={scan ? `${scan.total} items` : undefined}>
          {scan && scan.total > 0 ? (
            <ul className="histogram">
              {LEVELS.map((l) => (
                <li key={l} className={`lv-${l}`}>
                  <span className="hist-code" title={levelLabel[l]}>
                    {levelCode[l]}
                  </span>
                  <span className="hist-track">
                    <span
                      className="hist-bar"
                      style={{ width: scan[l] > 0 ? `max(3px, ${(scan[l] / maxCount) * 100}%)` : 0 }}
                    />
                  </span>
                  <span className="hist-count">{scan[l]}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="muted">Run a startup check to see the distribution.</p>
          )}
        </Pane>
      </div>
    </div>
  );
}
