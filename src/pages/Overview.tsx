import { useCallback, useEffect, useMemo, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api, type AssessedStartupEntry, type RiskLevel, type SecurityEvent } from "../api";
import { ErrorBox, PageHeader, PathText, Spinner, useAsync } from "../components";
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

// ---- Attention queue ---------------------------------------------------------

const WEEK = 7 * 86400;
const DISMISSED_KEY = "orvex.dismissedEvents";
const isSerious = (l: RiskLevel) => l === "high" || l === "critical";

/** Dismissing hides a detection from the queue only; History keeps the record. */
function loadDismissed(): Set<number> {
  try {
    return new Set(JSON.parse(localStorage.getItem(DISMISSED_KEY) ?? "[]") as number[]);
  } catch {
    return new Set();
  }
}
function saveDismissed(ids: Set<number>) {
  try {
    // Keep the newest few hundred; older events have aged out of the 7-day window anyway.
    localStorage.setItem(DISMISSED_KEY, JSON.stringify([...ids].slice(-300)));
  } catch {
    /* storage unavailable: dismissal lasts for this session */
  }
}

interface QueueItem {
  key: string;
  level: RiskLevel;
  title: string;
  why: string;
  path: string | null;
  when: string;
  action: { label: string; run: () => void };
  dismiss?: () => void;
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

export default function Overview({
  go,
  scanning,
  onInspect,
  onAttention,
}: {
  go: (p: Page) => void;
  scanning: boolean;
  onInspect: (path: string) => void;
  /** Reports the queue size so the status line agrees with this page. */
  onAttention?: (count: number) => void;
}) {
  const { data, error, loading, reload } = useAsync(api.overview);
  const status = useAsync(api.monitorStatus);
  const history = useAsync(() => api.history(500));
  const [startupFlagged, setStartupFlagged] = useState<AssessedStartupEntry[]>([]);
  const [dismissed, setDismissed] = useState(loadDismissed);

  const flaggedCount = data?.last_scan ? data.last_scan.high + data.last_scan.critical : 0;

  // Only ask for the startup entries when the last scan actually flagged some:
  // that avoids triggering a scan just to open the overview.
  useEffect(() => {
    if (flaggedCount === 0) {
      setStartupFlagged([]);
      return;
    }
    api
      .startupResults()
      .then((r) => setStartupFlagged(r.entries.filter((e) => isSerious(e.assessment.level))))
      .catch(() => setStartupFlagged([]));
  }, [flaggedCount, data?.last_scan?.timestamp]);

  const refresh = useCallback(() => {
    reload();
    history.reload();
  }, [reload, history.reload]);

  useEffect(() => {
    const un = [
      listen("orvex://scan-complete", refresh),
      listen("orvex://alert", refresh),
      listen("orvex://download", refresh),
    ];
    return () => un.forEach((p) => p.then((f) => f()));
  }, [refresh]);

  const dismiss = useCallback((id: number) => {
    setDismissed((prev) => {
      const next = new Set(prev).add(id);
      saveDismissed(next);
      return next;
    });
  }, []);

  const queue = useMemo<QueueItem[]>(() => {
    const items: QueueItem[] = startupFlagged.map((e) => ({
      key: `startup-${e.entry.id}`,
      level: e.assessment.level,
      title: e.entry.name,
      why: e.assessment.summary,
      path: e.entry.image_path,
      when: "starts automatically",
      action: { label: "review", run: () => go("startup") },
    }));
    const weekAgo = Date.now() / 1000 - WEEK;
    for (const ev of history.data ?? []) {
      if (ev.timestamp < weekAgo || !isSerious(ev.level) || dismissed.has(ev.id)) continue;
      if (ev.kind === "scan" || ev.kind === "action" || ev.kind === "system") continue;
      const path = ev.path;
      const action =
        ev.kind === "process"
          ? { label: "processes", run: () => go("processes") }
          : ev.kind === "startup_change"
            ? { label: "startup", run: () => go("startup") }
            : path
              ? { label: "inspect", run: () => onInspect(path) }
              : { label: "history", run: () => go("history") };
      items.push({
        key: `event-${ev.id}`,
        level: ev.level,
        title: ev.title,
        why: ev.detail,
        path,
        when: relative(ev.timestamp),
        action,
        dismiss: () => dismiss(ev.id),
      });
    }
    return items;
  }, [startupFlagged, history.data, dismissed, go, onInspect, dismiss]);

  useEffect(() => {
    if (history.data) onAttention?.(queue.length);
  }, [queue.length, history.data, onAttention]);

  if (loading && !data) return <Spinner label="reading local state…" />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return null;

  const scan = data.last_scan;
  const monitors = status.data;
  const state = scanning ? "scanning" : !scan ? "no baseline" : queue.length > 0 ? "review" : "monitoring";

  const facts = scan
    ? [
        `Last startup check ${relative(scan.timestamp)}`,
        plural(scan.total, "item"),
        `${scan.high + scan.critical} high-risk`,
        scan.medium > 0 && `${scan.medium} suspicious`,
        scan.low > 0 && `${scan.low} low-risk`,
        data.quarantine_count > 0 && `${data.quarantine_count} in quarantine`,
      ]
        .filter(Boolean)
        .join(" · ")
    : "No startup check has run yet.";

  const headline = scanning
    ? "Running the startup security check…"
    : !scan
      ? "Waiting for the first startup check."
      : queue.length > 0
        ? `${plural(queue.length, "item")} ${queue.length === 1 ? "needs" : "need"} your attention.`
        : "Nothing needs your attention.";

  return (
    <div className="page overview">
      <PageHeader path="~" cmd="status" />

      <section className={`calm state-${state.replace(" ", "-")}`} aria-live="polite">
        <h1 className="state-word">
          {state}
          <span className="caret" aria-hidden />
        </h1>
        <p className="state-headline">{headline}</p>
        <p className="state-facts">{facts}</p>
        <ul className="monitor-line" aria-label="Monitors">
          <li className={monitors?.process_monitor ? "on" : "off"}>processes</li>
          <li className={monitors?.downloads_watch_active ? "on" : "off"}>downloads</li>
          <li className={monitors?.startup_monitor ? "on" : "off"}>startup changes</li>
        </ul>
        {queue.length === 0 && (
          <div className="actions">
            <button className="btn primary" onClick={() => go("startup")} disabled={scanning}>
              open startup check
            </button>
            <button className="btn" onClick={() => go("inspect")}>
              inspect a file
            </button>
          </div>
        )}
      </section>

      {queue.length > 0 && (
        <section className="queue" aria-label="Needs attention">
          <div className="queue-head">attention · {queue.length}</div>
          {queue.map((q) => (
            <article key={q.key} className={`queue-item lv-${q.level}`}>
              <span className="queue-lvl" title={levelLabel[q.level]}>
                {levelCode[q.level]}
              </span>
              <div>
                <div className="queue-title">{q.title}</div>
                {q.why && <div className="queue-why">{q.why}</div>}
                <div className="queue-meta">
                  {q.when}
                  {q.path && (
                    <>
                      {" · "}
                      <PathText value={q.path} />
                    </>
                  )}
                </div>
              </div>
              <div className="queue-actions">
                <button className="btn small" onClick={q.action.run}>
                  {q.action.label}
                </button>
                {q.dismiss && (
                  <button className="btn link small" onClick={q.dismiss} title="Hide from this list. History keeps the record.">
                    dismiss
                  </button>
                )}
              </div>
            </article>
          ))}
        </section>
      )}

      <section className="recent" aria-label="Recent activity">
        <div className="recent-head">
          <span>recent</span>
          <button className="btn link small" onClick={() => go("history")}>
            full history →
          </button>
        </div>
        {data.recent_events.length === 0 ? (
          <p className="muted small">Nothing recorded yet.</p>
        ) : (
          <ul className="events compact">
            {data.recent_events.slice(0, 4).map((e) => (
              <EventRow key={e.id} e={e} />
            ))}
          </ul>
        )}
        <p className="footnote">Based on what Orvex can observe on this device. Not a guarantee that the system is free of threats.</p>
      </section>
    </div>
  );
}
