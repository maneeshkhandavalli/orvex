import { useState } from "react";
import { ask } from "@tauri-apps/plugin-dialog";
import { api, errorText, type EventKind } from "../api";
import { Empty, ErrorBox, PageHeader, Segmented, Spinner, useAsync, useToast } from "../components";
import { EventRow } from "./Overview";

type Filter = "all" | EventKind;

function dayLabel(ts: number) {
  const d = new Date(ts * 1000);
  const today = new Date();
  const yesterday = new Date(Date.now() - 86400000);
  if (d.toDateString() === today.toDateString()) return "today";
  if (d.toDateString() === yesterday.toDateString()) return "yesterday";
  return d.toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "long", year: "numeric" });
}

export default function History() {
  const toast = useToast();
  const [filter, setFilter] = useState<Filter>("all");
  const events = useAsync(() => api.history(500, filter === "all" ? undefined : filter), [filter]);

  const clear = async () => {
    const yes = await ask("Delete the entire security history? Quarantine and trust rules are kept.", {
      title: "Clear history",
      kind: "warning",
      okLabel: "Clear",
    });
    if (!yes) return;
    try {
      await api.clearHistory();
      events.reload();
    } catch (e) {
      toast("Couldn't clear history", errorText(e), "error");
    }
  };

  const groups: [string, NonNullable<typeof events.data>][] = [];
  for (const e of events.data ?? []) {
    const label = dayLabel(e.timestamp);
    const last = groups[groups.length - 1];
    if (last && last[0] === label) last[1].push(e);
    else groups.push([label, [e]]);
  }

  return (
    <div className="page">
      <PageHeader
        title="history"
        path="~/log"
        cmd={`log${filter === "all" ? "" : ` --kind ${filter}`} --limit 500`}
        subtitle="A local timeline of scans, detections, downloads and the actions you took. Stored only on this device."
        actions={
          <button className="btn danger" onClick={clear}>
            clear history
          </button>
        }
      />
      <div className="toolbar">
        <Segmented<Filter>
          value={filter}
          onChange={setFilter}
          options={[
            { value: "all", label: "all" },
            { value: "detection", label: "detections" },
            { value: "process", label: "processes" },
            { value: "download", label: "downloads" },
            { value: "startup_change", label: "startup-changes" },
            { value: "scan", label: "scans" },
            { value: "action", label: "actions" },
          ]}
        />
      </div>
      {events.loading && !events.data ? (
        <Spinner rows={8} />
      ) : events.error ? (
        <ErrorBox error={events.error} onRetry={events.reload} />
      ) : groups.length === 0 ? (
        <Empty title="No events" />
      ) : (
        <div className="log">
          {groups.map(([label, list]) => (
            <section key={label} className="day">
              <h3 className="day-label">
                <span>{label}</span>
                <span className="day-count">{list.length}</span>
              </h3>
              <ul className="events">
                {list.map((e) => (
                  <EventRow key={e.id} e={e} />
                ))}
              </ul>
            </section>
          ))}
          <p className="log-end">— end of log —</p>
        </div>
      )}
    </div>
  );
}
