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
  if (d.toDateString() === today.toDateString()) return "Today";
  if (d.toDateString() === yesterday.toDateString()) return "Yesterday";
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
        title="Security history"
        subtitle="A local timeline of scans, detections, downloads and the actions you took. Stored only on this device."
        actions={
          <button className="btn ghost" onClick={clear}>
            Clear history
          </button>
        }
      />
      <div className="toolbar">
        <Segmented<Filter>
          value={filter}
          onChange={setFilter}
          options={[
            { value: "all", label: "All" },
            { value: "detection", label: "Detections" },
            { value: "process", label: "Processes" },
            { value: "download", label: "Downloads" },
            { value: "startup_change", label: "Startup changes" },
            { value: "scan", label: "Scans" },
            { value: "action", label: "Actions" },
          ]}
        />
      </div>
      {events.loading && !events.data ? (
        <Spinner />
      ) : events.error ? (
        <ErrorBox error={events.error} onRetry={events.reload} />
      ) : groups.length === 0 ? (
        <Empty title="No events" />
      ) : (
        groups.map(([label, list]) => (
          <section key={label} className="day">
            <h3 className="day-label">{label}</h3>
            <ul className="events">
              {list.map((e) => (
                <EventRow key={e.id} e={e} />
              ))}
            </ul>
          </section>
        ))
      )}
    </div>
  );
}
