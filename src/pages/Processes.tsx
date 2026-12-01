import { useEffect, useMemo, useState } from "react";
import { ask } from "@tauri-apps/plugin-dialog";
import { api, errorText, type FileReport, type ProcessView } from "../api";
import {
  AssessmentView,
  Drawer,
  Empty,
  ErrorBox,
  FileDetails,
  PageHeader,
  RiskBadge,
  SearchBox,
  Segmented,
  Spinner,
  useAsync,
  useToast,
} from "../components";
import { bytes, levelOrder, signatureLabel } from "../format";

type Filter = "flagged" | "all";

export default function Processes() {
  const toast = useToast();
  const list = useAsync(api.processes);
  const [filter, setFilter] = useState<Filter>("all");
  const [q, setQ] = useState("");
  const [auto, setAuto] = useState(false);
  const [selected, setSelected] = useState<ProcessView | null>(null);
  const [file, setFile] = useState<FileReport | null>(null);

  useEffect(() => {
    if (!auto) return;
    const t = setInterval(() => list.reload(), 5000);
    return () => clearInterval(t);
  }, [auto, list.reload]);

  useEffect(() => {
    setFile(null);
    if (selected?.exe) api.inspect(selected.exe).then(setFile).catch(() => setFile(null));
  }, [selected]);

  const data = list.data ?? [];
  const flagged = data.filter((p) => levelOrder[p.assessment.level] >= levelOrder.medium);
  const shown = useMemo(() => {
    const n = q.trim().toLowerCase();
    return (filter === "flagged" ? flagged : data).filter(
      (p) =>
        !n ||
        p.name.toLowerCase().includes(n) ||
        String(p.pid) === n ||
        (p.exe ?? "").toLowerCase().includes(n) ||
        (p.signer ?? "").toLowerCase().includes(n),
    );
  }, [data, flagged, filter, q]);

  const terminate = async (p: ProcessView) => {
    const yes = await ask(`Stop "${p.name}" (PID ${p.pid})?\n\nAny unsaved work in that program will be lost.`, {
      title: "Terminate process",
      kind: "warning",
      okLabel: "Terminate",
    });
    if (!yes) return;
    try {
      await api.terminate(p.pid);
      toast("Process terminated", p.name, "success");
      setSelected(null);
      list.reload();
    } catch (e) {
      toast("Couldn't terminate process", errorText(e), "error");
    }
  };

  return (
    <div className="page">
      <PageHeader
        title="Running processes"
        subtitle={`${data.length} processes · ${flagged.length} suspicious or worse`}
        actions={
          <>
            <label className="check">
              <input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} />
              Auto-refresh
            </label>
            <button className="btn ghost" onClick={list.reload} disabled={list.loading}>
              Refresh
            </button>
          </>
        }
      />
      <div className="toolbar">
        <Segmented<Filter>
          value={filter}
          onChange={setFilter}
          options={[
            { value: "all", label: "All", count: data.length },
            { value: "flagged", label: "Suspicious", count: flagged.length },
          ]}
        />
        <SearchBox value={q} onChange={setQ} placeholder="Search name, PID, path or publisher" />
      </div>

      {list.loading && !list.data ? (
        <Spinner label="Checking running programs (the first check takes a few seconds)…" />
      ) : list.error ? (
        <ErrorBox error={list.error} onRetry={list.reload} />
      ) : shown.length === 0 ? (
        <Empty title={filter === "flagged" ? "No suspicious processes" : "No matching processes"} />
      ) : (
        <table className="table clickable">
          <thead>
            <tr>
              <th style={{ width: 150 }}>Risk</th>
              <th>Name</th>
              <th style={{ width: 80 }}>PID</th>
              <th style={{ width: 190 }}>Publisher</th>
              <th style={{ width: 95 }}>Memory</th>
              <th>Path</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((p) => (
              <tr key={p.pid} onClick={() => setSelected(p)}>
                <td>
                  <RiskBadge level={p.assessment.level} score={p.assessment.score} />
                </td>
                <td className="strong">{p.name}</td>
                <td className="mono">{p.pid}</td>
                <td>{p.signer ?? (p.signature ? signatureLabel[p.signature] : <span className="muted">protected</span>)}</td>
                <td>{bytes(p.memory_bytes)}</td>
                <td className="path-cell">
                  <code className="path small">{p.exe ?? "—"}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <Drawer open={!!selected} onClose={() => setSelected(null)}>
        {selected && (
          <div className="detail">
            <span className="kicker">Process · PID {selected.pid}</span>
            <h2>{selected.name}</h2>
            <AssessmentView a={selected.assessment} />
            <div className="actions">
              <button className="btn danger" onClick={() => terminate(selected)}>
                Terminate
              </button>
            </div>
            <dl className="fields">
              <div className="field">
                <dt>Command line</dt>
                <dd>
                  <code className="path">{selected.command_line || "—"}</code>
                </dd>
              </div>
              <div className="field">
                <dt>Parent PID</dt>
                <dd className="mono">{selected.parent_pid ?? "—"}</dd>
              </div>
              <div className="field">
                <dt>Started</dt>
                <dd>{selected.start_time ? new Date(selected.start_time * 1000).toLocaleString() : "—"}</dd>
              </div>
            </dl>
            {file && (
              <>
                <h3 className="section-title">Program file</h3>
                <FileDetails report={file} hideAssessment onChanged={list.reload} />
              </>
            )}
            {!selected.exe && (
              <p className="muted small">
                Windows doesn't allow reading details of this process without administrator rights, or it is a protected
                system process.
              </p>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}
