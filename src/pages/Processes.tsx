import { useEffect, useMemo, useState } from "react";
import { ask } from "@tauri-apps/plugin-dialog";
import { api, errorText, type FileReport, type ProcessView } from "../api";
import {
  AssessmentView,
  CheckFlag,
  Drawer,
  Field,
  Empty,
  ErrorBox,
  FileDetails,
  PageHeader,
  PathText,
  RiskBadge,
  SearchBox,
  Segmented,
  Spinner,
  useAsync,
  rowClass,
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
        title="processes"
        path="~/proc"
        cmd={auto ? "ps --assess --watch 5s" : "ps --assess"}
        subtitle={`${data.length} processes · ${flagged.length} suspicious or worse`}
        actions={
          <>
            <CheckFlag checked={auto} onChange={setAuto}>
              auto-refresh
            </CheckFlag>
            <button className="btn" onClick={list.reload} disabled={list.loading}>
              refresh
            </button>
          </>
        }
      />
      <div className="toolbar">
        <Segmented<Filter>
          value={filter}
          onChange={setFilter}
          options={[
            { value: "all", label: "all", count: data.length },
            { value: "flagged", label: "suspicious", count: flagged.length },
          ]}
        />
        <SearchBox value={q} onChange={setQ} placeholder="filter name, PID, path or publisher" />
      </div>

      {list.loading && !list.data ? (
        <Spinner label="checking running programs (the first check takes a few seconds)…" />
      ) : list.error ? (
        <ErrorBox error={list.error} onRetry={list.reload} />
      ) : shown.length === 0 ? (
        <Empty title={filter === "flagged" ? "No suspicious processes" : "No matching processes"} />
      ) : (
        <table className="table clickable">
          <thead>
            <tr>
              <th style={{ width: 150 }}>risk</th>
              <th>name</th>
              <th className="num" style={{ width: 80 }}>pid</th>
              <th style={{ width: 190 }}>publisher</th>
              <th className="num" style={{ width: 95 }}>memory</th>
              <th>path</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((p) => (
              <tr
                key={p.pid}
                tabIndex={0}
                className={rowClass(p.assessment.level)}
                onClick={() => setSelected(p)}
                onKeyDown={(k) => k.key === "Enter" && setSelected(p)}
              >
                <td>
                  <RiskBadge level={p.assessment.level} score={p.assessment.score} />
                </td>
                <td className="strong">{p.name}</td>
                <td className="num">{p.pid}</td>
                <td>{p.signer ?? (p.signature ? signatureLabel[p.signature] : <span className="muted">protected</span>)}</td>
                <td className="num">{bytes(p.memory_bytes)}</td>
                <td className="path-cell">{p.exe ? <PathText value={p.exe} className="small" /> : <span className="muted">—</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <Drawer open={!!selected} onClose={() => setSelected(null)} title="process">
        {selected && (
          <div className="detail">
            <span className="kicker">process · pid {selected.pid}</span>
            <h2>{selected.name}</h2>
            <AssessmentView a={selected.assessment} />
            <div className="actions">
              <button className="btn danger" onClick={() => terminate(selected)}>
                terminate
              </button>
            </div>
            <dl className="fields">
              <Field label="command">
                <code className="path">{selected.command_line || "—"}</code>
              </Field>
              <Field label="parent pid">
                <span className="num">{selected.parent_pid ?? "—"}</span>
              </Field>
              <Field label="started">{selected.start_time ? new Date(selected.start_time * 1000).toLocaleString() : "—"}</Field>
            </dl>
            {file && (
              <>
                <h3 className="section-title">program file</h3>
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
