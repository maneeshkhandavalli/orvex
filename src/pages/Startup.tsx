import { useEffect, useMemo, useState } from "react";
import { ask } from "@tauri-apps/plugin-dialog";
import { listen } from "@tauri-apps/api/event";
import { api, errorText, type AssessedStartupEntry, type StartupScanSummary } from "../api";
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
import { dateTime, levelOrder, relative, signatureLabel, sourceLabel } from "../format";

type Filter = "attention" | "all" | "disabled";

function isVerifiedSystem(e: AssessedStartupEntry) {
  const s = e.file?.signature;
  return (
    e.assessment.level === "clean" &&
    !!s &&
    (s.status === "catalog_signed" ||
      s.status === "package_signed" || (s.status === "signed" && (s.signer ?? "").toLowerCase().startsWith("microsoft")))
  );
}

export default function Startup({ onScanned }: { onScanned?: (s: StartupScanSummary) => void }) {
  const toast = useToast();
  const scan = useAsync(async () => {
    const r = await api.startupResults();
    onScanned?.(r.summary);
    return r;
  });
  const [rescanning, setRescanning] = useState(false);
  const rescan = async () => {
    setRescanning(true);
    try {
      const r = await api.startupScan();
      scan.setData(r);
      onScanned?.(r.summary);
    } catch (e) {
      toast("Startup check failed", errorText(e), "error");
    } finally {
      setRescanning(false);
    }
  };
  // A scan started from the tray or at launch refreshes this page too.
  useEffect(() => {
    const un = listen("orvex://scan-complete", () => scan.reload());
    return () => {
      un.then((f) => f());
    };
  }, [scan.reload]);
  const disabled = useAsync(api.disabledStartup);
  const [filter, setFilter] = useState<Filter>("attention");
  const [hideSystem, setHideSystem] = useState(true);
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<AssessedStartupEntry | null>(null);

  const entries = scan.data?.entries ?? [];
  const attention = entries.filter((e) => levelOrder[e.assessment.level] >= levelOrder.low);

  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (filter === "attention" ? attention : entries)
      .filter((e) => !(hideSystem && filter === "all" && isVerifiedSystem(e)))
      .filter(
        (e) =>
          !needle ||
          e.entry.name.toLowerCase().includes(needle) ||
          e.entry.command.toLowerCase().includes(needle) ||
          (e.file?.signature.signer ?? "").toLowerCase().includes(needle),
      );
  }, [entries, attention, filter, hideSystem, q]);

  const disable = async (e: AssessedStartupEntry) => {
    const yes = await ask(
      `Disable "${e.entry.name}" so it no longer starts automatically?\n\nOrvex keeps a backup and you can re-enable it any time from the "Disabled" tab.`,
      { title: "Disable startup item", kind: "warning", okLabel: "Disable" },
    );
    if (!yes) return;
    try {
      await api.disableStartup(e.entry.id);
      toast("Startup item disabled", e.entry.name, "success");
      setSelected(null);
      scan.setData((d) => (d ? { ...d, entries: d.entries.filter((x) => x.entry.id !== e.entry.id) } : d));
      disabled.reload();
    } catch (err) {
      toast("Couldn't disable item", errorText(err), "error");
    }
  };

  const restore = async (id: number, name: string) => {
    try {
      await api.restoreStartup(id);
      toast("Startup item re-enabled", name, "success");
      disabled.reload();
      rescan();
    } catch (err) {
      toast("Couldn't re-enable item", errorText(err), "error");
    }
  };

  const summary = scan.data?.summary;

  return (
    <div className="page">
      <PageHeader
        title="Startup security"
        subtitle={
          summary
            ? `${summary.total} programs, services and tasks start automatically · checked ${relative(summary.timestamp)}`
            : "Programs, services and scheduled tasks that run automatically when your computer starts."
        }
        actions={
          <button className="btn primary" onClick={rescan} disabled={scan.loading || rescanning}>
            {rescanning ? "Checking…" : "Run check again"}
          </button>
        }
      />

      <div className="toolbar">
        <Segmented<Filter>
          value={filter}
          onChange={setFilter}
          options={[
            { value: "attention", label: "Needs review", count: attention.length },
            { value: "all", label: "All items", count: entries.length },
            { value: "disabled", label: "Disabled", count: disabled.data?.length ?? 0 },
          ]}
        />
        {filter !== "disabled" && <SearchBox value={q} onChange={setQ} placeholder="Search name, command or publisher" />}
        {filter === "all" && (
          <label className="check">
            <input type="checkbox" checked={hideSystem} onChange={(e) => setHideSystem(e.target.checked)} />
            Hide verified Windows components
          </label>
        )}
      </div>

      {filter === "disabled" ? (
        disabled.data && disabled.data.length > 0 ? (
          <table className="table">
            <thead>
              <tr>
                <th style={{ width: 220 }}>Name</th>
                <th style={{ width: 160 }}>Type</th>
                <th>Command</th>
                <th style={{ width: 180 }}>Disabled</th>
                <th style={{ width: 120 }} />
              </tr>
            </thead>
            <tbody>
              {disabled.data.map((d) => (
                <tr key={d.id}>
                  <td className="strong">{d.name}</td>
                  <td>{sourceLabel[d.source]}</td>
                  <td>
                    <code className="path small">{d.command}</code>
                  </td>
                  <td>{dateTime(d.timestamp)}</td>
                  <td className="right">
                    <button className="btn ghost small" onClick={() => restore(d.id, d.name)}>
                      Re-enable
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty title="Nothing disabled">Startup items you disable with Orvex appear here so you can undo it.</Empty>
        )
      ) : scan.loading && !scan.data ? (
        <Spinner label="Checking registry run keys, startup folders, scheduled tasks and services…" />
      ) : scan.error ? (
        <ErrorBox error={scan.error} onRetry={scan.reload} />
      ) : shown.length === 0 ? (
        <Empty title={filter === "attention" ? "Nothing needs review" : "No matching items"}>
          {filter === "attention" &&
            "Every startup item has a valid signature and no risk indicators. That isn't a guarantee, but nothing stood out."}
        </Empty>
      ) : (
        <table className="table clickable">
          <thead>
            <tr>
              <th style={{ width: 150 }}>Risk</th>
              <th>Name</th>
              <th style={{ width: 160 }}>Type</th>
              <th style={{ width: 190 }}>Publisher</th>
              <th>Runs</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((e) => (
              <tr key={e.entry.id} onClick={() => setSelected(e)} className={e.entry.enabled ? "" : "dim"}>
                <td>
                  <RiskBadge level={e.assessment.level} score={e.assessment.score} />
                </td>
                <td className="strong">
                  {e.entry.name}
                  {!e.entry.enabled && <span className="tag">disabled</span>}
                </td>
                <td>{sourceLabel[e.entry.source]}</td>
                <td>
                  {e.file?.signature.signer ??
                    (e.file ? signatureLabel[e.file.signature.status] : <span className="muted">—</span>)}
                </td>
                <td className="path-cell">
                  <code className="path small">{e.entry.image_path ?? e.entry.command}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <Drawer open={!!selected} onClose={() => setSelected(null)}>
        {selected && (
          <div className="detail">
            <span className="kicker">{sourceLabel[selected.entry.source]}</span>
            <h2>{selected.entry.name}</h2>
            {selected.entry.description && <p className="muted">{selected.entry.description}</p>}
            <AssessmentView a={selected.assessment} />
            {selected.can_disable && (
              <div className="actions">
                <button className="btn danger" onClick={() => disable(selected)}>
                  Disable at startup
                </button>
              </div>
            )}
            <dl className="fields">
              <div className="field">
                <dt>Command</dt>
                <dd>
                  <code className="path">{selected.entry.command}</code>
                </dd>
              </div>
              <div className="field">
                <dt>Registered at</dt>
                <dd>
                  <code className="path">{selected.entry.location}</code>
                </dd>
              </div>
              <div className="field">
                <dt>Scope</dt>
                <dd>{selected.entry.machine_wide ? "All users" : "Current user"}</dd>
              </div>
            </dl>
            {selected.file && (
              <>
                <h3 className="section-title">Program file</h3>
                <FileDetails report={selected.file} hideAssessment onChanged={rescan} />
              </>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}
