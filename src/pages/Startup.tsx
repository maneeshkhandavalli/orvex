import { useEffect, useMemo, useRef, useState } from "react";
import { ask } from "@tauri-apps/plugin-dialog";
import { listen } from "@tauri-apps/api/event";
import { api, errorText, type AssessedStartupEntry, type StartupScanSummary } from "../api";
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

export default function Startup({
  onScanned,
  pendingScan = false,
  onScanConsumed,
}: {
  onScanned?: (s: StartupScanSummary) => void;
  /** Set by the command palette to request a fresh check on arrival. */
  pendingScan?: boolean;
  onScanConsumed?: () => void;
}) {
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
  // The command palette can ask for a fresh check. The ref keeps React's
  // development double-invoke from starting two scans.
  const scanStarted = useRef(false);
  useEffect(() => {
    if (!pendingScan || scanStarted.current) return;
    scanStarted.current = true;
    onScanConsumed?.();
    rescan().finally(() => (scanStarted.current = false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingScan]);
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
        title="startup"
        path="~/startup"
        cmd="audit --persistence"
        subtitle={
          summary
            ? `${summary.total} programs, services and tasks start automatically · checked ${relative(summary.timestamp)}`
            : "Programs, services and scheduled tasks that run automatically when your computer starts."
        }
        actions={
          <button className="btn primary" onClick={rescan} disabled={scan.loading || rescanning}>
            {rescanning ? "checking…" : "run check again"}
          </button>
        }
      />

      <div className="toolbar">
        <Segmented<Filter>
          value={filter}
          onChange={setFilter}
          options={[
            { value: "attention", label: "needs-review", count: attention.length },
            { value: "all", label: "all", count: entries.length },
            { value: "disabled", label: "disabled", count: disabled.data?.length ?? 0 },
          ]}
        />
        {filter !== "disabled" && <SearchBox value={q} onChange={setQ} placeholder="filter name, command or publisher" />}
        {filter === "all" && (
          <CheckFlag checked={hideSystem} onChange={setHideSystem}>
            hide verified Windows components
          </CheckFlag>
        )}
      </div>

      {filter === "disabled" ? (
        disabled.data && disabled.data.length > 0 ? (
          <table className="table">
            <thead>
              <tr>
                <th style={{ width: 220 }}>name</th>
                <th style={{ width: 160 }}>type</th>
                <th>command</th>
                <th style={{ width: 180 }}>disabled</th>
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
                    <button className="btn small" onClick={() => restore(d.id, d.name)}>
                      re-enable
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
        <Spinner label="checking registry run keys, startup folders, scheduled tasks and services…" />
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
              <th style={{ width: 150 }}>risk</th>
              <th>name</th>
              <th style={{ width: 160 }}>type</th>
              <th style={{ width: 190 }}>publisher</th>
              <th>runs</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((e) => (
              <tr
                key={e.entry.id}
                tabIndex={0}
                onClick={() => setSelected(e)}
                onKeyDown={(k) => k.key === "Enter" && setSelected(e)}
                className={`${rowClass(e.assessment.level)} ${e.entry.enabled ? "" : "dim"}`}
              >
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
                  {e.entry.image_path ? (
                    <PathText value={e.entry.image_path} className="small" />
                  ) : (
                    <code className="path small">{e.entry.command}</code>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <Drawer open={!!selected} onClose={() => setSelected(null)} title="startup item">
        {selected && (
          <div className="detail">
            <span className="kicker">{sourceLabel[selected.entry.source]}</span>
            <h2>{selected.entry.name}</h2>
            {selected.entry.description && <p className="muted">{selected.entry.description}</p>}
            <AssessmentView a={selected.assessment} />
            {selected.can_disable && (
              <div className="actions">
                <button className="btn danger" onClick={() => disable(selected)}>
                  disable at startup
                </button>
              </div>
            )}
            <dl className="fields">
              <Field label="command">
                <code className="path">{selected.entry.command}</code>
              </Field>
              <Field label="registered">
                <code className="path">{selected.entry.location}</code>
              </Field>
              <Field label="scope">{selected.entry.machine_wide ? "all users" : "current user"}</Field>
            </dl>
            {selected.file && (
              <>
                <h3 className="section-title">program file</h3>
                <FileDetails report={selected.file} hideAssessment onChanged={rescan} />
              </>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}
