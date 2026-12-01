import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api, type FileReport } from "../api";
import { Drawer, Empty, ErrorBox, FileDetails, PageHeader, RiskBadge, Spinner, rowClass, useAsync } from "../components";
import { bytes, fileTypeLabel, host, relative, signatureLabel } from "../format";

export default function Downloads() {
  const list = useAsync(api.downloads);
  const status = useAsync(api.monitorStatus);
  const [selected, setSelected] = useState<FileReport | null>(null);

  useEffect(() => {
    const un = listen<FileReport>("orvex://download", (e) => {
      list.setData((d) => [e.payload, ...(d ?? []).filter((x) => x.path !== e.payload.path)]);
    });
    return () => {
      un.then((f) => f());
    };
  }, [list.setData]);

  const refreshSelected = async () => {
    list.reload();
    if (selected) setSelected(await api.inspect(selected.path).catch(() => null));
  };

  return (
    <div className="page">
      <PageHeader
        title="downloads"
        path="~/downloads"
        cmd={status.data?.downloads_watch_active ? "watch ~/Downloads --inspect" : "ls ~/Downloads --inspect"}
        subtitle={
          status.data?.downloads_watch_active
            ? "Orvex inspects new programs, installers, scripts and archives as soon as they finish downloading."
            : "The Downloads watcher is off. Enable it in Settings to inspect new downloads automatically."
        }
        actions={
          <button className="btn" onClick={list.reload} disabled={list.loading}>
            refresh
          </button>
        }
      />
      <p className="note">
        <span className="note-tag">note</span>
        Orvex checks files <em>after</em> they arrive and before you open them. It can't block a program you launch
        directly from the browser. If a download is flagged, quarantine it before running it.
      </p>

      {list.loading && !list.data ? (
        <Spinner label="inspecting your Downloads folder…" />
      ) : list.error ? (
        <ErrorBox error={list.error} onRetry={list.reload} />
      ) : !list.data || list.data.length === 0 ? (
        <Empty title="No programs in Downloads">Executables, installers, scripts and archives you download appear here.</Empty>
      ) : (
        <table className="table clickable">
          <thead>
            <tr>
              <th style={{ width: 150 }}>risk</th>
              <th>file</th>
              <th style={{ width: 100 }}>type</th>
              <th style={{ width: 170 }}>signature</th>
              <th style={{ width: 170 }}>source</th>
              <th className="num" style={{ width: 85 }}>size</th>
              <th style={{ width: 115 }}>modified</th>
            </tr>
          </thead>
          <tbody>
            {list.data.map((r) => (
              <tr
                key={r.path}
                tabIndex={0}
                className={rowClass(r.assessment.level)}
                onClick={() => setSelected(r)}
                onKeyDown={(k) => k.key === "Enter" && setSelected(r)}
              >
                <td>
                  <RiskBadge level={r.assessment.level} score={r.assessment.score} />
                </td>
                <td className="strong" title={r.path}>
                  {r.file_name}
                </td>
                <td>{fileTypeLabel[r.file_type]}</td>
                <td>{r.signature.signer ?? signatureLabel[r.signature.status]}</td>
                <td className="muted">{host(r.origin?.host_url ?? r.origin?.referrer_url) ?? "—"}</td>
                <td className="num">{bytes(r.size)}</td>
                <td>{relative(r.modified)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <Drawer open={!!selected} onClose={() => setSelected(null)} title="download">
        {selected && <FileDetails report={selected} onChanged={refreshSelected} />}
      </Drawer>
    </div>
  );
}
