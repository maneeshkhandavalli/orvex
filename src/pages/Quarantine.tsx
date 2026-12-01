import { ask } from "@tauri-apps/plugin-dialog";
import { api, errorText } from "../api";
import { Empty, ErrorBox, PageHeader, Pane, PathText, RiskBadge, Spinner, useAsync, useToast } from "../components";
import { bytes, dateTime } from "../format";

export default function Quarantine() {
  const toast = useToast();
  const items = useAsync(api.quarantineItems);
  const rules = useAsync(api.trustRules);

  const restore = async (id: string, path: string) => {
    const yes = await ask(`Restore this file to ${path}?\n\nOnly do this if you are confident it is legitimate.`, {
      title: "Restore from quarantine",
      kind: "warning",
      okLabel: "Restore",
    });
    if (!yes) return;
    try {
      const to = await api.restoreQuarantine(id);
      toast("File restored", to, "success");
      items.reload();
    } catch (e) {
      toast("Couldn't restore file", errorText(e), "error");
    }
  };

  const remove = async (id: string) => {
    const yes = await ask("Permanently delete this file? This can't be undone.", {
      title: "Delete permanently",
      kind: "warning",
      okLabel: "Delete",
    });
    if (!yes) return;
    try {
      await api.deleteQuarantine(id);
      toast("File deleted", undefined, "success");
      items.reload();
    } catch (e) {
      toast("Couldn't delete file", errorText(e), "error");
    }
  };

  const removeRule = async (sha: string) => {
    try {
      await api.removeTrust(sha);
      rules.reload();
    } catch (e) {
      toast("Couldn't remove rule", errorText(e), "error");
    }
  };

  return (
    <div className="page">
      <PageHeader
        title="quarantine"
        path="~/quarantine"
        cmd="quarantine ls && rules ls"
        subtitle="Files Orvex has isolated. They are stored in a form that can't run, and you can restore or delete them."
      />
      {items.loading && !items.data ? (
        <Spinner rows={3} />
      ) : items.error ? (
        <ErrorBox error={items.error} onRetry={items.reload} />
      ) : !items.data || items.data.length === 0 ? (
        <Empty title="Quarantine is empty">Files you quarantine from any page appear here.</Empty>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>original location</th>
              <th style={{ width: 260 }}>reason</th>
              <th className="num" style={{ width: 85 }}>size</th>
              <th style={{ width: 170 }}>quarantined</th>
              <th style={{ width: 170 }} />
            </tr>
          </thead>
          <tbody>
            {items.data.map((i) => (
              <tr key={i.id}>
                <td className="path-cell">
                  <PathText value={i.original_path} className="small" />
                  <div className="hash small muted">{i.sha256}</div>
                </td>
                <td className="reason">{i.reason}</td>
                <td className="num">{bytes(i.size)}</td>
                <td>{dateTime(i.timestamp)}</td>
                <td className="right nowrap">
                  <button className="btn small" onClick={() => restore(i.id, i.original_path)}>
                    restore
                  </button>
                  <button className="btn danger small" onClick={() => remove(i.id)}>
                    delete
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <Pane title="trust & block list" aux={rules.data ? `${rules.data.length} rules` : undefined} className="spaced">
        <p className="muted small">
          Rules match the exact file contents (SHA-256), so a modified copy of a trusted program will be checked again.
        </p>
        {rules.data && rules.data.length > 0 ? (
          <table className="table">
            <thead>
              <tr>
                <th style={{ width: 130 }}>decision</th>
                <th>file</th>
                <th style={{ width: 170 }}>added</th>
                <th style={{ width: 110 }} />
              </tr>
            </thead>
            <tbody>
              {rules.data.map((r) => (
                <tr key={r.sha256}>
                  <td>
                    {r.decision === "trusted" ? (
                      <RiskBadge level="trusted" />
                    ) : (
                      <span className="rtag lv-critical" title="Blocked">
                        <span className="rtag-code">BLKD</span>
                      </span>
                    )}
                  </td>
                  <td className="path-cell">
                    <PathText value={r.path_hint} className="small" />
                    <div className="hash small muted">{r.sha256}</div>
                  </td>
                  <td>{dateTime(r.timestamp)}</td>
                  <td className="right">
                    <button className="btn small" onClick={() => removeRule(r.sha256)}>
                      remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p className="muted">No rules yet.</p>
        )}
      </Pane>
    </div>
  );
}
