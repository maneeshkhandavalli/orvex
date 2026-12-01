import { ask } from "@tauri-apps/plugin-dialog";
import { api, errorText } from "../api";
import { Empty, ErrorBox, PageHeader, Spinner, useAsync, useToast } from "../components";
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
        title="Quarantine"
        subtitle="Files Orvex has isolated. They are stored in a form that can't run, and you can restore or delete them."
      />
      {items.loading && !items.data ? (
        <Spinner />
      ) : items.error ? (
        <ErrorBox error={items.error} onRetry={items.reload} />
      ) : !items.data || items.data.length === 0 ? (
        <Empty title="Quarantine is empty">Files you quarantine from any page appear here.</Empty>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>Original location</th>
              <th style={{ width: 260 }}>Reason</th>
              <th style={{ width: 85 }}>Size</th>
              <th style={{ width: 170 }}>Quarantined</th>
              <th style={{ width: 170 }} />
            </tr>
          </thead>
          <tbody>
            {items.data.map((i) => (
              <tr key={i.id}>
                <td className="path-cell">
                  <code className="path small">{i.original_path}</code>
                  <div className="hash small muted">{i.sha256}</div>
                </td>
                <td className="reason">{i.reason}</td>
                <td>{bytes(i.size)}</td>
                <td>{dateTime(i.timestamp)}</td>
                <td className="right nowrap">
                  <button className="btn ghost small" onClick={() => restore(i.id, i.original_path)}>
                    Restore
                  </button>
                  <button className="btn danger small" onClick={() => remove(i.id)}>
                    Delete
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h3 className="section-title">Your trust &amp; block list</h3>
      <p className="muted small">
        Rules match the exact file contents (SHA-256), so a modified copy of a trusted program will be checked again.
      </p>
      {rules.data && rules.data.length > 0 ? (
        <table className="table">
          <thead>
            <tr>
              <th style={{ width: 130 }}>Decision</th>
              <th>File</th>
              <th style={{ width: 170 }}>Added</th>
              <th style={{ width: 110 }} />
            </tr>
          </thead>
          <tbody>
            {rules.data.map((r) => (
              <tr key={r.sha256}>
                <td>
                  <span className={`badge level-${r.decision === "trusted" ? "trusted" : "critical"}`}>
                    <span className="dot" />
                    {r.decision === "trusted" ? "Trusted" : "Blocked"}
                  </span>
                </td>
                <td className="path-cell">
                  <code className="path small">{r.path_hint}</code>
                  <div className="hash small muted">{r.sha256}</div>
                </td>
                <td>{dateTime(r.timestamp)}</td>
                <td className="right">
                  <button className="btn ghost small" onClick={() => removeRule(r.sha256)}>
                    Remove
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p className="muted">No rules yet.</p>
      )}
    </div>
  );
}
