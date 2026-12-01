import { useEffect, useRef, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { api, errorText, type FileReport } from "../api";
import { ErrorBox, FileDetails, PageHeader, Pane, Spinner } from "../components";

export default function Inspect({ pendingPath, onConsumed }: { pendingPath?: string | null; onConsumed?: () => void }) {
  const [report, setReport] = useState<FileReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const [target, setTarget] = useState<string | null>(null);

  const inspect = async (path: string) => {
    setBusy(true);
    setError(null);
    setTarget(path);
    try {
      setReport(await api.inspect(path));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  // A file chosen from the command palette arrives as pendingPath.
  const consumed = useRef<string | null>(null);
  useEffect(() => {
    if (!pendingPath || consumed.current === pendingPath) return;
    consumed.current = pendingPath;
    onConsumed?.();
    inspect(pendingPath);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingPath]);

  useEffect(() => {
    const un = getCurrentWebview().onDragDropEvent((e) => {
      if (e.payload.type === "enter" || e.payload.type === "over") setDragging(true);
      else if (e.payload.type === "leave") setDragging(false);
      else if (e.payload.type === "drop") {
        setDragging(false);
        if (e.payload.paths[0]) inspect(e.payload.paths[0]);
      }
    });
    return () => {
      un.then((f) => f());
    };
  }, []);

  const choose = async () => {
    const path = await open({ multiple: false, directory: false, title: "Choose a file to inspect" });
    if (typeof path === "string") inspect(path);
  };

  return (
    <div className="page">
      <PageHeader
        title="inspect"
        path="~/inspect"
        cmd={target ? `inspect "${target.split(/[\\/]/).pop()}"` : "inspect <file>"}
        subtitle="Check any file before you open it: signature, publisher, origin, structure and risk indicators."
      />
      <button className={`dropzone ${dragging ? "dragging" : ""}`} onClick={choose} disabled={busy}>
        <span className="dropzone-glyph" aria-hidden>
          {dragging ? "↓" : "▮"}
        </span>
        <strong>{dragging ? "release to inspect" : "drop a file here, or click to choose"}</strong>
        <span>Read-only. The file is never executed, and nothing leaves this device.</span>
      </button>
      {busy && <Spinner label="reading headers, signature and download mark…" rows={4} />}
      {error && <ErrorBox error={error} />}
      {report && !busy && (
        <Pane title="report">
          <FileDetails report={report} onChanged={() => inspect(report.path)} />
        </Pane>
      )}
    </div>
  );
}
