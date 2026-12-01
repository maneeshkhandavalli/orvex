import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { api, errorText, type FileReport } from "../api";
import { ErrorBox, FileDetails, PageHeader, Spinner } from "../components";

export default function Inspect() {
  const [report, setReport] = useState<FileReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);

  const inspect = async (path: string) => {
    setBusy(true);
    setError(null);
    try {
      setReport(await api.inspect(path));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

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
        title="Inspect a file"
        subtitle="Check any file before you open it: signature, publisher, origin, structure and risk indicators."
      />
      <button className={`dropzone ${dragging ? "dragging" : ""}`} onClick={choose} disabled={busy}>
        <strong>{dragging ? "Drop to inspect" : "Drop a file here, or click to choose"}</strong>
        <span>Everything runs on this device. The file is read, never executed, and nothing is uploaded.</span>
      </button>
      {busy && <Spinner label="Inspecting…" />}
      {error && <ErrorBox error={error} />}
      {report && !busy && (
        <div className="card">
          <FileDetails report={report} onChanged={() => inspect(report.path)} />
        </div>
      )}
    </div>
  );
}
