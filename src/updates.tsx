import { useCallback, useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api, errorText, type UpdateInfo, type UpdateProgress } from "./api";

export type UpdatePhase = "idle" | "checking" | "current" | "installing" | "error";

/** Shared update state: the update found in the background or by "check now", and the install. */
export function useUpdate() {
  const [info, setInfo] = useState<UpdateInfo | null>(null);
  const [phase, setPhase] = useState<UpdatePhase>("idle");
  const [progress, setProgress] = useState<UpdateProgress | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.pendingUpdate().then((u) => u && setInfo(u)).catch(() => {});
    const un = [
      listen<UpdateInfo>("orvex://update-available", (e) => setInfo(e.payload)),
      listen<UpdateProgress>("orvex://update-progress", (e) => setProgress(e.payload)),
    ];
    return () => un.forEach((p) => p.then((f) => f()));
  }, []);

  const check = useCallback(async () => {
    setPhase("checking");
    setError(null);
    try {
      const u = await api.checkForUpdates();
      setInfo(u);
      setPhase(u ? "idle" : "current");
    } catch (e) {
      setError(errorText(e));
      setPhase("error");
    }
  }, []);

  const install = useCallback(async () => {
    setPhase("installing");
    setError(null);
    setProgress(null);
    try {
      // On success the installer closes Orvex and starts the new version.
      await api.installUpdate();
    } catch (e) {
      setError(errorText(e));
      setPhase("error");
    }
  }, []);

  return { info, phase, progress, error, check, install };
}

function percent(p: UpdateProgress | null): string {
  if (!p) return "starting download…";
  if (!p.total) return `${(p.downloaded / 1048576).toFixed(1)} MB downloaded…`;
  return `downloading ${Math.min(100, Math.round((p.downloaded / p.total) * 100))}%…`;
}

/** Install button and status line, used by the banner and by Settings. */
export function InstallControls({ u }: { u: ReturnType<typeof useUpdate> }) {
  if (!u.info) return null;
  return (
    <>
      {u.phase === "installing" ? (
        <span className="muted small" role="status">
          {percent(u.progress)} Orvex will restart when it's done.
        </span>
      ) : (
        <button className="btn primary small" onClick={u.install}>
          install v{u.info.version} and restart
        </button>
      )}
      {u.phase === "error" && u.error && (
        <span className="update-error small" role="alert">
          {u.error}
        </span>
      )}
    </>
  );
}

/**
 * Slim bar under the tab bar while an update is waiting. The slot is always
 * rendered (empty when there's nothing to show) so the app grid keeps its rows.
 */
export function UpdateBar({ u }: { u: ReturnType<typeof useUpdate> }) {
  const [hidden, setHidden] = useState<string | null>(null);
  if (!u.info || hidden === u.info.version) return <div className="update-slot" />;
  return (
    <div className="update-slot update-bar" role="region" aria-label="Update available">
      <span>
        <strong>update</strong> Orvex v{u.info.version} is available. You have v{u.info.current_version}.
      </span>
      <InstallControls u={u} />
      {u.phase !== "installing" && (
        <button className="btn link small" onClick={() => setHidden(u.info!.version)}>
          later
        </button>
      )}
    </div>
  );
}
