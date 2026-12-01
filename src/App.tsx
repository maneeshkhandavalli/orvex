import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api, type Alert, type StartupScanSummary } from "./api";
import { ToastProvider, useToast } from "./components";
import { Icon, Logo, type IconName } from "./icons";
import Overview from "./pages/Overview";
import Startup from "./pages/Startup";
import Downloads from "./pages/Downloads";
import Inspect from "./pages/Inspect";
import Processes from "./pages/Processes";
import Network from "./pages/Network";
import Quarantine from "./pages/Quarantine";
import History from "./pages/History";
import Settings from "./pages/Settings";
import "./styles.css";

export type Page =
  | "overview"
  | "startup"
  | "downloads"
  | "inspect"
  | "processes"
  | "network"
  | "quarantine"
  | "history"
  | "settings";

const NAV: { id: Page; label: string; icon: IconName; group?: string }[] = [
  { id: "overview", label: "Overview", icon: "overview" },
  { id: "startup", label: "Startup", icon: "startup", group: "Check" },
  { id: "downloads", label: "Downloads", icon: "downloads" },
  { id: "inspect", label: "Inspect file", icon: "inspect" },
  { id: "processes", label: "Processes", icon: "processes", group: "Monitor" },
  { id: "network", label: "Network", icon: "network" },
  { id: "quarantine", label: "Quarantine", icon: "quarantine", group: "Respond" },
  { id: "history", label: "History", icon: "history" },
];

function Shell() {
  const [page, setPage] = useState<Page>("overview");
  const [scanning, setScanning] = useState(false);
  const [flagged, setFlagged] = useState(0);
  const toast = useToast();

  useEffect(() => {
    api.monitorStatus().then((s) => s.scan_running && setScanning(true)).catch(() => {});
    const un = [
      listen("orvex://scan-started", () => setScanning(true)),
      listen<StartupScanSummary>("orvex://scan-complete", (e) => {
        setScanning(false);
        setFlagged(e.payload.high + e.payload.critical);
      }),
      listen<Alert>("orvex://alert", (e) => toast(e.payload.title, e.payload.body, e.payload.level)),
    ];
    return () => un.forEach((p) => p.then((f) => f()));
  }, [toast]);

  const content = (() => {
    switch (page) {
      case "overview":
        return <Overview go={setPage} scanning={scanning} />;
      case "startup":
        return <Startup onScanned={(s) => setFlagged(s.high + s.critical)} />;
      case "downloads":
        return <Downloads />;
      case "inspect":
        return <Inspect />;
      case "processes":
        return <Processes />;
      case "network":
        return <Network />;
      case "quarantine":
        return <Quarantine />;
      case "history":
        return <History />;
      case "settings":
        return <Settings />;
    }
  })();

  return (
    <div className="app">
      <nav className="sidebar">
        <div className="brand">
          <Logo />
          <span>Orvex</span>
        </div>
        <div className="nav">
          {NAV.map((n) => (
            <div key={n.id}>
              {n.group && <div className="nav-group">{n.group}</div>}
              <button className={`nav-item ${page === n.id ? "active" : ""}`} onClick={() => setPage(n.id)}>
                <Icon name={n.icon} />
                <span>{n.label}</span>
                {n.id === "startup" && flagged > 0 && <span className="nav-badge">{flagged}</span>}
                {n.id === "startup" && scanning && <span className="nav-pulse" />}
              </button>
            </div>
          ))}
        </div>
        <button className={`nav-item settings-link ${page === "settings" ? "active" : ""}`} onClick={() => setPage("settings")}>
          <Icon name="settings" />
          <span>Settings</span>
        </button>
      </nav>
      <main className="content">{content}</main>
    </div>
  );
}

export default function App() {
  return (
    <ToastProvider>
      <Shell />
    </ToastProvider>
  );
}
