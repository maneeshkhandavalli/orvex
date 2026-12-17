import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";
import { api, type Alert, type MonitorStatus, type StartupScanSummary } from "./api";
import { Braille, Kbd, ToastProvider, useToast } from "./components";
import { Logo } from "./icons";
import Overview from "./pages/Overview";
import Startup from "./pages/Startup";
import Downloads from "./pages/Downloads";
import Inspect from "./pages/Inspect";
import Processes from "./pages/Processes";
import Network from "./pages/Network";
import Quarantine from "./pages/Quarantine";
import History from "./pages/History";
import Settings from "./pages/Settings";
import "@fontsource-variable/martian-mono/wdth.css";
import "@fontsource/ibm-plex-mono/400.css";
import "@fontsource/ibm-plex-mono/400-italic.css";
import "@fontsource/ibm-plex-mono/500.css";
import "@fontsource/ibm-plex-mono/600.css";
import "./styles.css";
import { UpdateBar, useUpdate } from "./updates";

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

/** Tabs in window order; `group` draws a divider between check / monitor / respond. */
const NAV: { id: Page; label: string; path: string; group: number; hint: string }[] = [
  { id: "overview", label: "overview", path: "~", group: 0, hint: "Status, monitors and recent activity" },
  { id: "startup", label: "startup", path: "~/startup", group: 1, hint: "Programs, services and tasks that run at boot" },
  { id: "downloads", label: "downloads", path: "~/downloads", group: 1, hint: "Programs and installers you downloaded" },
  { id: "inspect", label: "inspect", path: "~/inspect", group: 1, hint: "Check any file before opening it" },
  { id: "processes", label: "processes", path: "~/proc", group: 2, hint: "Running programs and their risk" },
  { id: "network", label: "network", path: "~/net", group: 2, hint: "Which programs are talking to the network" },
  { id: "quarantine", label: "quarantine", path: "~/quarantine", group: 3, hint: "Isolated files, trust and block list" },
  { id: "history", label: "history", path: "~/log", group: 3, hint: "Local timeline of events and actions" },
  { id: "settings", label: "settings", path: "~/config", group: 4, hint: "Monitors, notifications and start-up" },
];

interface Command {
  id: string;
  label: string;
  hint: string;
  keys?: string;
  run: () => void;
}

function isTyping(t: EventTarget | null) {
  const el = t as HTMLElement | null;
  return !!el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable);
}

function Palette({ commands, onClose }: { commands: Command[]; onClose: () => void }) {
  const [q, setQ] = useState("");
  const [active, setActive] = useState(0);
  const listRef = useRef<HTMLUListElement>(null);
  const shown = useMemo(() => {
    const n = q.trim().toLowerCase();
    return n ? commands.filter((c) => `${c.label} ${c.hint}`.toLowerCase().includes(n)) : commands;
  }, [q, commands]);

  useEffect(() => setActive(0), [q]);
  useEffect(() => {
    listRef.current?.children[active]?.scrollIntoView({ block: "nearest" });
  }, [active]);

  const run = (c: Command | undefined) => {
    if (!c) return;
    onClose();
    c.run();
  };

  return (
    <div className="palette-backdrop" onMouseDown={onClose}>
      <div className="palette" role="dialog" aria-label="Command palette" onMouseDown={(e) => e.stopPropagation()}>
        <label className="palette-input">
          <span className="palette-prompt">:</span>
          <input
            autoFocus
            value={q}
            placeholder="type a command"
            aria-label="Command"
            spellCheck={false}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") onClose();
              else if (e.key === "ArrowDown") {
                e.preventDefault();
                setActive((a) => Math.min(a + 1, shown.length - 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActive((a) => Math.max(a - 1, 0));
              } else if (e.key === "Enter") run(shown[active]);
            }}
          />
        </label>
        <ul className="palette-list" ref={listRef} role="listbox">
          {shown.length === 0 && <li className="palette-empty">no matching command</li>}
          {shown.map((c, i) => (
            <li
              key={c.id}
              role="option"
              aria-selected={i === active}
              className={i === active ? "active" : ""}
              onMouseEnter={() => setActive(i)}
              onClick={() => run(c)}
            >
              <span className="palette-label">{c.label}</span>
              <span className="palette-hint">{c.hint}</span>
              {c.keys && <Kbd>{c.keys}</Kbd>}
            </li>
          ))}
        </ul>
        <footer className="palette-foot">
          <span>
            <Kbd>↑↓</Kbd> select
          </span>
          <span>
            <Kbd>enter</Kbd> run
          </span>
          <span>
            <Kbd>esc</Kbd> close
          </span>
        </footer>
      </div>
    </div>
  );
}

/** Ticks once a second in isolation so the rest of the shell doesn't re-render. */
function Clock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const t = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(t);
  }, []);
  return <time className="sl-clock">{now.toLocaleTimeString(undefined, { hour12: false })}</time>;
}

function Shell() {
  const [page, setPage] = useState<Page>("overview");
  const [scanning, setScanning] = useState(false);
  const [flagged, setFlagged] = useState(0);
  // Items in the Overview's attention queue (startup findings + undismissed
  // detections); null until the Overview has computed it once.
  const [attention, setAttention] = useState<number | null>(null);
  const [monitors, setMonitors] = useState<MonitorStatus | null>(null);
  const [palette, setPalette] = useState(false);
  const [pendingScan, setPendingScan] = useState(false);
  const [inspectPath, setInspectPath] = useState<string | null>(null);
  const toast = useToast();
  const update = useUpdate();

  const refreshMonitors = useCallback(() => {
    api.monitorStatus().then(setMonitors).catch(() => {});
  }, []);

  useEffect(() => {
    api.monitorStatus()
      .then((s) => {
        setMonitors(s);
        if (s.scan_running) setScanning(true);
      })
      .catch(() => {});
    api.overview()
      .then((o) => o.last_scan && setFlagged(o.last_scan.high + o.last_scan.critical))
      .catch(() => {});
    const t = setInterval(refreshMonitors, 15000);
    const un = [
      listen("orvex://scan-started", () => setScanning(true)),
      listen<StartupScanSummary>("orvex://scan-complete", (e) => {
        setScanning(false);
        setFlagged(e.payload.high + e.payload.critical);
      }),
      listen<Alert>("orvex://alert", (e) => toast(e.payload.title, e.payload.body, e.payload.level)),
    ];
    return () => {
      clearInterval(t);
      un.forEach((p) => p.then((f) => f()));
    };
  }, [toast, refreshMonitors]);

  const go = useCallback(
    (p: Page) => {
      setPage(p);
      refreshMonitors();
    },
    [refreshMonitors],
  );

  const inspectFile = useCallback((path: string) => {
    setInspectPath(path);
    setPage("inspect");
  }, []);

  const commands = useMemo<Command[]>(
    () => [
      {
        id: "scan",
        label: "run startup check",
        hint: "Re-check everything that starts automatically",
        run: () => {
          setPage("startup");
          setPendingScan(true);
        },
      },
      {
        id: "inspect-file",
        label: "inspect a file…",
        hint: "Choose a file and check it without running it",
        run: async () => {
          const path = await open({ multiple: false, directory: false, title: "Choose a file to inspect" });
          if (typeof path === "string") inspectFile(path);
        },
      },
      ...NAV.map((n, i) => ({
        id: `go-${n.id}`,
        label: `go ${n.label}`,
        hint: n.hint,
        keys: `alt ${i + 1}`,
        run: () => go(n.id),
      })),
    ],
    [go, inspectFile],
  );

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((v) => !v);
        return;
      }
      // e.code covers real keyboards on any layout; e.key covers synthesized input
      // (assistive tools, remote sessions) that arrives without a scan code.
      const digit = /^Digit([1-9])$/.exec(e.code)?.[1] ?? (/^[1-9]$/.test(e.key) ? e.key : null);
      if (e.altKey && !e.ctrlKey && digit) {
        const target = NAV[Number(digit) - 1];
        if (target) {
          e.preventDefault();
          go(target.id);
        }
        return;
      }
      if (isTyping(e.target) || e.ctrlKey || e.altKey || e.metaKey) return;
      if (e.key === ":") {
        e.preventDefault();
        setPalette(true);
      } else if (e.key === "/") {
        const input = document.querySelector<HTMLInputElement>(".content .search input");
        if (input) {
          e.preventDefault();
          input.focus();
          input.select();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [go]);

  const content = (() => {
    switch (page) {
      case "overview":
        return <Overview go={go} scanning={scanning} onInspect={inspectFile} onAttention={setAttention} />;
      case "startup":
        return <Startup
            pendingScan={pendingScan}
            onScanConsumed={() => setPendingScan(false)}
            onScanned={(s) => setFlagged(s.high + s.critical)}
          />;
      case "downloads":
        return <Downloads />;
      case "inspect":
        return <Inspect pendingPath={inspectPath} onConsumed={() => setInspectPath(null)} />;
      case "processes":
        return <Processes />;
      case "network":
        return <Network />;
      case "quarantine":
        return <Quarantine />;
      case "history":
        return <History />;
      case "settings":
        return <Settings onSaved={refreshMonitors} update={update} />;
    }
  })();

  const current = NAV.find((n) => n.id === page)!;
  const anyMonitor = !!monitors && (monitors.process_monitor || monitors.downloads_watch_active || monitors.startup_monitor);
  // The queue includes flagged startup items, so the larger count is never stale-low.
  const reviewCount = Math.max(attention ?? 0, flagged);
  const mode = scanning ? "scanning" : reviewCount > 0 ? "review" : anyMonitor ? "monitoring" : "idle";

  return (
    <div className="app">
      <a className="skip" href="#main">
        Skip to content
      </a>
      <nav className="tabbar" aria-label="Sections">
        <div className="brand">
          <Logo />
          <span>orvex</span>
        </div>
        <div className="tabs" role="tablist">
          {NAV.map((n, i) => (
            <Fragment key={n.id}>
              {i > 0 && NAV[i - 1].group !== n.group && <span className="tab-div" aria-hidden />}
              <button
                role="tab"
                aria-selected={page === n.id}
                className={`tab ${page === n.id ? "active" : ""}`}
                onClick={() => go(n.id)}
                title={`${n.hint}  (Alt+${i + 1})`}
              >
                <span className="tab-key">{i + 1}</span>
                <span className="tab-label">{n.label}</span>
                {n.id === "startup" && scanning && <Braille />}
                {n.id === "startup" && !scanning && flagged > 0 && <span className="tab-flag">!{flagged}</span>}
              </button>
            </Fragment>
          ))}
        </div>
        <button className="palette-btn" onClick={() => setPalette(true)} title="Command palette (Ctrl+K)">
          <Kbd>ctrl k</Kbd>
        </button>
      </nav>

      <UpdateBar u={update} />

      <main id="main" className="content" key={page}>
        {content}
      </main>

      <footer className="statusline">
        <span className={`sl-mode mode-${mode}`}>
          {mode === "scanning" && <Braille />}
          {mode === "review" ? `review ${reviewCount}` : mode}
        </span>
        <span className="sl-path">{current.path}</span>
        <span className="sl-fill" />
        <span className="sl-monitors" title="Background monitors">
          <span className={monitors?.process_monitor ? "on" : "off"}>proc</span>
          <span className={monitors?.downloads_watch_active ? "on" : "off"}>dl</span>
          <span className={monitors?.startup_monitor ? "on" : "off"}>persist</span>
        </span>
        <span className="sl-hints">
          <span>
            <Kbd>:</Kbd> commands
          </span>
          <span>
            <Kbd>/</Kbd> filter
          </span>
        </span>
        <Clock />
      </footer>

      {palette && <Palette commands={commands} onClose={() => setPalette(false)} />}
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
