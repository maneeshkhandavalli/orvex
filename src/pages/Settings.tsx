import { useEffect, useState, type ReactNode } from "react";
import { getVersion } from "@tauri-apps/api/app";
import { getTheme, setTheme, type Theme } from "../theme";
import { api, errorText, type Settings as S, type SettingsView } from "../api";
import { ErrorBox, PageHeader, Pane, PathText, Spinner, useAsync, useToast } from "../components";
import { InstallControls, type useUpdate } from "../updates";

const toggles: { key: keyof S; title: string; body: string }[] = [
  {
    key: "scan_on_launch",
    title: "Check startup items when Orvex starts",
    body: "Inspects every program, service and scheduled task that runs automatically.",
  },
  {
    key: "monitor_processes",
    title: "Watch for risky new processes",
    body: "Checks each newly started program and alerts you about high-risk ones. Polls every few seconds.",
  },
  {
    key: "monitor_downloads",
    title: "Inspect new downloads",
    body: "Checks programs, installers, scripts and archives as they land in your Downloads folder.",
  },
  {
    key: "monitor_startup",
    title: "Alert on new startup items",
    body: "Notices when something adds itself to startup, a common sign of malware persistence.",
  },
  { key: "notifications", title: "Desktop notifications", body: "Show Windows notifications for alerts." },
  {
    key: "close_to_tray",
    title: "Keep running in the tray when closed",
    body: "Closing the window keeps monitoring active. Quit from the tray icon.",
  },
  {
    key: "check_updates",
    title: "Check for updates automatically",
    body: "Asks GitHub for a newer published release shortly after start-up and once a day. This is the only time Orvex goes online.",
  },
];

/** On/off switch drawn as a two-state terminal selector. */
function Toggle({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label: string }) {
  return (
    <button role="switch" aria-checked={checked} aria-label={label} className={`switch ${checked ? "on" : ""}`} onClick={() => onChange(!checked)}>
      <span className="switch-on">on</span>
      <span className="switch-off">off</span>
    </button>
  );
}

/** Theme choice, drawn like the on/off selectors: one segment per theme. */
function ThemePicker() {
  const [theme, set] = useState<Theme>(getTheme);
  const pick = (t: Theme) => {
    setTheme(t);
    set(t);
  };
  return (
    <div className="switch" role="radiogroup" aria-label="Theme">
      {(["ink", "paper"] as const).map((t) => (
        <button
          key={t}
          role="radio"
          aria-checked={theme === t}
          className={`switch-opt ${theme === t ? "picked" : ""}`}
          onClick={() => pick(t)}
        >
          {t}
        </button>
      ))}
    </div>
  );
}

function Setting({ name, title, body, children }: { name: string; title: string; body: string; children: ReactNode }) {
  return (
    <div className="setting">
      <code className="setting-key">{name}</code>
      <div className="setting-text">
        <strong>{title}</strong>
        <p>{body}</p>
      </div>
      {children}
    </div>
  );
}

export default function Settings({ onSaved, update }: { onSaved?: () => void; update: ReturnType<typeof useUpdate> }) {
  const toast = useToast();
  const s = useAsync(api.settings);
  const [version, setVersion] = useState("");
  useEffect(() => {
    getVersion().then(setVersion).catch(() => {});
  }, []);

  const save = async (next: SettingsView, launchAtLogin?: boolean) => {
    const { launch_at_login: _l, data_dir: _d, ...settings } = next;
    try {
      s.setData(await api.updateSettings(settings, launchAtLogin));
      onSaved?.();
    } catch (e) {
      toast("Couldn't save settings", errorText(e), "error");
      s.reload();
    }
  };

  if (s.loading && !s.data) return <Spinner rows={7} />;
  if (s.error || !s.data) return <ErrorBox error={s.error ?? "Unavailable"} onRetry={s.reload} />;
  const data = s.data;

  return (
    <div className="page narrow">
      <PageHeader title="settings" path="~/config" cmd="config edit" subtitle="Everything Orvex checks runs locally. Only the update check goes online, and it sends nothing about this device." />
      <Pane title="orvex.conf">
        <div className="settings">
          <Setting
            name="launch_at_login"
            title="Start Orvex when I sign in"
            body="Runs quietly in the tray and performs the startup security check on every boot."
          >
            <Toggle label="Start at sign-in" checked={data.launch_at_login} onChange={(v) => save({ ...data, launch_at_login: v }, v)} />
          </Setting>
          {toggles.map((t) => (
            <Setting key={t.key} name={t.key} title={t.title} body={t.body}>
              <Toggle label={t.title} checked={data[t.key]} onChange={(v) => save({ ...data, [t.key]: v })} />
            </Setting>
          ))}
        </div>
      </Pane>

      <Pane title="updates" className="spaced">
        <div className="settings">
          <Setting
            name="version"
            title={version ? `Orvex v${version}` : "Orvex"}
            body="Updates come from Orvex's published GitHub releases. Each one is signed, and Orvex refuses any download whose signature doesn't match."
          >
            <button className="btn small" onClick={update.check} disabled={update.phase === "checking" || update.phase === "installing"}>
              {update.phase === "checking" ? "checking…" : "check now"}
            </button>
          </Setting>
        </div>
        <div className="update-status" role="status">
          {update.phase === "current" && !update.info && <p className="muted small">You have the latest version.</p>}
          {update.phase === "error" && !update.info && <p className="update-error small">{update.error}</p>}
          {update.info && <p className="small">Version {update.info.version} is available.</p>}
          <InstallControls u={update} />
        </div>
      </Pane>

      <Pane title="appearance" className="spaced">
        <div className="settings">
          <Setting
            name="theme"
            title="Theme"
            body="Ink is the dark terminal. Paper is a light theme for bright rooms. Applies instantly on this device."
          >
            <ThemePicker />
          </Setting>
        </div>
      </Pane>

      <Pane title="data" className="spaced">
        <p className="muted small">History, quarantine and your trust list are stored here:</p>
        <PathText value={data.data_dir} />
      </Pane>

      <Pane title="what orvex can and can't do" className="spaced">
        <ul className="plain">
          <li>
            Orvex inspects files statically (signatures, origin, structure, names and command lines) and never runs them.
          </li>
          <li>
            It does not yet use a kernel driver, so it can't stop a program at the exact moment it launches. It detects and
            alerts quickly afterwards, and lets you stop, quarantine or disable it.
          </li>
          <li>
            Some details (other users' processes, machine-wide startup entries) need Orvex to run as administrator to
            change.
          </li>
          <li>Orvex complements Windows Security (Microsoft Defender). Keep Defender enabled.</li>
          <li>No check can prove a program is safe. "No indicators" means nothing suspicious was found.</li>
        </ul>
      </Pane>
    </div>
  );
}
