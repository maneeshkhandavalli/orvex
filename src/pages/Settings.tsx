import { api, errorText, type Settings as S, type SettingsView } from "../api";
import { ErrorBox, PageHeader, Spinner, useAsync, useToast } from "../components";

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
];

function Toggle({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label: string }) {
  return (
    <button role="switch" aria-checked={checked} aria-label={label} className={`switch ${checked ? "on" : ""}`} onClick={() => onChange(!checked)}>
      <span />
    </button>
  );
}

export default function Settings() {
  const toast = useToast();
  const s = useAsync(api.settings);

  const save = async (next: SettingsView, launchAtLogin?: boolean) => {
    const { launch_at_login: _l, data_dir: _d, ...settings } = next;
    try {
      s.setData(await api.updateSettings(settings, launchAtLogin));
    } catch (e) {
      toast("Couldn't save settings", errorText(e), "error");
      s.reload();
    }
  };

  if (s.loading && !s.data) return <Spinner />;
  if (s.error || !s.data) return <ErrorBox error={s.error ?? "Unavailable"} onRetry={s.reload} />;
  const data = s.data;

  return (
    <div className="page narrow">
      <PageHeader title="Settings" subtitle="Everything Orvex does runs locally. No data leaves this device." />
      <section className="card settings">
        <div className="setting">
          <div>
            <strong>Start Orvex when I sign in</strong>
            <p>Runs quietly in the tray and performs the startup security check on every boot.</p>
          </div>
          <Toggle label="Start at sign-in" checked={data.launch_at_login} onChange={(v) => save({ ...data, launch_at_login: v }, v)} />
        </div>
        {toggles.map((t) => (
          <div className="setting" key={t.key}>
            <div>
              <strong>{t.title}</strong>
              <p>{t.body}</p>
            </div>
            <Toggle label={t.title} checked={data[t.key]} onChange={(v) => save({ ...data, [t.key]: v })} />
          </div>
        ))}
      </section>

      <section className="card">
        <h3>Data</h3>
        <p className="muted small">History, quarantine and your trust list are stored here:</p>
        <code className="path">{data.data_dir}</code>
      </section>

      <section className="card">
        <h3>What Orvex can and can't do</h3>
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
      </section>
    </div>
  );
}
