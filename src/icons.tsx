// Minimal stroke icons (24×24 grid, currentColor) so the app ships no icon font.
const P = {
  overview: "M3 12l9-8 9 8M5 10v10h5v-6h4v6h5V10",
  startup: "M12 3v9m6.36-5.36a9 9 0 11-12.73 0",
  downloads: "M12 3v12m0 0l-5-5m5 5l5-5M4 19h16",
  inspect: "M11 4a7 7 0 100 14 7 7 0 000-14zm5 12l5 5",
  processes: "M4 5h16v10H4zM8 19h8M12 15v4",
  network: "M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18",
  quarantine: "M12 3l8 3v6c0 4.5-3.5 8-8 9-4.5-1-8-4.5-8-9V6zM9 12l2 2 4-4",
  history: "M12 7v5l3 2M3.05 11a9 9 0 11.5 4M3 4v5h5",
  settings:
    "M12 9a3 3 0 100 6 3 3 0 000-6zm7.4 3a7.4 7.4 0 00-.1-1.2l2-1.6-2-3.4-2.4 1a7.6 7.6 0 00-2-1.2L14.5 2h-4l-.4 2.6a7.6 7.6 0 00-2 1.2l-2.4-1-2 3.4 2 1.6a7.4 7.4 0 000 2.4l-2 1.6 2 3.4 2.4-1a7.6 7.6 0 002 1.2l.4 2.6h4l.4-2.6a7.6 7.6 0 002-1.2l2.4 1 2-3.4-2-1.6c.1-.4.1-.8.1-1.2z",
};

export type IconName = keyof typeof P;

export function Icon({ name, size = 18 }: { name: IconName; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <path d={P[name]} />
    </svg>
  );
}

export function Logo({ size = 26 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden>
      <defs>
        <linearGradient id="orvex-g" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#5eead4" />
          <stop offset="1" stopColor="#3b82f6" />
        </linearGradient>
      </defs>
      <path d="M16 2l12 4.5v9c0 7-5.2 12.3-12 14.5C9.2 27.8 4 22.5 4 15.5v-9z" fill="url(#orvex-g)" opacity=".18" />
      <path d="M16 2l12 4.5v9c0 7-5.2 12.3-12 14.5C9.2 27.8 4 22.5 4 15.5v-9z" fill="none" stroke="url(#orvex-g)" strokeWidth="1.8" />
      <circle cx="16" cy="15.5" r="5.2" fill="none" stroke="url(#orvex-g)" strokeWidth="2.2" />
    </svg>
  );
}
