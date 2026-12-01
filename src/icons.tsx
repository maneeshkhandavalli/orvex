// The Orvex mark: an "O" followed by a terminal block cursor, as if typed at a prompt.
// Kept as plain geometry so it renders crisply from 16px up and maps 1:1 onto
// the app icon in src-tauri/icons.
export function Logo({ size = 18 }: { size?: number }) {
  return (
    <svg className="logo" width={size} height={size} viewBox="0 0 32 32" aria-hidden>
      <circle cx="12.5" cy="16" r="8.6" fill="none" stroke="currentColor" strokeWidth="3.4" />
      <rect x="24" y="19.6" width="5.6" height="6.7" className="logo-cursor" />
    </svg>
  );
}
