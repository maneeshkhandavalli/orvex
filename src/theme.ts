// Appearance is a per-device UI preference, so it lives in localStorage rather
// than the engine's settings. public/theme-init.js applies it before first paint.

export type Theme = "ink" | "paper";

const KEY = "orvex.theme";

export function getTheme(): Theme {
  try {
    return localStorage.getItem(KEY) === "paper" ? "paper" : "ink";
  } catch {
    return "ink";
  }
}

export function setTheme(theme: Theme) {
  try {
    localStorage.setItem(KEY, theme);
  } catch {
    // Storage unavailable: the choice still applies for this session.
  }
  if (theme === "paper") document.documentElement.dataset.theme = "paper";
  else delete document.documentElement.dataset.theme;
}
