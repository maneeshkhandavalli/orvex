// Runs before the app bundle so a light-theme user never sees a dark flash.
// Kept as a file (not inline) because the CSP allows scripts from 'self' only.
try {
  if (localStorage.getItem("orvex.theme") === "paper") document.documentElement.dataset.theme = "paper";
} catch (e) {
  /* storage unavailable: default theme */
}
