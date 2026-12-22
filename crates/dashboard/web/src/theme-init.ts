/**
 * Applies a stored light or dark choice before first paint. Vite emits this file as its own
 * classic script (see `themeInitScript` in vite.config.ts), so it must not import or export.
 * Without a stored choice, or without storage, the CSS follows the system.
 */
try {
  const theme = localStorage.getItem('gamja.theme');
  if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
} catch {
  // Storage is blocked: stay on the system setting.
}
