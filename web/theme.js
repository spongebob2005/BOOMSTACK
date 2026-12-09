// Runs in <head>, before the page paints, so a saved theme never flashes the other one first.
(() => {
  let saved = null;
  try {
    saved = localStorage.getItem("boomstack-theme");
  } catch {
    // Storage can be blocked (private windows, file:// in some browsers); the system theme then applies.
  }
  if (saved === "light" || saved === "dark") {
    document.documentElement.dataset.theme = saved;
  }
})();
