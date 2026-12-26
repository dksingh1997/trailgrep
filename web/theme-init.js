// Runs before first paint (a classic script, loaded from our own origin so the
// Content-Security-Policy allows it). Applies a stored theme choice so the page never
// flashes the wrong theme. No choice stored means "follow the system".
(function () {
  try {
    var choice = window.localStorage.getItem("trailgrep.theme");
    if (choice === "light" || choice === "dark") {
      document.documentElement.setAttribute("data-theme", choice);
    }
  } catch (err) {
    // Storage can be blocked; the system theme still applies through CSS.
  }
})();
