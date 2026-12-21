// Theme toggle for the transfer.sh web UI.
//
// The initial theme (system preference or remembered choice) is applied by a
// tiny inline script in each template's <head> before first paint. This file
// wires the header button to it: clicking flips between light and dark and
// persists the choice in localStorage. When the visitor has not made an
// explicit choice, the UI keeps following the system preference live.
(function () {
  "use strict";

  var root = document.documentElement;
  var button = document.getElementById("theme-toggle");
  if (!button) {
    return;
  }

  function storedTheme() {
    try {
      var value = window.localStorage.getItem("theme");
      return value === "light" || value === "dark" ? value : null;
    } catch (e) {
      return null; // storage unavailable (private mode, etc.)
    }
  }

  function systemTheme() {
    return window.matchMedia &&
      window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  }

  function currentTheme() {
    var attr = root.getAttribute("data-theme");
    return attr === "dark" ? "dark" : "light";
  }

  function apply(theme, persist) {
    root.setAttribute("data-theme", theme);
    button.setAttribute(
      "aria-pressed",
      theme === "dark" ? "true" : "false"
    );
    if (persist) {
      try {
        window.localStorage.setItem("theme", theme);
      } catch (e) {
        // Ignore: the toggle still works for this page load.
      }
    }
  }

  button.addEventListener("click", function () {
    apply(currentTheme() === "dark" ? "light" : "dark", true);
  });

  // Follow system changes as long as the visitor has no explicit choice.
  if (window.matchMedia) {
    var query = window.matchMedia("(prefers-color-scheme: dark)");
    var onSystemChange = function (event) {
      if (storedTheme() === null) {
        apply(event.matches ? "dark" : "light", false);
      }
    };
    if (typeof query.addEventListener === "function") {
      query.addEventListener("change", onSystemChange);
    } else if (typeof query.addListener === "function") {
      query.addListener(onSystemChange); // older Safari
    }
  }

  // Sync the button state with whatever the inline bootstrap applied.
  apply(currentTheme(), false);
})();